from common.io import read_metadata, write_metadata, invalidate_metadata
import binascii
import hashlib
from pathlib import Path, PurePosixPath
import struct
import tempfile
import zlib
from crypto.misty1 import FormatError
from crypto.models import DEFAULT_ID, device_name
from common.progress import track
import crypto.symbian_cp as crypto

PROTOCOL = 'sharp-symbian-pdtf'
MAX_CHUNK = 2096610


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_file(root, row):
    path = PurePosixPath(row['file'])
    if path.is_absolute() or not path.parts or any(s in ('..','.') or ':' in s or '\\' in s for s in path.parts):
        raise FormatError('unsafe Symbian manifest path')
    source = Path(root).joinpath(*path.parts)
    if not source.resolve().is_relative_to(Path(root).resolve()):
        raise FormatError('Symbian manifest escapes backup root')
    data = source.read_bytes()
    if len(data) != row['size'] or digest(data) != row['sha256']:
        raise FormatError('Symbian backup hash mismatch: '+row['file'])
    return data


def save_blob(root, name, data):
    path = Path(root)/name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {'file': name, 'size': len(data), 'sha256': digest(data)}


def parse_record(raw):
    if len(raw) < 20:
        raise FormatError('short native Symbian record')
    kind, ident, part, parts, total = struct.unpack_from('<5I',raw)
    if part < 1 or parts < part:
        raise FormatError('invalid native record part sequence')
    if kind == 2:
        if len(raw) != 32 or part != 1 or parts != 1:
            raise FormatError('invalid Symbian information record')
        return {'kind': kind, 'id': ident, 'part': part, 'parts': parts,
                'info_words': list(struct.unpack('<8I',raw)), 'content': b''}
    if kind != 1 or len(raw) < 46:
        raise FormatError('unsupported native Symbian record kind')
    chars = struct.unpack_from('<I',raw,20)[0]
    meta = 24+2*chars
    if not 1 <= chars <= 256 or meta+22 > len(raw):
        raise FormatError('native record filename outside bounds')
    try:
        name = raw[24:meta].decode('utf-16-le')
    except UnicodeError as exc:
        raise FormatError('invalid Symbian filename') from exc
    attributes, modified, compression, size = struct.unpack_from('<IQII',raw,meta)
    if compression not in (0,1) or size > MAX_CHUNK or meta+22+size != len(raw):
        raise FormatError('native record content size/compression mismatch')
    stored = raw[meta+20:-2]
    crc = struct.unpack_from('<H',raw,len(raw)-2)[0]
    if binascii.crc_hqx(stored,0) != crc:
        raise FormatError('native Symbian record CRC16 mismatch')
    if compression:
        obj = zlib.decompressobj()
        try:
            content = obj.decompress(stored,MAX_CHUNK+1)
        except zlib.error as exc:
            raise FormatError('native Symbian zlib data mismatch') from exc
        if len(content)>MAX_CHUNK or not obj.eof or obj.unused_data or obj.unconsumed_tail:
            raise FormatError('native Symbian decompressed data outside bounds')
    else:
        content = stored
    if attributes & 0x10 and (total or content or parts != 1):
        raise FormatError('directory has unexpected content')
    return {'kind': kind, 'id': ident, 'part': part, 'parts': parts, 'total': total,
            'path': name, 'attributes': attributes, 'modified_ttime': modified,
            'compression': compression, 'crc16': crc, 'content': content}


def record_path(path):
    if len(path)<3 or not path[0].isascii() or not path[0].isalpha() or path[1:3] != ':\\' or '\0' in path:
        raise FormatError('unsupported handset drive path')
    parts = path[3:].split('\\')
    if any(p in ('.','..') or ':' in p or '/' in p for p in parts):
        raise FormatError('unsafe handset path in native record')
    return '/'.join([path[0].lower(), *[p for p in parts if p]])


def export_files(root, records):
    root = Path(root)
    destination = root/'files'
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('plaintext files directory already exists: '+str(destination))
    count = total = 0
    current = None
    first_info = last_info = None
    seen = set()
    objects = []
    stream = None
    with tempfile.TemporaryDirectory(prefix='.files-', dir=root) as temporary:
        stage = Path(temporary)/'files'
        stage.mkdir()
        try:
            for index, row in enumerate(records):
                parsed = parse_record(checked_file(root, row))
                if parsed['kind'] == 2:
                    if current or index not in (0, len(records)-1):
                        raise FormatError('unexpected information record position')
                    if index == 0:
                        first_info = parsed['info_words']
                    else:
                        last_info = parsed['info_words']
                    continue
                if parsed['part'] == 1:
                    if current or parsed['id'] != count+1:
                        raise FormatError('native file record order mismatch')
                    name = record_path(parsed['path'])
                    if name in seen:
                        raise FormatError('duplicate native file path: '+name)
                    seen.add(name)
                    target = stage.joinpath(*PurePosixPath(name).parts)
                    if parsed['attributes'] & 0x10:
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        stream = target.open('xb')
                    current = (parsed, 0, 0, name, hashlib.sha256())
                if current is None:
                    raise FormatError('native continuation without first part')
                first, content_size, last_part, name, hasher = current
                if (any(first[k] != parsed[k] for k in ('id', 'parts', 'total', 'path', 'attributes', 'modified_ttime'))
                        or parsed['part'] != last_part+1):
                    raise FormatError('native split file identity/sequence mismatch')
                if stream is not None:
                    if stream.write(parsed['content']) != len(parsed['content']):
                        raise OSError('short plaintext file write')
                    hasher.update(parsed['content'])
                content_size += len(parsed['content'])
                current = (first, content_size, parsed['part'], name, hasher)
                if parsed['part'] == parsed['parts']:
                    if content_size != first['total']:
                        raise FormatError('native file does not match its declared size')
                    if stream is not None:
                        stream.close()
                        stream = None
                        objects.append({'file': 'files/'+name, 'size': content_size, 'sha256': hasher.hexdigest()})
                    count += 1
                    total += content_size
                    current = None
            if current or first_info is None or last_info is None:
                raise FormatError('incomplete native file stream')
            if first_info[1] != 0 or last_info[1] != count+1 or first_info[2:] != last_info[2:]:
                raise FormatError('native start/end summary mismatch')
            if first_info[4] != len(records) or first_info[5] != count:
                raise FormatError('native CP/file counts do not match summary')
            stage.replace(destination)
        finally:
            if stream is not None:
                stream.close()
    summary = {'files_and_directories': count, 'content_bytes': total, 'summary_words': first_info}
    return summary, objects


def iter_cp(stream):
    while True:
        prefix = stream.read(176)
        if not prefix:
            return
        if len(prefix) != 176 or prefix[:4] != b'CP\x01\x00':
            raise FormatError('truncated or invalid CP stream')
        size = struct.unpack_from('>I',prefix,172)[0]
        if size < 8 or size%8 or size+176 > crypto.MAX_CP:
            raise FormatError('invalid Symbian CP stream length')
        body = stream.read(size)
        if len(body) != size:
            raise FormatError('truncated Symbian CP ciphertext')
        yield prefix+body


def unpack_capture(source, output, identity=None, device=None, *, table=None):
    model = device_name(device)
    cp_table = crypto.IDENTITY if table is None else table
    source, output = Path(source), Path(output)
    capture = read_metadata(source/'capture.json')
    extra_path = source/'backup-manifest.json'
    extra = read_metadata(extra_path) if extra_path.exists() else {}
    if capture.get('get_complete') is not True:
        raise FormatError('Symbian capture does not have a complete Get')
    identity = identity or capture.get('identity') or extra.get('pdtf_id')
    if any(recorded is not None and recorded != model
           for recorded in (extra.get('device'), capture.get('device'))):
        raise FormatError('capture device differs from --device')
    if output.resolve() == source.resolve():
        raise FormatError('capture and decrypted backup must differ')
    raw = checked_file(source,{'file':capture['stream_file'],'size':capture['bytes'],'sha256':capture['sha256']})
    output.mkdir(parents=True,exist_ok=True)
    if (output/'files').exists() or (output/'files').is_symlink():
        raise FileExistsError('plaintext files directory already exists: '+str(output/'files'))
    invalidate_metadata(output/'backup.json')
    rows = []
    import io
    for index,blob in enumerate(track(iter_cp(io.BytesIO(raw)),desc='Symbian CP decrypt',total=extra.get('cp_containers',0))):
        info = crypto.cp_info(blob)
        plain = crypto.cps_decode(blob,identity,model,table=cp_table)
        record = parse_record(plain)
        row = save_blob(output,f'records/{index:06d}.bin',plain)
        row.update(cp_sha256=digest(blob), envelope={k:info[k] for k in ('header_hex','count_hex')},
                   kind=record['kind'],object_id=record['id'],part=record['part'],parts=record['parts'])
        rows.append(row)
    summary, objects = export_files(output,rows)
    manifest = {'format':'SharpSymbianPdtfTool.backup.v1','protocol':PROTOCOL,'device':model,
                'pdtf_id':identity,'complete':True,'records':rows,'objects':objects, 'summary':summary,
                'source_stream_sha256':capture['sha256'],'decrypted':True}
    write_metadata(output/'backup.json',manifest)
    return manifest


def load_backup(root, device=None, *, verify_files=True):
    root = Path(root)
    manifest = read_metadata(root/'backup.json')
    if manifest.get('format') != 'SharpSymbianPdtfTool.backup.v1' or manifest.get('protocol') != PROTOCOL or manifest.get('complete') is not True:
        raise FormatError('not a complete decrypted Symbian backup')
    if device is not None and device != manifest['device']:
        raise FormatError('backup device mismatch')
    for row in manifest['records']:
        record = parse_record(checked_file(root,row))
        if (record['kind'],record['id'],record['part'],record['parts']) != (row['kind'],row['object_id'],row['part'],row['parts']):
            raise FormatError('native record metadata differs from backup manifest')
    if verify_files:
        for row in manifest['objects']:
            checked_file(root,row)
    return manifest


def prepare_restore(root, output, identity=DEFAULT_ID, device=None, *, table=None):
    device_name(device)
    cp_table = crypto.IDENTITY if table is None else table
    root, output = Path(root), Path(output)
    backup = load_backup(root,device)
    if root.resolve() == output.resolve():
        raise FormatError('backup and restore-plan directories must differ')
    output.mkdir(parents=True,exist_ok=True)
    invalidate_metadata(output/'restore.json')
    rows = []
    hasher = hashlib.sha256()
    with (output/'restore-stream.partial.bin').open('wb') as stream:
        for row in track(backup['records'],desc='Symbian CP repack',unit='record'):
            plain = checked_file(root,row)
            blob = crypto.cps_encode(plain,identity,backup['device'],envelope=row['envelope'],table=cp_table)
            if crypto.cps_decode(blob,identity,backup['device'],table=cp_table) != plain:
                raise FormatError('Symbian CP restore roundtrip mismatch')
            offset = stream.tell()
            stream.write(blob)
            hasher.update(blob)
            rows.append({'offset':offset,'size':len(blob),'sha256':digest(blob),
                         'plain_size':len(plain),'plain_sha256':digest(plain)})
    (output/'restore-stream.partial.bin').replace(output/'restore-stream.bin')
    plan = {'format':'SharpSymbianPdtfTool.restore.v1','protocol':PROTOCOL,'device':backup['device'],
            'pdtf_id':identity,'validated':True,'stream_file':'restore-stream.bin',
            'bytes':(output/'restore-stream.bin').stat().st_size,'sha256':hasher.hexdigest(),
            'records':rows,'source_backup_sha256':digest((root/'backup.json').read_bytes())}
    write_metadata(output/'restore.json',plan)
    return plan


def validate_plan(root, device=None, *, decrypt=True, table=None):
    device_name(device)
    cp_table = crypto.IDENTITY if table is None else table
    root = Path(root)
    plan = read_metadata(root/'restore.json')
    if plan.get('format') != 'SharpSymbianPdtfTool.restore.v1' or plan.get('protocol') != PROTOCOL or not plan.get('validated'):
        raise FormatError('not a Symbian restore plan')
    if device is not None and plan['device'] != device:
        raise FormatError('restore-plan device mismatch')
    blob = checked_file(root,{'file':plan['stream_file'],'size':plan['bytes'],'sha256':plan['sha256']})
    offset = 0
    import io
    count = 0
    for cp,row in zip(track(iter_cp(io.BytesIO(blob)),desc='Symbian restore check',total=len(plan['records'])),plan['records'],strict=True):
        if offset != row['offset'] or len(cp) != row['size'] or digest(cp) != row['sha256']:
            raise FormatError('restore CP index/hash mismatch')
        info = crypto.cp_info(cp)
        if info['plain_size'] != row['plain_size']:
            raise FormatError('restore CP plaintext size mismatch')
        if decrypt:
            plain = crypto.cps_decode(cp,plan['pdtf_id'],plan['device'],table=cp_table)
            if digest(plain) != row['plain_sha256']:
                raise FormatError('restore plaintext hash mismatch')
            parse_record(plain)
        offset += len(cp)
        count += 1
    if count != len(plan['records']) or offset != len(blob):
        raise FormatError('restore stream index incomplete')
    return plan
