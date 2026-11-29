import binascii
import hashlib
from pathlib import Path, PurePosixPath
import struct
import tempfile

from common.io import write_metadata
from crypto.misty1 import FormatError
from crypto.models import device_name
import crypto.symbian_cp as crypto
from . import symbian_archive as archive


def original_objects(root, backup):
    groups = []
    current = None
    start = end = None
    stored_bytes = expanded_bytes = content_bytes = 0
    for index, row in enumerate(backup['records']):
        raw = archive.checked_file(root, row)
        parsed = archive.parse_record(raw)
        stored_bytes += len(raw)
        if parsed['kind'] == 2:
            expanded_bytes += len(raw)
            if current or index not in (0, len(backup['records'])-1):
                raise FormatError('unexpected information record position')
            if index == 0:
                start = parsed['info_words']
            else:
                end = parsed['info_words']
            continue
        stored_size = struct.unpack_from('<I', raw, 24+len(parsed['path'].encode('utf-16-le'))+16)[0]
        expanded_bytes += len(raw)-stored_size+len(parsed['content'])
        if parsed['part'] == 1:
            if current or parsed['id'] != len(groups)+1:
                raise FormatError('native file record order mismatch')
            current = {'meta': {k: v for k, v in parsed.items() if k != 'content'},
                       'rows': [], 'size': 0, 'hasher': hashlib.sha256()}
        if current is None:
            raise FormatError('native continuation without first part')
        meta = current['meta']
        if (parsed['part'] != len(current['rows'])+1
                or any(meta[k] != parsed[k] for k in ('id','parts','total','path','attributes','modified_ttime'))):
            raise FormatError('native split file identity/sequence mismatch')
        current['rows'].append(row)
        current['size'] += len(parsed['content'])
        current['hasher'].update(parsed['content'])
        if parsed['part'] == parsed['parts']:
            if current['size'] != meta['total']:
                raise FormatError('native file does not match its declared size')
            current['sha256'] = current.pop('hasher').hexdigest()
            current['name'] = archive.record_path(meta['path'])
            content_bytes += current['size']
            groups.append(current)
            current = None
    if current or start is None or end is None:
        raise FormatError('incomplete native file stream')
    if (start[1] != 0 or end[1] != len(groups)+1 or start[2:] != end[2:]
            or start[4] != len(backup['records']) or start[5] != len(groups)
            or start[7] != content_bytes):
        raise FormatError('native start/end summary mismatch')
    if start[6] == stored_bytes:
        size_basis = 'stored'
    elif start[6] == expanded_bytes:
        size_basis = 'expanded'
    else:
        raise FormatError('unsupported native summary byte count; cannot rebuild safely')
    names = [group['name'] for group in groups]
    if len(set(names)) != len(names):
        raise FormatError('duplicate native file path')
    expected = {f"files/{g['name']}": (g['size'], g['sha256'])
                for g in groups if not g['meta']['attributes'] & 0x10}
    actual = {row['file']: (row['size'], row['sha256']) for row in backup['objects']}
    if actual != expected or len(actual) != len(backup['objects']):
        raise FormatError('exported file manifest differs from native records')
    return groups, size_basis


def file_snapshot(root, groups):
    files = root/'files'
    if files.is_symlink() or not files.is_dir():
        raise FormatError('a regular files directory is required')
    expected_files = {g['name'] for g in groups if not g['meta']['attributes'] & 0x10}
    expected_dirs = {g['name'] for g in groups if g['meta']['attributes'] & 0x10}
    for name in expected_files | expected_dirs:
        expected_dirs.update(str(p) for p in PurePosixPath(name).parents if str(p) != '.')
    snapshot = {}
    found_dirs = set()
    for path in files.rglob('*'):
        name = path.relative_to(files).as_posix()
        if path.is_symlink():
            raise FormatError('symlinks are not accepted in files/: '+name)
        if path.is_dir():
            found_dirs.add(name)
        elif path.is_file():
            stat = path.stat()
            if stat.st_size > 0xffffffff:
                raise FormatError('native files are limited to 4 GiB - 1 byte: '+name)
            snapshot[name] = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        else:
            raise FormatError('unsupported filesystem object: '+name)
    if set(snapshot) != expected_files or found_dirs != expected_dirs:
        raise FormatError('files/ paths differ from the backup; adding, deleting or renaming is not supported')
    return snapshot


def encode_record(meta, content, part, parts, total):
    path = meta['path'].encode('utf-16-le')
    chars = len(path)//2
    if not 1 <= chars <= 256 or len(content) > archive.MAX_CHUNK:
        raise FormatError('rebuilt native record exceeds its limits')
    raw = struct.pack('<6I', 1, meta['id'], part, parts, total, chars) + path
    raw += struct.pack('<IQII', meta['attributes'], meta['modified_ttime'], 0, len(content))
    raw += content + struct.pack('<H', binascii.crc_hqx(content, 0))
    if 176+(len(raw)//8+1)*8 > crypto.MAX_CP:
        raise FormatError('rebuilt native record exceeds CP size limit')
    return raw


def build_backup(root, output, device):
    device = device_name(device)
    root, output = Path(root), Path(output)
    backup = archive.load_backup(root, device, verify_files=False)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(root.resolve()):
        raise ValueError('build output must be a new directory outside the source backup')
    groups, size_basis = original_objects(root, backup)
    before = file_snapshot(root, groups)
    output.parent.mkdir(parents=True, exist_ok=True)
    changes = []
    with tempfile.TemporaryDirectory(prefix='.pdtf-build-', dir=output.parent) as temporary:
        stage = Path(temporary)/'backup'
        stage.mkdir()
        rows = []
        stored_bytes = expanded_bytes = 64
        total_content = 0

        def append_record(raw, envelope):
            row = archive.save_blob(stage, f'records/{len(rows):06d}.bin', raw)
            record = archive.parse_record(raw)
            row.update(envelope=envelope, kind=record['kind'], object_id=record['id'],
                       part=record['part'], parts=record['parts'])
            rows.append(row)

        rows.append(None)
        for group in groups:
            meta = group['meta']
            if meta['attributes'] & 0x10:
                raw = archive.checked_file(root, group['rows'][0])
                append_record(raw, group['rows'][0]['envelope'])
                stored_bytes += len(raw)
                stored_size = struct.unpack_from('<I', raw, 24+len(meta['path'].encode('utf-16-le'))+16)[0]
                expanded_bytes += len(raw)-stored_size
                continue
            source = root/'files'/group['name']
            size = before[group['name']][2]
            with tempfile.TemporaryFile(dir=temporary) as saved, source.open('rb') as incoming:
                hasher = hashlib.sha256()
                copied = 0
                while block := incoming.read(1024*1024):
                    saved.write(block)
                    copied += len(block)
                    if copied > size:
                        raise FormatError('file changed during build: '+group['name'])
                    hasher.update(block)
                if copied != size:
                    raise FormatError('file changed during build: '+group['name'])
                sha256 = hasher.hexdigest()
                total_content += size
                if size == group['size'] and sha256 == group['sha256']:
                    for old_row in group['rows']:
                        raw = archive.checked_file(root, old_row)
                        parsed = archive.parse_record(raw)
                        stored_size = struct.unpack_from('<I', raw, 24+len(meta['path'].encode('utf-16-le'))+16)[0]
                        append_record(raw, old_row['envelope'])
                        stored_bytes += len(raw)
                        expanded_bytes += len(raw)-stored_size+len(parsed['content'])
                else:
                    header = 46+len(meta['path'].encode('utf-16-le'))
                    limit = min(archive.MAX_CHUNK, (crypto.MAX_CP-176)//8*8-1-header)
                    parts = max(1, (size+limit-1)//limit)
                    saved.seek(0)
                    for part in range(1, parts+1):
                        raw = encode_record(meta, saved.read(limit), part, parts, size)
                        append_record(raw, group['rows'][0]['envelope'])
                        stored_bytes += len(raw)
                        expanded_bytes += len(raw)
                    changes.append({'file': 'files/'+group['name'], 'before_size': group['size'],
                                    'before_sha256': group['sha256'], 'size': size, 'sha256': sha256})
        count = len(rows)+1
        info = [2, 0, 1, 1, count, len(groups),
                stored_bytes if size_basis == 'stored' else expanded_bytes, total_content]
        if any(value > 0xffffffff for value in info):
            raise FormatError('rebuilt native summary exceeds 32-bit limits')
        first = archive.save_blob(stage, 'records/000000.bin', struct.pack('<8I', *info))
        first.update(envelope=backup['records'][0]['envelope'], kind=2, object_id=0, part=1, parts=1)
        rows[0] = first
        info[1] = len(groups)+1
        append_record(struct.pack('<8I', *info), backup['records'][-1]['envelope'])
        summary, objects = archive.export_files(stage, rows)
        if file_snapshot(root, groups) != before:
            raise FormatError('files/ changed during build')
        manifest = {'format': backup['format'], 'protocol': backup['protocol'], 'device': device,
                    'pdtf_id': backup['pdtf_id'], 'complete': True, 'decrypted': True,
                    'records': rows, 'objects': objects, 'summary': summary,
                    'rebuilt_from_sha256': archive.digest((root/'backup.json').read_bytes()),
                    'changes': changes}
        write_metadata(stage/'backup.json', manifest)
        archive.load_backup(stage, device)
        stage.replace(output)
    return manifest
