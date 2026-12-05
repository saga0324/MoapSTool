import hashlib
import io
from pathlib import Path, PurePosixPath
import struct
import tempfile

from common.io import read_metadata, write_metadata, invalidate_metadata
from common.progress import track
from crypto.misty1 import FormatError
from crypto.models import device_name
import crypto.sharp_g3_cp as crypto
from function.symbian_archive import checked_file, save_blob, digest, record_path

PROTOCOL = 'sharp-g3-pdtp'
BACKUP_FORMAT = 'SharpG3PdtpTool.backup.v1'
CAPTURE_FORMAT = 'SharpG3PdtpTool.capture.v1'
RESTORE_FORMAT = 'SharpG3PdtpTool.restore.v1'
MAX_RECORD_PLAIN = 0x7F800
MAX_CONTENT_CHUNK = 0x7F000

CATEGORY_NAMES = {
    1: 'SharedDataPA',
    2: 'MangaBookReader',
    3: 'MMContents',
    4: 'WebMailDB',
    5: 'Addressbook',
    6: 'ToruCa',
    7: 'SECommonUI',
    8: 'GPS',
    9: 'SyncMLChangeLog',
    10: 'VoiceMemoMCSI',
    11: 'MemoBook',
    12: 'Schedule',
    13: 'CameraSettings',
    14: 'CallHistory',
    15: 'UICustom',
    16: 'FeliCa',
    17: 'DesktopIcons',
    18: 'Dictionary',
    19: 'MainMenu',
    20: 'DtvChannels',
    21: 'DtvRecHistory',
    22: 'DtvBmlNvram',
    23: 'DtvSdVideo',
    24: 'OperationHistory',
    25: 'StorageMgr',
    26: 'FullBrowser',
    27: 'BVConStorage',
    28: 'Fonts',
    29: 'AgentService',
    30: 'DeviceControl',
    31: 'JavaAppli',
    32: 'EmptyDir',
}


def parse_pa_payload(data: bytes) -> dict:
    """Parse CSHPdtfDLFileManPA Int/Buf SharedData property lists."""
    pos = 0
    total = len(data)
    int_items = []
    buf_items = []

    while True:
        if pos + 4 > total:
            raise FormatError('truncated Sharp G3 PA int property list')
        prop_id = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if prop_id == 0:
            break
        if pos + 4 > total:
            raise FormatError('truncated Sharp G3 PA int property value')
        value = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        int_items.append((prop_id, value))

    while True:
        if pos + 4 > total:
            raise FormatError('truncated Sharp G3 PA buf property list')
        prop_id = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if prop_id == 0:
            break
        if pos + 4 > total:
            raise FormatError('truncated Sharp G3 PA buf property length')
        buf_len = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if pos + buf_len > total:
            raise FormatError('truncated Sharp G3 PA buf property value')
        buf_items.append((prop_id, data[pos:pos + buf_len]))
        pos += buf_len

    if pos != total:
        raise FormatError('unexpected trailing bytes in Sharp G3 PA record')
    return {'int_items': int_items, 'buf_items': buf_items}


def parse_record(plain: bytes) -> dict:
    """Parse and verify SHA-1 integrity of one decrypted Sharp G3 PDTP record."""
    if len(plain) < 28:
        raise FormatError('short Sharp G3 native record')
    category_id = struct.unpack_from('<I', plain, len(plain) - 4)[0]
    category = CATEGORY_NAMES.get(category_id)
    if category is None:
        raise FormatError(f'unsupported Sharp G3 PDTF category: {category_id}')

    if category_id == 1:
        is_last = struct.unpack_from('<I', plain, len(plain) - 8)[0]
        sha1_expected = plain[-28:-8]
        data = plain[:-28]
        if hashlib.sha1(data).digest() != sha1_expected:
            raise FormatError('Sharp G3 PA record SHA-1 mismatch')
        pa = parse_pa_payload(data)
        return {
            'kind': 'pa',
            'category_id': category_id,
            'category': category,
            'is_last': bool(is_last),
            'sha1': sha1_expected.hex(),
            'content': data,
            'pa': pa,
        }

    if len(plain) < 36:
        raise FormatError('short Sharp G3 file record')
    dir_prefix_len, path_len, _ = struct.unpack_from('<3I', plain, len(plain) - 12)
    if path_len == 0:
        if dir_prefix_len != 0 or len(plain) != 36:
            raise FormatError('unexpected payload in Sharp G3 empty category record')
        is_last = struct.unpack_from('<I', plain, 20)[0]
        sha1_expected = plain[:20]
        if hashlib.sha1(b'').digest() != sha1_expected:
            raise FormatError('Sharp G3 empty category record SHA-1 mismatch')
        return {
            'kind': 'empty',
            'category_id': category_id,
            'category': category,
            'is_last': bool(is_last),
            'sha1': sha1_expected.hex(),
            'content': b'',
        }
    if not 1 <= path_len <= 512:
        raise FormatError('Sharp G3 record path length outside bounds')
    pad = (-path_len) % 4
    trailer_len = 20 + 4 + path_len + pad + 12
    if len(plain) < trailer_len:
        raise FormatError('Sharp G3 record trailer exceeds record size')
    path_start = len(plain) - 12 - pad - path_len
    path = plain[path_start:path_start + path_len].decode('latin-1')
    is_last = struct.unpack_from('<I', plain, len(plain) - trailer_len + 20)[0]
    sha1_expected = plain[len(plain) - trailer_len:len(plain) - trailer_len + 20]
    data = plain[:-trailer_len]
    if hashlib.sha1(data).digest() != sha1_expected:
        raise FormatError('Sharp G3 file record SHA-1 mismatch')
    return {
        'kind': 'file',
        'category_id': category_id,
        'category': category,
        'path': path,
        'dir_prefix_len': dir_prefix_len,
        'is_last': bool(is_last),
        'sha1': sha1_expected.hex(),
        'content': data,
    }


def _format_pa_text(int_items, buf_items):
    lines = [f'[INT_ITEMS] count={len(int_items)}']
    for prop_id, value in int_items:
        lines.append(f'0x{prop_id:08X} = 0x{value:08X} ({value})')
    lines.append('')
    lines.append(f'[BUF_ITEMS] count={len(buf_items)}')
    for prop_id, raw in buf_items:
        lines.append(f'0x{prop_id:08X} ({len(raw)} B): {raw.hex()}')
    return '\n'.join(lines) + '\n'


def export_records(root, records):
    """Extract reassembled files and PA properties from decrypted Sharp G3 records."""
    root = Path(root)
    destination = root / 'files'
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('plaintext files directory already exists: ' + str(destination))

    all_int_items = []
    all_buf_items = []
    pa_raw = bytearray()
    objects = []
    seen = set()
    empty_categories = 0
    current = None
    stream = None
    total_bytes = 0

    def close_current():
        nonlocal current, stream, total_bytes
        if current is None:
            return
        cat_id, cat_name, handset_path, cur_rel, hasher, size = current
        stream.close()
        stream = None
        objects.append({
            'file': 'files/' + cur_rel,
            'handset_path': handset_path,
            'category_id': cat_id,
            'category': cat_name,
            'size': size,
            'sha256': hasher.hexdigest(),
        })
        total_bytes += size
        current = None

    with tempfile.TemporaryDirectory(prefix='.files-', dir=root) as temporary:
        stage = Path(temporary) / 'files'
        stage.mkdir()
        try:
            for row in records:
                parsed = parse_record(checked_file(root, row))
                if parsed['kind'] == 'pa':
                    close_current()
                    all_int_items.extend(parsed['pa']['int_items'])
                    all_buf_items.extend(parsed['pa']['buf_items'])
                    pa_raw.extend(parsed['content'])
                    continue
                if parsed['kind'] == 'empty':
                    close_current()
                    empty_categories += 1
                    continue

                rel = record_path(parsed['path'])
                if current is not None and (parsed['category_id'], parsed['path']) != (current[0], current[2]):
                    close_current()
                if current is None:
                    key = rel.lower()
                    if key in seen:
                        raise FormatError('duplicate Sharp G3 file path: ' + rel)
                    seen.add(key)
                    target = stage.joinpath(*PurePosixPath(rel).parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    stream = target.open('xb')
                    current = (parsed['category_id'], parsed['category'], parsed['path'], rel, hashlib.sha256(), 0)

                cat_id, cat_name, handset_path, cur_rel, hasher, size = current
                if parsed['content']:
                    if stream.write(parsed['content']) != len(parsed['content']):
                        raise OSError('short plaintext file write')
                    hasher.update(parsed['content'])
                    size += len(parsed['content'])
                current = (cat_id, cat_name, handset_path, cur_rel, hasher, size)

                if parsed['is_last']:
                    close_current()

            close_current()
            stage.replace(destination)
        finally:
            if stream is not None:
                stream.close()

    pa_summary = None
    if pa_raw or all_int_items or all_buf_items:
        pa_bin_row = save_blob(root, 'pa_properties.bin', bytes(pa_raw))
        (root / 'pa_properties.txt').write_text(
            _format_pa_text(all_int_items, all_buf_items), encoding='utf-8'
        )
        pa_summary = {
            **pa_bin_row,
            'text_file': 'pa_properties.txt',
            'int_items': len(all_int_items),
            'buf_items': len(all_buf_items),
        }

    summary = {
        'files_and_directories': len(objects),
        'content_bytes': total_bytes,
        'pa_int_items': len(all_int_items),
        'pa_buf_items': len(all_buf_items),
        'empty_categories': empty_categories,
    }
    return summary, objects, pa_summary


def unpack_capture(source, output, identity=None, device=None):
    """Decrypt a Sharp G3 PDTP capture directory into plaintext files and backup.json."""
    model = device_name(device)
    source, output = Path(source), Path(output)
    capture = read_metadata(source / 'capture.json')
    if capture.get('protocol') != PROTOCOL or capture.get('get_complete') is not True:
        raise FormatError('Sharp G3 capture does not have a complete Get')
    identity = identity or capture.get('identity')
    if not identity:
        raise FormatError('Sharp G3 unpack requires transfer ID')
    recorded_device = capture.get('device')
    if recorded_device is not None and recorded_device != model:
        raise FormatError('capture device differs from --device')
    if output.resolve() == source.resolve():
        raise FormatError('capture and decrypted backup must differ')

    raw = checked_file(source, {
        'file': capture['stream_file'],
        'size': capture['bytes'],
        'sha256': capture['sha256'],
    })
    output.mkdir(parents=True, exist_ok=True)
    if (output / 'files').exists() or (output / 'files').is_symlink():
        raise FileExistsError('plaintext files directory already exists: ' + str(output / 'files'))
    invalidate_metadata(output / 'backup.json')

    containers = list(crypto.iter_cp(raw))
    rows = []
    for index, blob in enumerate(track(containers, desc='Sharp G3 CP decrypt', total=len(containers))):
        plain = crypto.cps_decode(blob, identity, model)
        parsed = parse_record(plain)
        row = save_blob(output, f'records/{index:06d}.bin', plain)
        row.update(
            cp_sha256=digest(blob),
            kind=parsed['kind'],
            category_id=parsed['category_id'],
            category=parsed['category'],
            is_last=parsed['is_last'],
        )
        if parsed['kind'] == 'file':
            row['handset_path'] = parsed['path']
        rows.append(row)

    summary, objects, pa_summary = export_records(output, rows)
    manifest = {
        'format': BACKUP_FORMAT,
        'protocol': PROTOCOL,
        'device': model,
        'pdtf_id': identity,
        'complete': True,
        'records': rows,
        'objects': objects,
        'pa_summary': pa_summary,
        'summary': summary,
        'source_stream_sha256': capture['sha256'],
        'decrypted': True,
    }
    write_metadata(output / 'backup.json', manifest)
    return manifest


def load_backup(root, device=None, *, verify_files=True):
    """Load and cryptographically verify a decrypted Sharp G3 PDTP backup directory."""
    root = Path(root)
    manifest = read_metadata(root / 'backup.json')
    if (manifest.get('format') != BACKUP_FORMAT or manifest.get('protocol') != PROTOCOL
            or manifest.get('complete') is not True):
        raise FormatError('not a complete decrypted Sharp G3 backup')
    if device is not None and device != manifest['device']:
        raise FormatError('backup device mismatch')
    for row in manifest['records']:
        parsed = parse_record(checked_file(root, row))
        if (parsed['kind'], parsed['category_id'], parsed['is_last']) != (
                row['kind'], row['category_id'], row['is_last']):
            raise FormatError('Sharp G3 record metadata differs from backup manifest')
    if verify_files:
        for row in manifest['objects']:
            checked_file(root, row)
        if manifest.get('pa_summary'):
            checked_file(root, manifest['pa_summary'])
    return manifest


def encode_pa_record(data: bytes, is_last: bool = True) -> bytes:
    """Encode a Sharp G1/G3 PA (category 1) plaintext record with trailing SHA-1."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FormatError('Sharp G3 PA payload must be bytes')
    raw_data = bytes(data)
    parse_pa_payload(raw_data)
    plain = raw_data + hashlib.sha1(raw_data).digest() + struct.pack('<II', 1 if is_last else 0, 1)
    if len(plain) > MAX_RECORD_PLAIN:
        raise FormatError('rebuilt Sharp G3 PA record exceeds buffer limit')
    parse_record(plain)
    return plain


def encode_file_record(category_id: int, path: str, dir_prefix_len: int, content: bytes, is_last: bool) -> bytes:
    """Encode a Sharp G1/G3 native file record matching SHPDTFDLMain.dll trailer layout."""
    if category_id not in CATEGORY_NAMES or category_id == 1:
        raise FormatError(f'unsupported Sharp G3 file category: {category_id}')
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise FormatError('Sharp G3 file content must be bytes')
    if not isinstance(path, str):
        raise FormatError('Sharp G3 handset path must be a string')
    try:
        path_bytes = path.encode('latin-1')
    except UnicodeEncodeError as exc:
        raise FormatError('Sharp G3 handset path is not latin-1 representable') from exc
    if not 1 <= len(path_bytes) <= 512:
        raise FormatError('Sharp G3 record path length outside bounds')
    if not 0 <= dir_prefix_len <= len(path_bytes):
        raise FormatError('Sharp G3 dir_prefix_len outside path bounds')
    body = bytes(content)
    pad = (-len(path_bytes)) % 4
    trailer = (
        hashlib.sha1(body).digest()
        + struct.pack('<I', 1 if is_last else 0)
        + path_bytes
        + (b'\x00' * pad)
        + struct.pack('<3I', dir_prefix_len, len(path_bytes), category_id)
    )
    plain = body + trailer
    if len(plain) > MAX_RECORD_PLAIN:
        raise FormatError('rebuilt Sharp G3 file record exceeds buffer limit')
    parse_record(plain)
    return plain


def encode_empty_record(category_id: int, is_last: bool = True) -> bytes:
    """Encode a 36-byte Sharp G1/G3 empty-category marker record."""
    if category_id not in CATEGORY_NAMES or category_id == 1:
        raise FormatError(f'unsupported Sharp G3 empty category: {category_id}')
    plain = hashlib.sha1(b'').digest() + struct.pack('<IIII', 1 if is_last else 0, 0, 0, category_id)
    parse_record(plain)
    return plain


def _original_items(root: Path, backup: dict):
    """Group and validate existing plaintext records in original handset order."""
    items = []
    current_file = None
    seen_files = set()
    pa_count = 0

    def close_file():
        nonlocal current_file
        if current_file is None:
            return
        current_file['sha256'] = current_file.pop('hasher').hexdigest()
        items.append(current_file)
        current_file = None

    for row in backup['records']:
        parsed = parse_record(checked_file(root, row))
        if parsed['kind'] == 'pa':
            close_file()
            pa_count += 1
            if items and items[-1]['kind'] == 'pa':
                items[-1]['rows'].append(row)
                items[-1]['content'].extend(parsed['content'])
                items[-1]['is_last'] = parsed['is_last']
            else:
                items.append({
                    'kind': 'pa',
                    'rows': [row],
                    'content': bytearray(parsed['content']),
                    'is_last': parsed['is_last'],
                })
            continue
        if parsed['kind'] == 'empty':
            close_file()
            items.append({
                'kind': 'empty',
                'row': row,
                'category_id': parsed['category_id'],
                'is_last': parsed['is_last'],
            })
            continue

        rel = record_path(parsed['path'])
        if current_file is not None and (parsed['category_id'], parsed['path']) != (
                current_file['category_id'], current_file['path']):
            close_file()
        if current_file is None:
            key = rel.lower()
            if key in seen_files:
                raise FormatError('duplicate Sharp G3 file path: ' + rel)
            seen_files.add(key)
            current_file = {
                'kind': 'file',
                'category_id': parsed['category_id'],
                'category': parsed['category'],
                'path': parsed['path'],
                'dir_prefix_len': parsed['dir_prefix_len'],
                'name': rel,
                'rows': [],
                'size': 0,
                'hasher': hashlib.sha256(),
                'is_last': False,
            }
        elif current_file['is_last']:
            raise FormatError('unexpected continuation after Sharp G3 is_last record: ' + rel)

        current_file['rows'].append(row)
        current_file['size'] += len(parsed['content'])
        current_file['hasher'].update(parsed['content'])
        current_file['is_last'] = parsed['is_last']

    close_file()

    expected = {
        f"files/{it['name']}": (it['size'], it['sha256'], it['category_id'], it['path'])
        for it in items if it['kind'] == 'file'
    }
    actual = {
        row['file']: (row['size'], row['sha256'], row['category_id'], row['handset_path'])
        for row in backup['objects']
    }
    if actual != expected or len(actual) != len(backup['objects']):
        raise FormatError('exported Sharp G3 manifest differs from native records')
    expected_files = {it['name'] for it in items if it['kind'] == 'file'}
    return items, expected_files, pa_count


def _file_snapshot(root: Path, expected_files: set):
    """Snapshot files/ layout and stat metadata; reject added/deleted/renamed paths or symlinks."""
    files = root / 'files'
    if files.is_symlink() or not files.is_dir():
        raise FormatError('a regular files directory is required')
    expected_dirs = set()
    for name in expected_files:
        expected_dirs.update(str(p) for p in PurePosixPath(name).parents if str(p) != '.')
    snapshot = {}
    found_dirs = set()
    for path in files.rglob('*'):
        name = path.relative_to(files).as_posix()
        if path.is_symlink():
            raise FormatError('symlinks are not accepted in files/: ' + name)
        if path.is_dir():
            found_dirs.add(name)
        elif path.is_file():
            stat = path.stat()
            if stat.st_size > 0xFFFFFFFF:
                raise FormatError('native files are limited to 4 GiB - 1 byte: ' + name)
            snapshot[name] = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        else:
            raise FormatError('unsupported filesystem object: ' + name)
    if set(snapshot) != expected_files or found_dirs != expected_dirs:
        raise FormatError('files/ paths differ from the backup; adding, deleting or renaming is not supported')
    return snapshot


def build_backup(root, output, device):
    """Rebuild a decrypted Sharp G1/G3 backup after edits to files/ or pa_properties.bin."""
    model = device_name(device)
    root, output = Path(root), Path(output)
    backup = load_backup(root, model, verify_files=False)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(root.resolve()):
        raise ValueError('build output must be a new directory outside the source backup')

    items, expected_files, pa_count = _original_items(root, backup)
    before = _file_snapshot(root, expected_files)
    changes = []

    new_pa_record = None
    pa_summary = backup.get('pa_summary')
    if pa_summary:
        pa_path = root / pa_summary['file']
        if pa_path.is_symlink() or not pa_path.is_file():
            raise FormatError('PA binary file missing or symlink: ' + pa_summary['file'])
        pa_bytes = pa_path.read_bytes()
        pa_sha = digest(pa_bytes)
        if len(pa_bytes) != pa_summary['size'] or pa_sha != pa_summary['sha256']:
            if pa_count != 1:
                raise FormatError('modifying multi-record PA backups is not supported')
            pa_item = next(it for it in items if it['kind'] == 'pa')
            new_pa_record = encode_pa_record(pa_bytes, is_last=pa_item['is_last'])
            changes.append({
                'file': pa_summary['file'],
                'before_size': pa_summary['size'],
                'before_sha256': pa_summary['sha256'],
                'size': len(pa_bytes),
                'sha256': pa_sha,
            })

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.pdtp-build-', dir=output.parent) as temporary:
        stage = Path(temporary) / 'backup'
        stage.mkdir()
        rows = []

        def append_plain(plain: bytes):
            parsed = parse_record(plain)
            row = save_blob(stage, f'records/{len(rows):06d}.bin', plain)
            row.update(
                kind=parsed['kind'],
                category_id=parsed['category_id'],
                category=parsed['category'],
                is_last=parsed['is_last'],
            )
            if parsed['kind'] == 'file':
                row['handset_path'] = parsed['path']
            rows.append(row)

        for item in items:
            if item['kind'] == 'empty':
                append_plain(checked_file(root, item['row']))
                continue
            if item['kind'] == 'pa':
                if new_pa_record is not None:
                    append_plain(new_pa_record)
                else:
                    for old_row in item['rows']:
                        append_plain(checked_file(root, old_row))
                continue

            source = root / 'files' / item['name']
            size = before[item['name']][2]
            with tempfile.TemporaryFile(dir=temporary) as saved, source.open('rb') as incoming:
                hasher = hashlib.sha256()
                copied = 0
                while block := incoming.read(1024 * 1024):
                    saved.write(block)
                    copied += len(block)
                    if copied > size:
                        raise FormatError('file changed during build: ' + item['name'])
                    hasher.update(block)
                if copied != size:
                    raise FormatError('file changed during build: ' + item['name'])
                sha256 = hasher.hexdigest()

                if size == item['size'] and sha256 == item['sha256']:
                    for old_row in item['rows']:
                        append_plain(checked_file(root, old_row))
                else:
                    num_chunks = max(1, (size + MAX_CONTENT_CHUNK - 1) // MAX_CONTENT_CHUNK)
                    saved.seek(0)
                    for chunk_idx in range(num_chunks):
                        chunk = saved.read(MAX_CONTENT_CHUNK)
                        chunk_is_last = item['is_last'] if (chunk_idx == num_chunks - 1) else False
                        plain = encode_file_record(
                            item['category_id'],
                            item['path'],
                            item['dir_prefix_len'],
                            chunk,
                            chunk_is_last,
                        )
                        append_plain(plain)
                    changes.append({
                        'file': 'files/' + item['name'],
                        'before_size': item['size'],
                        'before_sha256': item['sha256'],
                        'size': size,
                        'sha256': sha256,
                    })

        summary, objects, pa_summary_out = export_records(stage, rows)
        if _file_snapshot(root, expected_files) != before:
            raise FormatError('files/ changed during build')
        manifest = {
            'format': BACKUP_FORMAT,
            'protocol': PROTOCOL,
            'device': model,
            'pdtf_id': backup['pdtf_id'],
            'complete': True,
            'records': rows,
            'objects': objects,
            'pa_summary': pa_summary_out,
            'summary': summary,
            'rebuilt_from_sha256': digest((root / 'backup.json').read_bytes()),
            'changes': changes,
            'decrypted': True,
        }
        write_metadata(stage / 'backup.json', manifest)
        load_backup(stage, model)
        stage.replace(output)
    return manifest


def prepare_restore(root, output, identity=None, device=None):
    """Encrypt every native record in a Sharp G1/G3 backup into a validated restore plan."""
    model = device_name(device)
    root, output = Path(root), Path(output)
    backup = load_backup(root, model)
    identity = identity or backup.get('pdtf_id')
    if not identity:
        raise FormatError('Sharp PDTP prepare-restore requires transfer ID')
    if root.resolve() == output.resolve():
        raise FormatError('backup and restore-plan directories must differ')
    output.mkdir(parents=True, exist_ok=True)
    invalidate_metadata(output / 'restore.json')

    rows = []
    hasher = hashlib.sha256()
    with (output / 'restore-stream.partial.bin').open('wb') as stream:
        for row in track(backup['records'], desc='Sharp G3 CP repack', unit='record'):
            plain = checked_file(root, row)
            blob = crypto.cps_encode(plain, identity, model)
            if crypto.cps_decode(blob, identity, model) != plain:
                raise FormatError('Sharp G3 CP restore roundtrip mismatch')
            offset = stream.tell()
            stream.write(blob)
            hasher.update(blob)
            rows.append({
                'offset': offset,
                'size': len(blob),
                'sha256': digest(blob),
                'plain_size': len(plain),
                'plain_sha256': digest(plain),
            })
    (output / 'restore-stream.partial.bin').replace(output / 'restore-stream.bin')
    plan = {
        'format': RESTORE_FORMAT,
        'protocol': PROTOCOL,
        'device': model,
        'pdtf_id': identity,
        'validated': True,
        'stream_file': 'restore-stream.bin',
        'bytes': (output / 'restore-stream.bin').stat().st_size,
        'sha256': hasher.hexdigest(),
        'records': rows,
        'source_backup_sha256': digest((root / 'backup.json').read_bytes()),
    }
    write_metadata(output / 'restore.json', plan)
    return plan


def validate_plan(root, device=None, *, decrypt=True):
    """Validate a Sharp G1/G3 encrypted restore-plan stream and its record index."""
    device_name(device)
    root = Path(root)
    plan = read_metadata(root / 'restore.json')
    if (plan.get('format') != RESTORE_FORMAT or plan.get('protocol') != PROTOCOL
            or plan.get('validated') is not True):
        raise FormatError('not a Sharp G3 restore plan')
    if device is not None and plan['device'] != device:
        raise FormatError('restore-plan device mismatch')
    blob = checked_file(root, {'file': plan['stream_file'], 'size': plan['bytes'], 'sha256': plan['sha256']})
    offset = 0
    count = 0
    for cp, row in zip(
        track(crypto.iter_cp(io.BytesIO(blob)), desc='Sharp G3 restore check', total=len(plan['records'])),
        plan['records'],
        strict=True,
    ):
        if offset != row['offset'] or len(cp) != row['size'] or digest(cp) != row['sha256']:
            raise FormatError('Sharp G3 restore CP index/hash mismatch')
        info = crypto.cp_info(cp)
        if info['plain_size'] != row['plain_size']:
            raise FormatError('Sharp G3 restore CP plaintext size mismatch')
        if decrypt:
            plain = crypto.cps_decode(cp, plan['pdtf_id'], plan['device'])
            if digest(plain) != row['plain_sha256']:
                raise FormatError('Sharp G3 restore plaintext hash mismatch')
            parse_record(plain)
        offset += len(cp)
        count += 1
    if count != len(plan['records']) or offset != len(blob):
        raise FormatError('Sharp G3 restore stream index incomplete')
    return plan
