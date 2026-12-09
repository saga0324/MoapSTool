import hashlib
import io
from pathlib import Path, PurePosixPath
import struct
import tempfile

from common.io import read_metadata, write_metadata, invalidate_metadata
from common.progress import track
from crypto.misty1 import FormatError
from crypto.models import device_name
import crypto.sony_g2_cp as crypto
from function.symbian_archive import checked_file, save_blob, digest, record_path

PROTOCOL = 'sony-g2-pdtf'
BACKUP_FORMAT = 'SonyG2PdtfTool.backup.v1'
CAPTURE_FORMAT = 'SonyG2PdtfTool.capture.v1'
RESTORE_FORMAT = 'SonyG2PdtfTool.restore.v1'

DEFAULT_MAX_BATCH_BYTES = 0x200000
MAX_UNCOMPRESSED_CHUNK = 921600
MAX_DECOMPRESSED_RECORD = 0x100000

_SYMBIAN_EPOCH_UNIX_US = 62167219200000000
_DEFAULT_FILE_ATTRIB = 0x20
_DEFAULT_DIR_ATTRIB = 0x10

_LZSS_N = 4096
_LZSS_F = 18
_LZSS_THRESHOLD = 2
_LZSS_INIT_R = _LZSS_N - _LZSS_F


def lzss_decompress(data: bytes, *, max_output: int = MAX_DECOMPRESSED_RECORD) -> bytes:
    if not data:
        return b''
    ring = bytearray(_LZSS_N)
    r = _LZSS_INIT_R
    out = bytearray()
    pos = 0
    total = len(data)
    flags = 0

    while True:
        flags >>= 1
        if (flags & 0x100) == 0:
            if pos >= total:
                break
            flags = data[pos] | 0xFF00
            pos += 1
        if flags & 1:
            if pos >= total:
                break
            ch = data[pos]
            pos += 1
            if len(out) >= max_output:
                raise FormatError('Sony G2 LZSS decompressed output exceeds limit')
            out.append(ch)
            ring[r] = ch
            r = (r + 1) & 0xFFF
        else:
            if pos + 2 > total:
                break
            b0 = data[pos]
            b1 = data[pos + 1]
            pos += 2
            match_pos = b0 | ((b1 & 0xF0) << 4)
            match_len = (b1 & 0x0F) + _LZSS_THRESHOLD + 1
            if len(out) + match_len > max_output:
                raise FormatError('Sony G2 LZSS decompressed output exceeds limit')
            for k in range(match_len):
                ch = ring[(match_pos + k) & 0xFFF]
                out.append(ch)
                ring[r] = ch
                r = (r + 1) & 0xFFF
    return bytes(out)


def lzss_compress(data: bytes) -> bytes:
    if not data:
        return b''
    src = memoryview(data)
    src_len = len(src)
    ring = bytearray(_LZSS_N)
    r = _LZSS_INIT_R

    head: dict[bytes, list[int]] = {}
    out = bytearray()
    code_buf = bytearray(17)
    code_buf[0] = 0
    code_ptr = 1
    mask = 1
    idx = 0

    def record_trigram(stream_idx: int):
        if stream_idx + 2 < src_len:
            key = bytes(src[stream_idx:stream_idx + 3])
            bucket = head.get(key)
            if bucket is None:
                head[key] = [stream_idx]
            else:
                bucket.append(stream_idx)
                if len(bucket) > 32:
                    del bucket[:-32]

    while idx < src_len:
        best_len = 0
        best_ring_pos = 0
        max_len = min(_LZSS_F, src_len - idx)

        if max_len >= 3:
            key = bytes(src[idx:idx + 3])
            bucket = head.get(key)
            if bucket:
                for cand_stream in reversed(bucket):
                    dist = idx - cand_stream
                    if dist <= 0 or dist >= _LZSS_N:
                        continue
                    cand_ring = (_LZSS_INIT_R + cand_stream) & 0xFFF
                    mlen = 0
                    while mlen < max_len:
                        if mlen < dist:
                            b = ring[(cand_ring + mlen) & 0xFFF]
                        else:
                            b = src[idx + mlen - dist]
                        if b != src[idx + mlen]:
                            break
                        mlen += 1
                    if mlen > best_len:
                        best_len = mlen
                        best_ring_pos = cand_ring
                        if best_len == max_len:
                            break
            if best_len < max_len and src[idx] == 0 and src[idx + 1] == 0 and src[idx + 2] == 0:
                if idx < _LZSS_INIT_R - _LZSS_F:
                    zlen = 3
                    while zlen < max_len and src[idx + zlen] == 0:
                        zlen += 1
                    if zlen > best_len:
                        best_len = zlen
                        best_ring_pos = _LZSS_INIT_R - _LZSS_F

        if best_len >= 3:
            code_buf[code_ptr] = best_ring_pos & 0xFF
            code_buf[code_ptr + 1] = ((best_ring_pos >> 4) & 0xF0) | ((best_len - 3) & 0x0F)
            code_ptr += 2
            step = best_len
        else:
            code_buf[0] |= mask
            code_buf[code_ptr] = src[idx]
            code_ptr += 1
            step = 1

        mask = (mask << 1) & 0xFF
        if mask == 0:
            out.extend(code_buf[:code_ptr])
            code_buf[0] = 0
            code_ptr = 1
            mask = 1

        for _ in range(step):
            record_trigram(idx)
            ring[r] = src[idx]
            r = (r + 1) & 0xFFF
            idx += 1

    if code_ptr > 1:
        out.extend(code_buf[:code_ptr])
    return bytes(out)


def batch_checksum(payload: bytes) -> int:
    return sum(payload) & 0xFFFF


def parse_record_at(buf: bytes, offset: int) -> tuple[dict, int]:
    total = len(buf)
    if offset + 19 > total:
        raise FormatError('truncated Sony G2 FileMng record header')
    seq_flags, is_final, attribs, mtime, dir_len = struct.unpack_from('<HBIQI', buf, offset)
    pos = offset + 19
    if pos + dir_len + 4 > total:
        raise FormatError('truncated Sony G2 FileMng dir field')
    dir_raw = buf[pos:pos + dir_len]
    pos += dir_len
    name_len = struct.unpack_from('<I', buf, pos)[0]
    pos += 4
    if pos + name_len + 4 > total:
        raise FormatError('truncated Sony G2 FileMng name field')
    name_raw = buf[pos:pos + name_len]
    pos += name_len
    data_len = struct.unpack_from('<I', buf, pos)[0]
    pos += 4
    if pos + data_len > total:
        raise FormatError('truncated Sony G2 FileMng data field')
    compressed = buf[pos:pos + data_len]
    pos += data_len

    try:
        dir_str = dir_raw.decode('cp932')
        name_str = name_raw.decode('cp932')
    except UnicodeDecodeError as exc:
        raise FormatError('invalid Shift-JIS (cp932) path in Sony G2 record') from exc

    is_dir = (name_len == 0)
    if is_dir:
        if data_len != 0:
            raise FormatError('Sony G2 directory record has unexpected payload data')
        content = b''
        full_path = dir_str
    else:
        content = lzss_decompress(compressed) if data_len else b''
        if dir_str and not dir_str.endswith('\\'):
            full_path = dir_str + '\\' + name_str
        else:
            full_path = dir_str + name_str

    more_flag = bool(seq_flags & 0x8000)
    chunk_index = seq_flags & 0x7FFF
    return {
        'kind': 'dir' if is_dir else 'file',
        'seq_flags': seq_flags,
        'more': more_flag,
        'chunk_index': chunk_index,
        'is_final': bool(is_final),
        'attributes': attribs,
        'modified_ttime': mtime,
        'dir': dir_str,
        'name': name_str,
        'path': full_path,
        'compressed_size': data_len,
        'content': content,
    }, pos


def encode_record(dir_str: str, name_str: str, content: bytes, *,
                  attributes: int = 0, modified_ttime: int = 0,
                  chunk_index: int = 0, is_final: bool = True) -> bytes:
    if not 0 <= chunk_index <= 0x7FFF:
        raise FormatError('Sony G2 chunk index exceeds 15-bit limit')
    try:
        dir_bytes = dir_str.encode('cp932')
        name_bytes = name_str.encode('cp932')
    except UnicodeEncodeError as exc:
        raise FormatError('Sony G2 path cannot be encoded in Shift-JIS (cp932)') from exc

    if not name_bytes:
        if content:
            raise FormatError('Sony G2 directory record cannot carry file data')
        seq_flags = 0
        final_byte = 1
        compressed = b''
    else:
        seq_flags = chunk_index if is_final else (chunk_index | 0x8000)
        final_byte = 1 if is_final else 0
        compressed = lzss_compress(bytes(content)) if content else b''

    return (
        struct.pack('<HBIQI', seq_flags, final_byte, attributes & 0xFFFFFFFF,
                    modified_ttime & 0xFFFFFFFFFFFFFFFF, len(dir_bytes))
        + dir_bytes
        + struct.pack('<I', len(name_bytes))
        + name_bytes
        + struct.pack('<I', len(compressed))
        + compressed
    )


def parse_batch(plain: bytes) -> list[dict]:
    if len(plain) < 6:
        raise FormatError('truncated Sony G2 CP batch')
    payload_len = struct.unpack_from('<I', plain, 0)[0]
    if len(plain) != payload_len + 6:
        raise FormatError(
            f'Sony G2 CP batch length mismatch: header={payload_len}, actual={len(plain) - 6}'
        )
    body = plain[4:4 + payload_len]
    expected_sum = struct.unpack_from('<H', plain, 4 + payload_len)[0]
    actual_sum = batch_checksum(body)
    if actual_sum != expected_sum:
        raise FormatError(
            f'Sony G2 CP batch checksum mismatch: expected 0x{expected_sum:04X}, got 0x{actual_sum:04X}'
        )
    records = []
    pos = 0
    while pos < len(body):
        rec, pos = parse_record_at(body, pos)
        records.append(rec)
    return records


def encode_batch(encoded_records: list[bytes]) -> bytes:
    body = b''.join(encoded_records)
    return struct.pack('<I', len(body)) + body + struct.pack('<H', batch_checksum(body))


def export_batches(root, batch_rows):
    root = Path(root)
    destination = root / 'files'
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('plaintext files directory already exists: ' + str(destination))

    objects = []
    directories = []
    seen_files = set()
    seen_dirs = set()
    current = None
    stream = None
    total_bytes = 0
    total_records = 0

    def close_current():
        nonlocal current, stream, total_bytes
        if current is None:
            return
        handset_path, dir_str, name_str, cur_rel, attribs, mtime, hasher, size, _ = current
        stream.close()
        stream = None
        objects.append({
            'file': 'files/' + cur_rel,
            'handset_path': handset_path,
            'dir': dir_str,
            'name': name_str,
            'attributes': attribs,
            'modified_ttime': mtime,
            'size': size,
            'sha256': hasher.hexdigest(),
        })
        total_bytes += size
        current = None

    with tempfile.TemporaryDirectory(prefix='.files-', dir=root) as temporary:
        stage = Path(temporary) / 'files'
        stage.mkdir()
        try:
            for row in batch_rows:
                recs = parse_batch(checked_file(root, row))
                for rec in recs:
                    total_records += 1
                    if rec['kind'] == 'dir':
                        close_current()
                        rel = record_path(rec['path'])
                        target = stage.joinpath(*PurePosixPath(rel).parts)
                        target.mkdir(parents=True, exist_ok=True)
                        key = rel.lower()
                        if key not in seen_dirs:
                            seen_dirs.add(key)
                            directories.append({
                                'path': 'files/' + rel,
                                'handset_path': rec['path'],
                                'dir': rec['dir'],
                                'attributes': rec['attributes'],
                                'modified_ttime': rec['modified_ttime'],
                            })
                        continue

                    rel = record_path(rec['path'])
                    if rec['chunk_index'] == 0:
                        if current is not None:
                            raise FormatError('Sony G2 split file interrupted before final chunk: ' + current[0])
                        key = rel.lower()
                        if key in seen_files:
                            raise FormatError('duplicate Sony G2 file path: ' + rel)
                        seen_files.add(key)
                        target = stage.joinpath(*PurePosixPath(rel).parts)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        stream = target.open('xb')
                        current = (
                            rec['path'], rec['dir'], rec['name'], rel,
                            rec['attributes'], rec['modified_ttime'],
                            hashlib.sha256(), 0, 0,
                        )
                    else:
                        if current is None or current[0] != rec['path'] or rec['chunk_index'] != current[8]:
                            raise FormatError('unexpected Sony G2 continuation chunk for ' + rec['path'])

                    handset_path, dir_str, name_str, cur_rel, attribs, mtime, hasher, size, expected_chunk = current
                    if rec['content']:
                        if stream.write(rec['content']) != len(rec['content']):
                            raise OSError('short plaintext file write')
                        hasher.update(rec['content'])
                        size += len(rec['content'])
                    current = (handset_path, dir_str, name_str, cur_rel, attribs, mtime, hasher, size, expected_chunk + 1)

                    if rec['is_final']:
                        close_current()

            if current is not None:
                raise FormatError('Sony G2 backup ended with an incomplete split file: ' + current[0])
            stage.replace(destination)
        finally:
            if stream is not None:
                stream.close()

    summary = {
        'files_and_directories': len(objects) + len(directories),
        'files': len(objects),
        'directories': len(directories),
        'native_records': total_records,
        'content_bytes': total_bytes,
    }
    return summary, objects, directories


def unpack_capture(source, output, identity=None, device=None):
    model = device_name(device)
    source, output = Path(source), Path(output)
    capture = read_metadata(source / 'capture.json')
    if capture.get('protocol') != PROTOCOL or capture.get('get_complete') is not True:
        raise FormatError('Sony G2 capture does not have a complete Get')
    identity = identity or capture.get('identity')
    if not identity:
        raise FormatError('Sony G2 unpack requires transfer ID')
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
    for index, blob in enumerate(track(containers, desc='Sony G2 CP decrypt', total=len(containers))):
        plain = crypto.cps_decode(blob, identity, model)
        recs = parse_batch(plain)
        row = save_blob(output, f'records/{index:06d}.bin', plain)
        row.update(
            cp_sha256=digest(blob),
            record_count=len(recs),
        )
        rows.append(row)

    summary, objects, directories = export_batches(output, rows)
    manifest = {
        'format': BACKUP_FORMAT,
        'protocol': PROTOCOL,
        'device': model,
        'pdtf_id': identity,
        'complete': True,
        'records': rows,
        'objects': objects,
        'directories': directories,
        'summary': summary,
        'source_stream_sha256': capture['sha256'],
        'decrypted': True,
    }
    write_metadata(output / 'backup.json', manifest)
    return manifest


def load_backup(root, device=None, *, verify_files=True):
    root = Path(root)
    manifest = read_metadata(root / 'backup.json')
    if (manifest.get('format') != BACKUP_FORMAT or manifest.get('protocol') != PROTOCOL
            or manifest.get('complete') is not True):
        raise FormatError('not a complete decrypted Sony G2 backup')
    if device is not None and device != manifest['device']:
        raise FormatError('backup device mismatch')
    for row in manifest['records']:
        recs = parse_batch(checked_file(root, row))
        if row.get('record_count') is not None and len(recs) != row['record_count']:
            raise FormatError('Sony G2 batch record count differs from backup manifest')
    if verify_files:
        for row in manifest['objects']:
            checked_file(root, row)
    return manifest


def _original_items(root: Path, backup: dict):
    items = []
    current = None
    seen_files = set()

    def close_file():
        nonlocal current
        if current is None:
            return
        current.pop('next_chunk')
        current['sha256'] = current.pop('hasher').hexdigest()
        items.append(current)
        current = None

    for row in backup['records']:
        recs = parse_batch(checked_file(root, row))
        for rec in recs:
            if rec['kind'] == 'dir':
                close_file()
                items.append({
                    'kind': 'dir',
                    'dir': rec['dir'],
                    'path': rec['path'],
                    'rel': record_path(rec['path']),
                    'attributes': rec['attributes'],
                    'modified_ttime': rec['modified_ttime'],
                    'raw_record': encode_record(
                        rec['dir'], '', b'',
                        attributes=rec['attributes'],
                        modified_ttime=rec['modified_ttime'],
                    ),
                })
                continue

            rel = record_path(rec['path'])
            if rec['chunk_index'] == 0:
                if current is not None:
                    raise FormatError('Sony G2 split file interrupted before final chunk: ' + current['path'])
                key = rel.lower()
                if key in seen_files:
                    raise FormatError('duplicate Sony G2 file path: ' + rel)
                seen_files.add(key)
                current = {
                    'kind': 'file',
                    'dir': rec['dir'],
                    'name': rec['name'],
                    'path': rec['path'],
                    'rel': rel,
                    'attributes': rec['attributes'],
                    'modified_ttime': rec['modified_ttime'],
                    'size': 0,
                    'hasher': hashlib.sha256(),
                    'chunks': [],
                    'next_chunk': 0,
                }
            elif current is None or current['path'] != rec['path'] or rec['chunk_index'] != current['next_chunk']:
                raise FormatError('unexpected Sony G2 continuation chunk for ' + rec['path'])
            current['size'] += len(rec['content'])
            current['hasher'].update(rec['content'])
            current['chunks'].append(rec)
            current['next_chunk'] += 1
            if rec['is_final']:
                close_file()

    if current is not None:
        raise FormatError('incomplete split file in Sony G2 backup: ' + current['path'])

    expected = {
        f"files/{it['rel']}": (it['size'], it['sha256'], it['path'])
        for it in items if it['kind'] == 'file'
    }
    actual = {
        row['file']: (row['size'], row['sha256'], row['handset_path'])
        for row in backup['objects']
    }
    if actual != expected or len(actual) != len(backup['objects']):
        raise FormatError('exported Sony G2 manifest differs from native records')
    expected_files = {it['rel'] for it in items if it['kind'] == 'file'}
    expected_dirs = {it['rel'] for it in items if it['kind'] == 'dir'}
    return items, expected_files, expected_dirs


def _unix_ns_to_symbian_ttime(mtime_ns: int) -> int:
    return max(0, _SYMBIAN_EPOCH_UNIX_US + mtime_ns // 1000)


def rel_to_handset_file(rel: str) -> tuple[str, str]:
    parts = PurePosixPath(rel).parts
    if len(parts) < 2:
        raise FormatError(f'files/ path must live under a drive directory (<drive>/<name>): {rel}')
    drive = parts[0]
    if len(drive) != 1 or not drive.isascii() or not drive.isalpha():
        raise FormatError(f'top-level folder under files/ must be a single Symbian drive letter: {rel}')
    for seg in parts[1:]:
        if seg in ('', '.', '..') or ':' in seg or '\\' in seg or '/' in seg or '\x00' in seg:
            raise FormatError(f'unsafe path segment in files/: {rel}')
    sub_dirs = parts[1:-1]
    name_str = parts[-1]
    dir_str = f'{drive.upper()}:\\' + (('\\'.join(sub_dirs) + '\\') if sub_dirs else '')
    return dir_str, name_str


def rel_to_handset_dir(rel: str) -> str:
    parts = PurePosixPath(rel).parts
    if len(parts) < 2:
        raise FormatError(f'directory path must include drive and folder name: {rel}')
    drive = parts[0]
    if len(drive) != 1 or not drive.isascii() or not drive.isalpha():
        raise FormatError(f'top-level folder under files/ must be a single Symbian drive letter: {rel}')
    for seg in parts[1:]:
        if seg in ('', '.', '..') or ':' in seg or '\\' in seg or '/' in seg or '\x00' in seg:
            raise FormatError(f'unsafe directory segment in files/: {rel}')
    return f'{drive.upper()}:\\' + '\\'.join(parts[1:]) + '\\'


def _scan_files_tree(root: Path):
    files = root / 'files'
    if files.is_symlink() or not files.is_dir():
        raise FormatError('a regular files directory is required')
    file_stats = {}
    dir_stats = {}
    seen_file_keys = {}
    seen_dir_keys = {}
    for path in sorted(files.rglob('*'), key=lambda p: p.relative_to(files).as_posix().lower()):
        name = path.relative_to(files).as_posix()
        if path.is_symlink():
            raise FormatError('symlinks are not accepted in files/: ' + name)
        parts = PurePosixPath(name).parts
        drive = parts[0]
        if len(drive) != 1 or not drive.isascii() or not drive.isalpha():
            raise FormatError('top-level entry under files/ must be a single Symbian drive letter: ' + name)
        if path.is_dir():
            key = name.lower()
            if key in seen_dir_keys:
                raise FormatError(f'case-colliding directory paths in files/: {seen_dir_keys[key]} vs {name}')
            seen_dir_keys[key] = name
            st = path.stat()
            dir_stats[name] = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)
        elif path.is_file():
            if len(parts) < 2:
                raise FormatError('files cannot be placed directly under files/; place them inside a drive folder (e.g. files/c/...): ' + name)
            key = name.lower()
            if key in seen_file_keys:
                raise FormatError(f'case-colliding file paths in files/: {seen_file_keys[key]} vs {name}')
            seen_file_keys[key] = name
            st = path.stat()
            if st.st_size > 0xFFFFFFFF:
                raise FormatError('native files are limited to 4 GiB - 1 byte: ' + name)
            file_stats[name] = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        else:
            raise FormatError('unsupported filesystem object: ' + name)
    return file_stats, dir_stats


def _encode_file_chunks(dir_str: str, name_str: str, data: bytes, *,
                        attributes: int, modified_ttime: int) -> list[bytes]:
    num_chunks = max(1, (len(data) + MAX_UNCOMPRESSED_CHUNK - 1) // MAX_UNCOMPRESSED_CHUNK)
    out = []
    for chunk_idx in range(num_chunks):
        chunk = data[chunk_idx * MAX_UNCOMPRESSED_CHUNK:(chunk_idx + 1) * MAX_UNCOMPRESSED_CHUNK]
        out.append(encode_record(
            dir_str,
            name_str,
            chunk,
            attributes=attributes,
            modified_ttime=modified_ttime,
            chunk_index=chunk_idx,
            is_final=(chunk_idx == num_chunks - 1),
        ))
    return out


def build_backup(root, output, device, *, max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES):
    if max_batch_bytes < 7:
        raise ValueError('max_batch_bytes must be at least 7')
    batch_limit = min(max_batch_bytes, crypto.MAX_PLAIN)
    model = device_name(device)
    root, output = Path(root), Path(output)
    backup = load_backup(root, model, verify_files=False)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(root.resolve()):
        raise ValueError('build output must be a new directory outside the source backup')

    items, _expected_files, _explicit_dirs = _original_items(root, backup)
    before_files, before_dirs = _scan_files_tree(root)

    disk_file_by_key = {rel.lower(): rel for rel in before_files}
    disk_dir_by_key = {rel.lower(): rel for rel in before_dirs}

    non_empty_dir_keys = set()
    for rel in before_files:
        for p in PurePosixPath(rel).parents:
            if str(p) != '.':
                non_empty_dir_keys.add(str(p).lower())
    for rel in before_dirs:
        for p in PurePosixPath(rel).parents:
            if str(p) != '.':
                non_empty_dir_keys.add(str(p).lower())

    changes = []
    encoded_records = []
    handled_file_keys = set()
    handled_dir_keys = set()

    for item in items:
        key = item['rel'].lower()
        if item['kind'] == 'dir':
            if key in disk_dir_by_key:
                handled_dir_keys.add(key)
                encoded_records.append(item['raw_record'])
            else:
                changes.append({
                    'action': 'deleted',
                    'kind': 'dir',
                    'file': 'files/' + item['rel'],
                    'handset_path': item['path'],
                })
            continue

        disk_rel = disk_file_by_key.get(key)
        if disk_rel is None:
            changes.append({
                'action': 'deleted',
                'kind': 'file',
                'file': 'files/' + item['rel'],
                'handset_path': item['path'],
                'before_size': item['size'],
                'before_sha256': item['sha256'],
            })
            continue

        handled_file_keys.add(key)
        source = root / 'files' / disk_rel
        data = source.read_bytes()
        sha256 = digest(data)
        if len(data) != item['size'] or sha256 != item['sha256']:
            changes.append({
                'action': 'modified',
                'kind': 'file',
                'file': 'files/' + item['rel'],
                'handset_path': item['path'],
                'before_size': item['size'],
                'before_sha256': item['sha256'],
                'size': len(data),
                'sha256': sha256,
            })
        encoded_records.extend(_encode_file_chunks(
            item['dir'],
            item['name'],
            data,
            attributes=item['attributes'],
            modified_ttime=item['modified_ttime'],
        ))

    for rel in sorted(before_dirs, key=str.lower):
        key = rel.lower()
        parts = PurePosixPath(rel).parts
        if len(parts) < 2 or key in handled_dir_keys or key in non_empty_dir_keys:
            continue
        dir_str = rel_to_handset_dir(rel)
        mtime_ns = before_dirs[rel][2]
        ttime = _unix_ns_to_symbian_ttime(mtime_ns)
        encoded_records.append(encode_record(
            dir_str,
            '',
            b'',
            attributes=_DEFAULT_DIR_ATTRIB,
            modified_ttime=ttime,
        ))
        changes.append({
            'action': 'added',
            'kind': 'dir',
            'file': 'files/' + rel,
            'handset_path': dir_str,
        })

    for rel in sorted(before_files, key=str.lower):
        key = rel.lower()
        if key in handled_file_keys:
            continue
        dir_str, name_str = rel_to_handset_file(rel)
        source = root / 'files' / rel
        data = source.read_bytes()
        sha256 = digest(data)
        mtime_ns = before_files[rel][3]
        ttime = _unix_ns_to_symbian_ttime(mtime_ns)
        encoded_records.extend(_encode_file_chunks(
            dir_str,
            name_str,
            data,
            attributes=_DEFAULT_FILE_ATTRIB,
            modified_ttime=ttime,
        ))
        changes.append({
            'action': 'added',
            'kind': 'file',
            'file': 'files/' + rel,
            'handset_path': dir_str + name_str,
            'size': len(data),
            'sha256': sha256,
        })

    batches = []
    current_batch = []
    current_size = 0
    for rec_bytes in encoded_records:
        if len(rec_bytes) + 6 > batch_limit:
            raise FormatError('single Sony G2 record exceeds batch plaintext limit')
        if current_batch and current_size + len(rec_bytes) + 6 > batch_limit:
            batches.append(encode_batch(current_batch))
            current_batch = []
            current_size = 0
        current_batch.append(rec_bytes)
        current_size += len(rec_bytes)
    if current_batch:
        batches.append(encode_batch(current_batch))
    if not batches:
        batches.append(encode_batch([]))

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.sony-pdtf-build-', dir=output.parent) as temporary:
        stage = Path(temporary) / 'backup'
        stage.mkdir()
        rows = []
        for idx, plain in enumerate(batches):
            recs = parse_batch(plain)
            row = save_blob(stage, f'records/{idx:06d}.bin', plain)
            row['record_count'] = len(recs)
            rows.append(row)

        summary, objects, directories = export_batches(stage, rows)
        if _scan_files_tree(root) != (before_files, before_dirs):
            raise FormatError('files/ changed during build')
        manifest = {
            'format': BACKUP_FORMAT,
            'protocol': PROTOCOL,
            'device': model,
            'pdtf_id': backup['pdtf_id'],
            'complete': True,
            'records': rows,
            'objects': objects,
            'directories': directories,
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
    model = device_name(device)
    root, output = Path(root), Path(output)
    backup = load_backup(root, model)
    identity = identity or backup.get('pdtf_id')
    if not identity:
        raise FormatError('Sony G2 prepare-restore requires transfer ID')
    if root.resolve() == output.resolve():
        raise FormatError('backup and restore-plan directories must differ')
    output.mkdir(parents=True, exist_ok=True)
    invalidate_metadata(output / 'restore.json')

    rows = []
    hasher = hashlib.sha256()
    with (output / 'restore-stream.partial.bin').open('wb') as stream:
        for row in track(backup['records'], desc='Sony G2 CP repack', unit='batch'):
            plain = checked_file(root, row)
            blob = crypto.cps_encode(plain, identity, model)
            if crypto.cps_decode(blob, identity, model) != plain:
                raise FormatError('Sony G2 CP restore roundtrip mismatch')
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
    device_name(device)
    root = Path(root)
    plan = read_metadata(root / 'restore.json')
    if (plan.get('format') != RESTORE_FORMAT or plan.get('protocol') != PROTOCOL
            or plan.get('validated') is not True):
        raise FormatError('not a Sony G2 restore plan')
    if device is not None and plan['device'] != device:
        raise FormatError('restore-plan device mismatch')
    blob = checked_file(root, {'file': plan['stream_file'], 'size': plan['bytes'], 'sha256': plan['sha256']})
    offset = 0
    count = 0
    for cp, row in zip(
        track(crypto.iter_cp(io.BytesIO(blob)), desc='Sony G2 restore check', total=len(plan['records'])),
        plan['records'],
        strict=True,
    ):
        if offset != row['offset'] or len(cp) != row['size'] or digest(cp) != row['sha256']:
            raise FormatError('Sony G2 restore CP index/hash mismatch')
        info = crypto.cp_info(cp)
        if info['plain_size'] != row['plain_size']:
            raise FormatError('Sony G2 restore CP plaintext size mismatch')
        if decrypt:
            plain = crypto.cps_decode(cp, plan['pdtf_id'], plan['device'])
            if digest(plain) != row['plain_sha256']:
                raise FormatError('Sony G2 restore plaintext hash mismatch')
            parse_batch(plain)
        offset += len(cp)
        count += 1
    if count != len(plan['records']) or offset != len(blob):
        raise FormatError('Sony G2 restore stream index incomplete')
    return plan
