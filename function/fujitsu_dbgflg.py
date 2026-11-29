from common.cli import run_cli, ArgumentParser, add_protocol_argument
import hashlib
import math
import os
from pathlib import Path
import sys
import time

from common.cli import add_usb_arguments, parse_int
from common.io import console, read_metadata, write_metadata
from common.progress import bar
from protocol.makercmd.client import FSAccessError, MakerCmdClient, ProtocolError

NOR_MAX_SIZE = 0x10000
NOR_CHUNK = 0x0100
DBGFLG_OFFSET = 0x033F
BACKUP_FORMAT = 'MoapSTool.fujitsu-dbgflg.v1'


def validate_settings_size(size):
    if type(size) is not int or not DBGFLG_OFFSET < size <= NOR_MAX_SIZE:
        raise ValueError(f'--settings-size must be in 0x{DBGFLG_OFFSET+1:X}..0x{NOR_MAX_SIZE:X}')
    return size


def nor_read(client, offset, length, settings_size=NOR_MAX_SIZE):
    validate_settings_size(settings_size)
    if not (0 <= offset < offset + length <= settings_size and length <= NOR_CHUNK):
        raise ValueError('invalid NOR settings read range')
    request = b'\xc2\x0d' + offset.to_bytes(2, 'big') + length.to_bytes(2, 'big')
    reply = client.request(request)
    span = f'offset=0x{offset:04X}, length=0x{length:04X}, end=0x{offset+length:04X} (exclusive)'
    if len(reply) < 3 or reply[:2] != b'\xc2\x0d':
        raise ProtocolError(f'Unexpected NOR read reply ({span}): {reply[:3].hex(" ")}')
    if reply[2] != 0:
        raise ProtocolError(f'NOR read rejected ({span}): device status=0x{reply[2]:02X}')
    if len(reply) != length + 3:
        raise ProtocolError(f'Incomplete NOR read ({span}): received {len(reply)-3} bytes, expected {length}')
    return reply[3:]


def settings_read(client, settings_size=None, *, desc='DBGFLG NOR read'):
    if settings_size is not None:
        validate_settings_size(settings_size)
        chunks = []
        with bar(total=settings_size, desc=desc, unit='B', unit_scale=True) as progress:
            for offset in range(0, settings_size, NOR_CHUNK):
                chunk = nor_read(client, offset, min(NOR_CHUNK, settings_size - offset), settings_size)
                chunks.append(chunk)
                progress.update(len(chunk))
        data = b''.join(chunks)
        if data == b'\xff' * settings_size:
            raise ProtocolError('NOR settings read returned all FF')
        return data

    data = bytearray()
    with bar(desc=desc, unit='B', unit_scale=True) as progress:
        for offset in range(0, NOR_MAX_SIZE, NOR_CHUNK):
            length = min(NOR_CHUNK, NOR_MAX_SIZE - offset)
            reply = client.request(b'\xc2\x0d' + offset.to_bytes(2, 'big') + length.to_bytes(2, 'big'))
            span = f'offset=0x{offset:04X}, length=0x{length:04X}, end=0x{offset+length:04X} (exclusive)'
            if len(reply) < 3 or reply[:2] != b'\xc2\x0d':
                raise ProtocolError(f'Unexpected NOR read reply ({span}): {reply[:3].hex(" ")}')
            if reply[2] != 0:
                if len(reply) == 3 and offset > DBGFLG_OFFSET:
                    break
                raise ProtocolError(f'NOR read rejected ({span}): device status=0x{reply[2]:02X}')
            chunk = reply[3:]
            if len(chunk) > length:
                raise ProtocolError(f'Unexpected NOR read length ({span}): received {len(chunk)} bytes, expected at most {length}')
            if len(chunk) == 0:
                if offset > DBGFLG_OFFSET:
                    break
                raise ProtocolError(f'Incomplete NOR read ({span}): received 0 bytes, expected {length}')
            data.extend(chunk)
            progress.update(len(chunk))
            if len(chunk) < length:
                if len(data) > DBGFLG_OFFSET:
                    break
                raise ProtocolError(f'Incomplete NOR read ({span}): received {len(chunk)} bytes, expected {length}')
    if len(data) <= DBGFLG_OFFSET:
        raise ProtocolError(f'NOR settings region too small: {len(data)} bytes')
    result = bytes(data)
    if result == b'\xff' * len(result):
        raise ProtocolError('NOR settings read returned all FF')
    return result


def save_backup(directory, data, identity):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    path = directory / 'nor-settings.bin'
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if path.read_bytes() != data:
        raise OSError('local NOR backup readback does not match')
    write_metadata(directory / 'backup.json', {
        'format': BACKUP_FORMAT,
        'identity': {key: identity[key] for key in ('vid', 'pid', 'protocol')}, 'bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(), 'offset': DBGFLG_OFFSET,
        'original_value': data[DBGFLG_OFFSET],
    })


def load_backup(directory, identity, settings_size=None):
    if settings_size is not None:
        validate_settings_size(settings_size)
    directory = Path(directory)
    metadata = read_metadata(directory / 'backup.json')
    data = (directory / 'nor-settings.bin').read_bytes()
    recorded = metadata.get('identity') if isinstance(metadata, dict) else None
    expected = {key: identity[key] for key in ('vid', 'pid', 'protocol')}
    recorded_size = metadata.get('bytes') if isinstance(metadata, dict) else None
    if (not isinstance(metadata, dict) or not isinstance(recorded, dict)
            or metadata.get('format') != BACKUP_FORMAT
            or {key: recorded.get(key) for key in expected} != expected
            or type(recorded_size) is not int
            or not DBGFLG_OFFSET < recorded_size <= NOR_MAX_SIZE
            or (settings_size is not None and recorded_size != settings_size)
            or len(data) != recorded_size
            or metadata.get('offset') != DBGFLG_OFFSET
            or metadata.get('sha256') != hashlib.sha256(data).hexdigest()
            or metadata.get('original_value') != data[DBGFLG_OFFSET]):
        raise ValueError('backup integrity or USB/protocol identity does not match')
    return data[DBGFLG_OFFSET], recorded_size


def load_original(directory, identity, settings_size=None):
    return load_backup(directory, identity, settings_size)[0]


def print_state(value):
    console('Enabled DBGFLG' if value == 2 else 'Disabled DBGFLG')


def dbgflg_operation(client, action, output, identity, original=None, *, settings_size=None, expected_size=None):
    if settings_size is not None:
        validate_settings_size(settings_size)
    if expected_size is not None:
        validate_settings_size(expected_size)
    if action == 'read':
        value = nor_read(client, DBGFLG_OFFSET, 1, settings_size or NOR_MAX_SIZE)[0]
        print_state(value)
        return
    if action not in ('on', 'off', 'restore'):
        raise ValueError('unknown File Manager operation')
    target = {'on': 2, 'off': 0}.get(action, original)
    if type(target) is not int or not 0 <= target <= 255:
        raise ValueError('restore requires a validated original byte')
    try:
        before = settings_read(client, settings_size, desc='DBGFLG backup')
    except ProtocolError as error:
        raise ProtocolError('Pre-write settings backup failed: ' + str(error)) from error
    region_size = len(before)
    if expected_size is not None and region_size != expected_size:
        raise ValueError(f'backup settings length (0x{expected_size:X}) does not match device NOR length (0x{region_size:X})')
    save_backup(output, before, identity)
    try:
        if before[DBGFLG_OFFSET] != target:
            if settings_read(client, region_size, desc='DBGFLG verify') != before:
                raise ProtocolError('NOR settings changed during backup')
            reply = client.request(b'\xc2\x0e' + DBGFLG_OFFSET.to_bytes(2, 'big') + bytes([target]))
            if reply != b'\xc2\x0e\x00':
                raise ProtocolError('File Manager write was not acknowledged')
        expected = bytearray(before)
        expected[DBGFLG_OFFSET] = target
        readback = settings_read(client, region_size, desc='DBGFLG readback')
        if readback != expected:
            raise ProtocolError('full NOR settings readback does not match')
    except (FSAccessError, OSError, KeyboardInterrupt):
        console('Backup: ' + str(Path(output).resolve()), failed=True, file=sys.stderr, flush=True)
        raise
    print_state(readback[DBGFLG_OFFSET])


def build_parser():
    parser = ArgumentParser(description='Read, toggle or restore Fujitsu debug flag (File Manager).')
    add_usb_arguments(parser)
    add_protocol_argument(parser, 'fujitsu', required=True)
    parser.add_argument('--settings-size', type=parse_int,
                        help='override NOR settings length (default: auto-detect max readable)')
    parser.add_argument('--port', type=int, choices=(0, 1, 2), default=0)
    parser.add_argument('--timeout', type=float, default=5)
    parser.add_argument('--output', type=Path,
                        default=Path('backups') / ('fujitsu-dbgflg-' + str(time.time_ns())),
                        help='new directory for the automatic full NOR settings backup')
    parser.add_argument('-v', '--verbose', action='store_true')
    actions = parser.add_subparsers(dest='manager_action', required=True)
    actions.add_parser('read', help='')
    for action in ('on', 'off', 'restore'):
        command = actions.add_parser(action, help='')
        command.add_argument('--yes', action='store_true', required=True,
                             help='confirm NOR settings write')
        if action == 'restore':
            command.add_argument('--backup', type=Path, required=True,
                                 help='backup directory from an earlier operation on this handset')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if args.settings_size is not None:
        try:
            validate_settings_size(args.settings_size)
        except ValueError as error:
            parser.error(str(error))
    identity = {'vid': args.vid, 'pid': args.pid, 'protocol': args.protocol}
    try:
        if args.manager_action == 'restore':
            original, expected_size = load_backup(args.backup, identity, args.settings_size)
        else:
            original, expected_size = None, None
        if args.manager_action != 'read' and args.output.exists():
            raise ValueError('backup output already exists; choose a new --output directory')
        client = MakerCmdClient(vid=args.vid, pid=args.pid, protocol=args.protocol, port=args.port,
                                timeout=args.timeout, maker_wait=120, verbose=args.verbose)
        try:
            client.connect(negotiate=False)
            dbgflg_operation(client, args.manager_action, args.output, identity, original,
                             settings_size=args.settings_size,
                             **({'expected_size': expected_size} if expected_size is not None else {}))
        finally:
            client.close()
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (FSAccessError, OSError, ValueError) as exc:
        console(exc, failed=True, file=sys.stderr)
        return 1


if __name__ == '__main__':
    run_cli(main)
