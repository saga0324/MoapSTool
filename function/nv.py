#!/usr/bin/env python3
from __future__ import annotations
from common.cli import run_cli, ArgumentParser, add_protocol_argument, add_usb_arguments, parse_int
from common.io import console, read_metadata, save_log, write_metadata, metadata_exists, print_hex, logging_enabled
from common.progress import bar

import argparse
import contextlib
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
import tempfile
import time
from typing import Sequence

import protocol.makercmd.client as fm
from protocol.shtestmode.client import ccpu_frame


MAX_FRAGMENT = 0x7FD
MEMORY_WIDTHS = {0: 4, 1: 2, 2: 1}
MEMORY_LIMIT = 2000
PROTECTED_START = 0x61E80000
PROTECTED_END = 0x61F00000
SONY_G2_READ_PROTECTED = (0x31400000, 0x31700000)
SONY_G2_WRITE_PROTECTED = (0x30000000, 0x31800000)
SONY_G2_NV_GROUP_SIZE = 14


def protected_window(transport: str = 'fujitsu', *, write: bool = False) -> tuple[int, int]:
    if transport == 'sony':
        return SONY_G2_WRITE_PROTECTED if write else SONY_G2_READ_PROTECTED
    return (PROTECTED_START, PROTECTED_END)


class NVToolError(Exception):
    pass


class SharpReadClient:
    def __init__(self, output: Path | None, timeout: float, *, vid, pid, protocol='G5',
                 serial_port=None, baud=115200):
        from function.sharp_maker import make_client
        from protocol.shtestmode.serial_transport import uses_serial
        self.temporary = None
        if output is None:
            self.temporary = tempfile.TemporaryDirectory(prefix='moapstool-nv-')
            output = Path(self.temporary.name) / 'session'
        try:
            if uses_serial(serial_port, protocol=protocol, vid=vid, pid=pid):
                self.client = make_client(output, timeout, vid=vid, pid=pid, protocol=protocol,
                                          serial_port=serial_port, baud=baud)
            else:
                self.client = make_client(output, timeout, vid=vid, pid=pid, protocol=protocol)
        except BaseException:
            if self.temporary is not None:
                self.temporary.cleanup()
            raise
        self.quiet = False

    def connect(self, negotiate=False):
        if negotiate:
            raise NVToolError('enter SHTESTMODE first; Sharp transport does not change mode')

    def request(self, command: bytes) -> bytes:
        if command[:2] not in (b'\xc4\x02', b'\xc4\x04', b'\xc4\x05'):
            raise NVToolError('Sharp transport only permits C4 02/04 reads and C4 05 NV writes')
        self.client.quiet = self.quiet
        row = self.client.request(command.hex(), ccpu_frame(command))
        if len(row['frames']) != 1 or row.get('remaining_hex'):
            raise NVToolError('missing, multiple or incomplete Sharp response')
        return bytes.fromhex(row['frames'][0]['payload_hex'])

    def close(self):
        try:
            self.client.close()
        finally:
            if self.temporary is not None:
                self.temporary.cleanup()


def validate_key(area: int, group: int, item: int, offset: int) -> None:
    if not 1 <= area <= 4:
        raise NVToolError("area must be in 1..4")
    if not 1 <= group <= 100:
        raise NVToolError("group must be in 1..100")
    if not 1 <= item <= 1000:
        raise NVToolError("item must be in 1..1000")
    if not 0 <= offset <= 0xFFFF:
        raise NVToolError("offset must be in 0..65535")


def build_read(area: int, group: int, item: int, offset: int, length: int) -> bytes:
    validate_key(area, group, item, offset)
    if not 1 <= length <= MAX_FRAGMENT:
        raise NVToolError(f"length must be in 1..{MAX_FRAGMENT}")
    return bytes((0xC4, 0x04, area, group)) + item.to_bytes(2, "big") + \
        offset.to_bytes(2, "big") + length.to_bytes(2, "big")


def build_write(area: int, group: int, item: int, offset: int, data: bytes) -> bytes:
    validate_key(area, group, item, offset)
    if not 1 <= len(data) <= MAX_FRAGMENT:
        raise NVToolError(f"data length must be in 1..{MAX_FRAGMENT}")
    return bytes((0xC4, 0x05, area, group)) + item.to_bytes(2, "big") + \
        offset.to_bytes(2, "big") + data


def validate_memory(unit: int, address: int, byte_length: int, *,
                    transport: str = 'fujitsu', write: bool = False) -> int:
    width = MEMORY_WIDTHS.get(unit)
    if width is None:
        raise NVToolError("unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)")
    if not 0 <= address <= 0xFFFFFFFF:
        raise NVToolError("address must be in 0..0xFFFFFFFF")
    if address % width:
        raise NVToolError(f"address 0x{address:08X} is not aligned to {width} bytes")
    if not 1 <= byte_length <= MEMORY_LIMIT:
        raise NVToolError(f"transfer size must be in 1..{MEMORY_LIMIT} bytes")
    end = address + byte_length
    if end > 0x100000000:
        raise NVToolError("address range exceeds 32-bit address space")
    prot_start, prot_end = protected_window(transport, write=write)
    if address < prot_end and end > prot_start:
        raise NVToolError(
            f"address range intersects CCPU-protected window "
            f"0x{prot_start:08X}..0x{prot_end - 1:08X}"
        )
    return width


def build_memory_read(unit: int, address: int, count: int, *, transport: str = 'fujitsu') -> bytes:
    if not 1 <= count <= 0xFFFF:
        raise NVToolError("count must be in 1..65535")
    width = MEMORY_WIDTHS.get(unit)
    if width is None:
        raise NVToolError("unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)")
    validate_memory(unit, address, count * width, transport=transport, write=False)
    return bytes((0xC4, 0x02, unit)) + address.to_bytes(4, "big") + count.to_bytes(2, "big")


def build_memory_write(unit: int, address: int, data: bytes, *, transport: str = 'fujitsu') -> bytes:
    width = MEMORY_WIDTHS.get(unit)
    if width is None:
        raise NVToolError("unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)")
    if len(data) % width:
        raise NVToolError(f"data length must be a multiple of {width} bytes")
    validate_memory(unit, address, len(data), transport=transport, write=True)
    return bytes((0xC4, 0x03, unit)) + address.to_bytes(4, "big") + data


def parse_nv_reply(reply: bytes, subcommand: int, expected_length: int | None = None) -> bytes:
    group = bytes((0xC4, subcommand))
    if len(reply) < 3 or reply[:2] != group:
        raise NVToolError(f"unexpected C4 response: {reply.hex(' ').upper()}")
    if reply[2] != 0:
        raise NVToolError(
            f"C4 {subcommand:02X} failed with status 0x{reply[2]:02X}: "
            f"{reply.hex(' ').upper()}"
        )
    data = reply[3:]
    if expected_length is not None and len(data) != expected_length:
        raise NVToolError(
            f"C4 {subcommand:02X} returned {len(data)} data bytes; "
            f"expected {expected_length}"
        )
    return data


def read_fragment(client: fm.MakerCmdClient, key: tuple[int, int, int, int], length: int) -> bytes:
    reply = client.request(build_read(*key, length))
    return parse_nv_reply(reply, 0x04, length)


def validate_records(rows) -> list[dict]:
    if isinstance(rows, dict):
        rows = rows.get('records')
    if not isinstance(rows, list) or not rows:
        raise NVToolError('schema must contain a nonempty list of NV records')
    records, keys = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise NVToolError('each schema record must be an object')
        key = row.get('key', [row.get('area'), row.get('group'), row.get('item')])
        size = row.get('size')
        if (not isinstance(key, (list, tuple)) or len(key) != 3 or
                any(type(v) is not int for v in key) or type(size) is not int):
            raise NVToolError('schema requires integer key=[area,group,item] and size')
        validate_key(*key, 0)
        if not 1 <= size <= 0x10000 or tuple(key) in keys:
            raise NVToolError(f'duplicate NV key or invalid record size: {key}, {size}')
        keys.add(tuple(key))
        records.append({'key': list(key), 'size': size})
    return sorted(records, key=lambda r: r['key'])


def parse_record_table(data: bytes) -> list[dict]:
    if not data or len(data) % 6:
        raise NVToolError('NV key/size table must contain complete 6-byte entries')
    return validate_records([{'key': [a, g, i], 'size': n}
                             for a, g, i, n in struct.iter_unpack('<BBHH', data)])


def parse_sony_area_groups(area: int, data: bytes) -> list[dict]:
    if not 1 <= area <= 4:
        raise NVToolError('Sony G2 NV area must be in 1..4')
    if not data or len(data) % SONY_G2_NV_GROUP_SIZE:
        raise NVToolError('Sony G2 NV group table must contain complete 14-byte entries')
    rows = []
    for group_idx, offset in enumerate(range(0, len(data), SONY_G2_NV_GROUP_SIZE), start=1):
        item_count, item_size = struct.unpack_from('<HH', data, offset)
        if not 1 <= item_count <= 1000 or not 1 <= item_size <= 0x10000:
            raise NVToolError(
                f'invalid Sony G2 NV group entry (area={area}, group={group_idx}): '
                f'item_count={item_count}, item_size={item_size}'
            )
        for item_idx in range(1, item_count + 1):
            rows.append({'key': [area, group_idx, item_idx], 'size': item_size})
    return rows


def read_memory_bytes(client, address: int, length: int, chunk: int, *, transport: str = 'fujitsu') -> bytes:
    if length <= 0:
        raise NVToolError('memory read length must be positive')
    step = max(1, min(chunk, MEMORY_LIMIT))
    out = bytearray()
    for offset in range(0, length, step):
        count = min(step, length - offset)
        out.extend(parse_nv_reply(
            client.request(build_memory_read(2, address + offset, count, transport=transport)),
            2, count,
        ))
    return bytes(out)


def read_sony_record_table(client, table_address: int, chunk: int) -> list[dict]:
    raw_ptrs = read_memory_bytes(client, table_address, 16, chunk, transport='sony')
    area_ptrs = struct.unpack('<4I', raw_ptrs)
    records = []
    for area_idx, area_ptr in enumerate(area_ptrs, start=1):
        if area_ptr == 0:
            continue
        hdr = read_memory_bytes(client, area_ptr, 8, chunk, transport='sony')
        group_count, group_table_ptr = struct.unpack('<II', hdr)
        if not 1 <= group_count <= 100:
            raise NVToolError(
                f'Sony G2 NV area {area_idx} has invalid group_count={group_count} @ 0x{area_ptr:08X}'
            )
        if group_table_ptr == 0:
            raise NVToolError(
                f'Sony G2 NV area {area_idx} has null group table pointer @ 0x{area_ptr:08X}'
            )
        group_bytes = read_memory_bytes(
            client, group_table_ptr, group_count * SONY_G2_NV_GROUP_SIZE, chunk, transport='sony'
        )
        records.extend(parse_sony_area_groups(area_idx, group_bytes))
    return validate_records(records)


class PacedClient:
    def __init__(self, client, interval):
        self.client, self.interval, self.finished = client, interval, None

    def request(self, command):
        if self.finished is not None:
            delay = self.interval - (time.monotonic() - self.finished)
            if delay > 0:
                time.sleep(delay)
        try:
            return self.client.request(command)
        finally:
            self.finished = time.monotonic()


def dump_records(client, args, records):
    output = args.output
    if output is None:
        total = sum(record['size'] for record in records)
        with bar(total=total, desc='NV dump', unit='B', unit_scale=True) as progress:
            for record in records:
                key, size = record['key'], record['size']
                console('NV ' + '/'.join(str(value) for value in key))
                for offset in range(0, size, args.chunk):
                    data = read_fragment(client, (*key, offset), min(args.chunk, size - offset))
                    print_hex(data, offset)
                    progress.update(len(data))
        return
    identity = {'transport': args.transport,
                'device': {'vid': args.vid, 'pid': args.pid, 'port': args.port, 'protocol': args.protocol}
                          if args.transport in ('fujitsu', 'sony') else {'vid': args.vid, 'pid': args.pid},
                'records': records}
    manifest_path = output / 'manifest.json'
    if args.resume:
        if not metadata_exists(manifest_path):
            raise NVToolError('--resume requires an existing dump manifest.json')
        manifest = read_metadata(manifest_path)
        if manifest.get('identity') != identity:
            raise NVToolError('resume transport/device parameters or NV schema differ from manifest')
    else:
        output.mkdir(parents=True, exist_ok=False)
        manifest = {'identity': identity, 'complete': False, 'completed': {}}

    def save_manifest():
        write_metadata(manifest_path,manifest)

    completed = manifest['completed']
    total = sum(r['size'] for r in records)
    initial = 0
    for record in records:
        name = '_'.join(f'{v:02d}' for v in record['key']) + '.bin'
        path = output / name
        entry = completed.get(name)
        if entry is not None:
            if not path.is_file() or path.stat().st_size != record['size'] or hashlib.sha256(path.read_bytes()).hexdigest() != entry.get('sha256'):
                raise NVToolError(f'completed dump file missing or changed: {path}')
            initial += record['size']
        elif path.exists():
            raise NVToolError(f'untracked output file exists: {path}')
    manifest['complete'] = False
    manifest.pop('error', None)
    manifest.pop('current', None)
    save_manifest()
    try:
        with bar(total=total, initial=initial, desc='NV dump', unit='B', unit_scale=True) as progress:
            for record in records:
                key, size = record['key'], record['size']
                name = '_'.join(f'{v:02d}' for v in key) + '.bin'
                if name in completed:
                    continue
                manifest['current'] = {'key': key, 'file': name, 'bytes_read': 0}
                save_manifest()
                progress.set_postfix_str(name)
                partial = output / (name + '.part')
                digest = hashlib.sha256()
                with partial.open('wb' if args.resume else 'xb') as handle:
                    for offset in range(0, size, args.chunk):
                        count = min(args.chunk, size - offset)
                        data = read_fragment(client, (*key, offset), count)
                        handle.write(data)
                        handle.flush()
                        digest.update(data)
                        manifest['current']['bytes_read'] += len(data)
                        progress.update(len(data))
                partial.rename(output / name)
                completed[name] = {'key': key, 'size': size, 'sha256': digest.hexdigest()}
                manifest.pop('current', None)
                save_manifest()
        manifest['complete'] = True
        save_manifest()
    except BaseException as exc:
        manifest['error'] = f'{type(exc).__name__}: {exc}'
        save_manifest()
        raise
    console(f'Saved {len(records):,} NV records ({total:,} bytes) to {output.resolve()}')


def build_parser(vendor=None) -> ArgumentParser:
    from common.cli import add_sharp_serial_arguments
    if vendor == 'sharp':
        parser = ArgumentParser(
            prog='MoapSTool sharp nv',
            description='Read/write Sharp G3/G4/G5 CCPU NV fragments and read memory.'
        )
        add_usb_arguments(parser)
        add_protocol_argument(parser, 'sharp', required=True)
        parser.add_argument("--timeout", type=float, default=5.0, help="per-command timeout in seconds")
        parser.add_argument('--capture', type=Path, help='new raw Sharp capture directory')
        parser.add_argument("-v", "--verbose", action="store_true", help="show Maker transport frames")
        add_sharp_serial_arguments(parser)
        parser.set_defaults(transport='sharp', port=0)
    elif vendor == 'fujitsu':
        parser = ArgumentParser(
            prog='MoapSTool fujitsu nv',
            description='Read/write Fujitsu CCPU NV fragments and memory.'
        )
        add_usb_arguments(parser)
        parser.add_argument("--port", type=parse_int, choices=(0, 1), default=0, help="Maker logical port")
        add_protocol_argument(parser, 'fujitsu', required=True)
        parser.add_argument("--timeout", type=float, default=5.0, help="per-command timeout in seconds")
        parser.add_argument("-v", "--verbose", action="store_true", help="show Maker transport frames")
        parser.set_defaults(transport='fujitsu', capture=None)
    elif vendor == 'sony':
        parser = ArgumentParser(
            prog='MoapSTool sony nv',
            description='Read/write Sony Ericsson G2 CCPU NV fragments and memory.'
        )
        add_usb_arguments(parser)
        parser.add_argument("--port", type=parse_int, choices=(0,), default=0, help="Maker logical port")
        add_protocol_argument(parser, 'sony', required=True)
        parser.add_argument("--timeout", type=float, default=5.0, help="per-command timeout in seconds")
        parser.add_argument("-v", "--verbose", action="store_true", help="show Maker transport frames")
        parser.set_defaults(transport='sony', capture=None)
    else:
        parser = ArgumentParser(
            description="Read/write bounded CCPU NV fragments and memory."
        )
        add_usb_arguments(parser)
        parser.add_argument("--port", type=parse_int, choices=(0, 1), default=0, help="Maker logical port")
        add_protocol_argument(parser,
                            help='required for Fujitsu/Sony: G1..G5 (Sony: G2); Sharp defaults to G5')
        parser.add_argument("--timeout", type=float, default=5.0, help="per-command timeout in seconds")
        parser.add_argument('--transport', choices=('fujitsu', 'sharp', 'sony'), default='fujitsu')
        parser.add_argument('--capture', type=Path, help='new raw Sharp capture directory')
        parser.add_argument("-v", "--verbose", action="store_true", help="show Maker transport frames")
        add_sharp_serial_arguments(parser)

    actions = parser.add_subparsers(dest="action", required=True)
    nv_dump = actions.add_parser('dump', help='')
    nv_dump.add_argument('--output', type=Path, help='new directory for AA_GG_II.bin files; omit for HEX | ASCII')
    source = nv_dump.add_mutually_exclusive_group(required=True)
    source.add_argument('--schema', type=Path, help='JSON key/size inventory, or raw 6-byte LE NV table')
    source.add_argument('--table-address', type=parse_int,
                        help='runtime address of the firmware NV table (6-byte flat or Sony 4-Area pointer table)')
    nv_dump.add_argument('--table-count', type=parse_int,
                         help='number of entries at --table-address (omitted for Sony 4-Area table)')
    nv_dump.add_argument('--chunk', type=parse_int, default=512, help='NV read fragment size (default 512)')
    nv_dump.add_argument('--interval', type=float, default=1.0, help='seconds between requests (default 1)')
    nv_dump.add_argument('--resume', action='store_true', help='verify completed files and continue the same dump')
    memread = actions.add_parser("memread", help='')
    memread.add_argument("unit", type=int, choices=(0, 1, 2), help="0=32-bit, 1=16-bit, 2=8-bit")
    memread.add_argument("address", type=parse_int)
    memread.add_argument("count", type=parse_int, help="number of elements; max 2000 total bytes")
    memread.add_argument('--output', type=Path, help='save returned bytes; omit for HEX | ASCII')

    dump = actions.add_parser('memdump', help='')
    dump.add_argument('address', type=parse_int)
    dump.add_argument('length', type=parse_int)
    dump.add_argument('--output', type=Path, help='binary output; omit for HEX | ASCII')
    dump.add_argument('--chunk', type=parse_int, default=MEMORY_LIMIT)

    if vendor != 'sharp':
        memwrite = actions.add_parser("memwrite", help='')
        memwrite.add_argument("unit", type=int, choices=(0, 1, 2), help="0=32-bit, 1=16-bit, 2=8-bit")
        memwrite.add_argument("address", type=parse_int)
        memwrite.add_argument("hex_data", help="bytes as hex, spaces allowed")
        memwrite.add_argument('--output', type=Path, help='save acknowledged input bytes (not readback)')
        memwrite.add_argument("--yes", action="store_true", required=True,
                              help="confirm this memory write")

    read = actions.add_parser("read", help='')
    read.add_argument("area", type=parse_int)
    read.add_argument("group", type=parse_int)
    read.add_argument("item", type=parse_int)
    read.add_argument("offset", type=parse_int)
    read.add_argument("length", type=parse_int)
    read.add_argument("--output", type=Path, help="save returned bytes; omit for HEX | ASCII")

    write = actions.add_parser("write", help='')
    write.add_argument("area", type=parse_int)
    write.add_argument("group", type=parse_int)
    write.add_argument("item", type=parse_int)
    write.add_argument("offset", type=parse_int)
    write.add_argument("hex_data", help="bytes as hex, spaces allowed")
    write.add_argument('--output', type=Path, help='save readback bytes; omit for HEX | ASCII')
    write.add_argument("--yes", action="store_true", required=True,
                       help="confirm this NV write")

    return parser


def validate_protocol(args, parser=None):
    error = None
    if args.transport == 'fujitsu' and getattr(args, 'protocol', None) not in fm.PROTOCOLS:
        error = 'Fujitsu NV requires --protocol G1|G2|G3|G4|G5'
    elif args.transport == 'sony' and getattr(args, 'protocol', None) != 'G2':
        error = 'Sony NV requires --protocol G2'
    elif args.transport == 'sharp':
        if args.protocol not in ('G1', 'G3', 'G4', 'G5'):
            error = 'Sharp NV/memory operations require --protocol G1|G3|G4|G5'
    if error:
        if parser is not None:
            parser.error(error)
        raise NVToolError(error)


def run(args: argparse.Namespace) -> int:
    if args.action not in ('read', 'write', 'dump', 'memread', 'memdump', 'memwrite'):
        raise NVToolError('unsupported NV action')
    validate_protocol(args)
    from common.cli import require_usb_ids
    require_usb_ids(args)
    from common.cli import sharp_serial_options
    serial_options = sharp_serial_options(args)
    if args.transport != 'sharp' and serial_options:
        raise NVToolError('--serial-port/--baud are for Sharp Maker operations only')
    records = None
    if args.action == 'dump':
        if not 1 <= args.chunk <= MAX_FRAGMENT or not math.isfinite(args.interval) or args.interval < 0:
            raise NVToolError('dump requires chunk in 1..2045 and a finite nonnegative interval')
        if args.schema:
            if args.table_count is not None:
                raise NVToolError('--table-count requires --table-address')
            data = args.schema.read_bytes()
            records = validate_records(json.loads(data)) if args.schema.suffix.lower() == '.json' else parse_record_table(data)
        else:
            prot_start, prot_end = protected_window(args.transport, write=False)
            if args.transport == 'sony' and args.table_count is None:
                end = args.table_address + 16
                if not 0 <= args.table_address < end <= 0x100000000 or (args.table_address < prot_end and end > prot_start):
                    raise NVToolError('invalid or protected Sony NV area pointer table address')
            else:
                if args.table_count is None or not 1 <= args.table_count <= 400000:
                    raise NVToolError('--table-address requires --table-count in 1..400000')
                end = args.table_address + args.table_count * 6
                if not 0 <= args.table_address < end <= 0x100000000 or (args.table_address < prot_end and end > prot_start):
                    raise NVToolError('invalid or protected NV table memory range')
        if args.resume and args.output is None:
            raise NVToolError('--resume requires --output')
        if args.resume and not (args.output / 'manifest.json').is_file():
            raise NVToolError('--resume requires an existing dump manifest.json')
    if getattr(args, 'output', None) and args.output.exists() and not (args.action == 'dump' and args.resume):
        raise NVToolError(f'output already exists: {args.output}')
    if args.transport == 'sharp':
        if args.action not in ('read', 'write', 'dump', 'memread', 'memdump'):
            raise NVToolError('Sharp transport requires existing SHTESTMODE and does not support this action')
        capture = args.capture
        if capture is None and logging_enabled():
            capture = Path('captures') / ('nvtool-' + str(time.time_ns()))
        client = SharpReadClient(capture,
                                 args.timeout, vid=args.vid, pid=args.pid,
                                 protocol=args.protocol, **serial_options)
        client.quiet = not args.verbose
    else:
        client = fm.MakerCmdClient(
            args.vid, args.pid, args.timeout, 120.0, args.verbose,
            protocol=args.protocol, port=args.port,
            vendor='sony' if args.transport == 'sony' else 'fujitsu',
        )
    try:
        client.connect(negotiate=False)
        if args.action == 'dump':
            paced = PacedClient(client, args.interval)
            if records is None:
                if args.transport == 'sony' and args.table_count is None:
                    records = read_sony_record_table(paced, args.table_address, args.chunk)
                else:
                    table = bytearray()
                    length = args.table_count * 6
                    with bar(total=length, desc='NV table', unit='B', unit_scale=True) as progress:
                        for offset in range(0, length, min(args.chunk, MEMORY_LIMIT)):
                            count = min(args.chunk, MEMORY_LIMIT, length - offset)
                            table.extend(parse_nv_reply(
                                paced.request(build_memory_read(2, args.table_address + offset, count, transport=args.transport)),
                                2, count,
                            ))
                            progress.update(count)
                    records = parse_record_table(bytes(table))
            dump_records(paced, args, records)
        elif args.action == 'memdump':
            end = args.address + args.length
            if not (0 <= args.address < end <= 0x100000000 and 1 <= args.chunk <= MEMORY_LIMIT):
                raise NVToolError('invalid dump range or chunk size')
            prot_start, prot_end = protected_window(args.transport, write=False)
            if args.address < prot_end and end > prot_start:
                raise NVToolError('dump intersects protected CCPU window')
            digest = hashlib.sha256()
            chunks = []
            with (args.output.open('xb') if args.output else contextlib.nullcontext(None)) as output, \
                    bar(total=args.length, desc='Memory dump', unit='B', unit_scale=True) as progress:
                offset = 0
                while offset < args.length:
                    count = min(args.chunk, args.length - offset)
                    data = parse_nv_reply(
                        client.request(build_memory_read(2, args.address + offset, count, transport=args.transport)),
                        2, count,
                    )
                    if output:
                        output.write(data)
                        output.flush()
                    else:
                        print_hex(data, args.address + offset)
                    digest.update(data)
                    chunks.append({'offset': offset, 'address': hex(args.address + offset), 'length': count, 'sha256': hashlib.sha256(data).hexdigest()})
                    offset += count
                    progress.update(count)
            manifest = {'address': hex(args.address), 'length': args.length, 'complete': True, 'sha256': digest.hexdigest(), 'chunks': chunks}
            if args.output:
                save_log(args.output.with_suffix(args.output.suffix + '.log'),manifest)
                console(f'Saved {args.length:,} bytes to {args.output}; SHA256={digest.hexdigest()}')
        elif args.action == "memread":
            reply = client.request(build_memory_read(args.unit, args.address, args.count, transport=args.transport))
            if len(reply) < 3 or reply[:2] != b"\xC4\x02":
                raise NVToolError(f"unexpected C4 02 response: {reply.hex(' ').upper()}")
            status, data = reply[2], reply[3:]
            expected = args.count * MEMORY_WIDTHS[args.unit]
            if status != 0:
                raise NVToolError(f"C4 02 reported status 0x{status:02X}")
            if len(data) != expected:
                raise NVToolError(f"C4 02 returned {len(data)} bytes; expected {expected}")
            if args.output:
                args.output.write_bytes(data)
                console(f'Saved {len(data):,} bytes to {args.output}')
            else:
                print_hex(data, args.address)
        elif args.action == "memwrite":
            try:
                data = bytes.fromhex(args.hex_data)
            except ValueError as exc:
                raise NVToolError(f"invalid hex data: {exc}") from exc
            reply = client.request(build_memory_write(args.unit, args.address, data, transport=args.transport))
            if len(reply) < 3 or reply[:2] != b"\xC4\x03":
                raise NVToolError(f"unexpected C4 03 response: {reply.hex(' ').upper()}")
            if reply[2] != 0:
                raise NVToolError(f"C4 03 reported status 0x{reply[2]:02X}: {reply.hex(' ').upper()}")
            if getattr(args, 'output', None):
                with args.output.open('xb') as output:
                    output.write(data)
                console(f'Write ACK only ({len(data):,} bytes). Sent data saved to {args.output}')
            else:
                print_hex(data, args.address, label='WRITTEN (ACK only)')
        elif args.action == "read":
            key = (args.area, args.group, args.item, args.offset)
            data = read_fragment(client, key, args.length)
            if args.output:
                if args.output.exists():
                    raise NVToolError(f"output already exists: {args.output}")
                args.output.write_bytes(data)
                console(f"Saved {len(data):,} bytes to {args.output}")
            else:
                print_hex(data, args.offset)
        elif args.action == "write":
            key = (args.area, args.group, args.item, args.offset)
            try:
                data = bytes.fromhex(args.hex_data)
            except ValueError as exc:
                raise NVToolError(f"invalid hex data: {exc}") from exc
            payload = build_write(*key, data)
            before = read_fragment(client, key, len(data))
            if getattr(args, 'output', None) is None:
                print_hex(before, args.offset, label='BEFORE')
            reply = client.request(payload)
            parse_nv_reply(reply, 0x05)
            verify = read_fragment(client, key, len(data))
            if getattr(args, 'output', None) is None:
                print_hex(verify, args.offset, label='READBACK', failed=verify != data)
            if verify != data:
                raise NVToolError("NV write readback does not match requested data")
            if getattr(args, 'output', None):
                with args.output.open('xb') as output:
                    output.write(verify)
                console(f'NV write verified. Readback saved to {args.output}')
            else:
                console('NV write verified')
        return 0
    finally:
        client.close()


def main(argv: Sequence[str] | None = None, *, vendor: str | None = None) -> int:
    parser = build_parser(vendor)
    args = parser.parse_args(argv)
    validate_protocol(args, parser)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        return run(args)
    except KeyboardInterrupt:
        message = 'Interrupted.'
        if args.action == 'dump' and args.output and (args.output / 'manifest.json').is_file():
            message += ' Dump retained. Use --resume.'
        console(message, failed=True, file=sys.stderr)
        return 130
    except (NVToolError, OSError, ValueError, RuntimeError) as exc:
        console(exc, failed=True, file=sys.stderr)
        return 1
    except Exception as exc:
        if fm is not None and isinstance(exc, fm.FSAccessError):
            console(exc, failed=True, file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    run_cli(main)
