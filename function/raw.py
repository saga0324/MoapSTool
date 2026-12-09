import argparse
from contextlib import ExitStack
import math
from pathlib import Path
import sys
import time
from types import SimpleNamespace

from common.cli import (ArgumentParser, add_protocol_argument, add_sharp_serial_arguments,
                        add_usb_arguments, parse_int, sharp_serial_options)
from common.io import console, logging_enabled, print_hex
from protocol.logging import CaptureLog
from protocol.makercmd import client as fujitsu
from protocol.mcpc import usb
from protocol.mcpc.errors import ProbeError
from protocol.shtestmode import serial_transport


def hex_bytes(value):
    try:
        data = bytes.fromhex(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('supply complete hexadecimal bytes, e.g. "01 02 FF"') from error
    if not data:
        raise argparse.ArgumentTypeError('supply at least one hexadecimal byte')
    return data


def endpoint_interface(config, address, types):
    matches = [number for (number, alternate), interface in config['interfaces'].items()
               if alternate == 0 and any(ep['address'] == address and ep['type'] in types
                                         for ep in interface['endpoints'])]
    if len(matches) != 1:
        raise ProbeError(f'endpoint 0x{address:02X} must be present once on alternate 0 with a supported type')
    return matches[0]


def usb_io(args, vendor, log, stack):
    core, util, backend = usb.backend()
    devices = list(core.find(find_all=True, idVendor=args.vid, idProduct=args.pid, backend=backend) or [])
    if len(devices) != 1:
        for device in devices:
            util.dispose_resources(device)
        raise ProbeError('raw requires exactly one matching VID/PID device')

    options = SimpleNamespace(timeout=math.ceil(args.timeout * 1000), set_configuration=None)
    transport = usb.USBTransport(devices[0], util, options, log)
    stack.callback(transport.close)
    config = transport.configure()

    if args.ep_out is not None:
        ep_out, ep_in = args.ep_out, args.ep_in
    elif vendor in ('fujitsu', 'sony'):
        client = fujitsu.MakerCmdClient(args.vid, args.pid, args.timeout, maker_wait=1,
                                         protocol=args.protocol, port=args.port, vendor=vendor)
        client.connect(negotiate=False, device=transport.dev)
        ep_out, ep_in = client.ep_out, client.ep_in
    elif args.protocol in ('G1', 'G3', 'G4'):
        selected = usb.select_transport(config, 0)
        ep_out, ep_in = selected['bulk_out'], selected['bulk_in']
    else:
        ep_out, ep_in = 0x01, 0x82

    out_interface = endpoint_interface(config, ep_out, (2,))
    in_interface = endpoint_interface(config, ep_in, (2, 3))
    transport.claim({'control': out_interface, 'data': in_interface})
    console(f'USB endpoints: OUT 0x{ep_out:02X}, IN 0x{ep_in:02X}', file=sys.stderr, flush=True)
    return (lambda wire: transport.write(ep_out, wire),
            lambda timeout: transport.read(ep_in, timeout))


def serial_io(args, log, stack):
    info = serial_transport.selected_port(args.vid, args.pid, args.serial_port)
    stream = serial_transport.open_stream(info, args.timeout, getattr(args, 'baud', 115200))
    transport = serial_transport.SerialIO(stream)
    stack.callback(transport.close)
    console(f'Sharp Maker serial: {info.device}', file=sys.stderr, flush=True)

    def write(wire):
        log.add('serial_write_start', port=info.device, raw=wire)
        transport.write(None, wire)

    def read(timeout):
        if stream.timeout > timeout / 1000:
            stream.timeout = timeout / 1000
        chunk = transport.read(None)
        if chunk:
            log.chunk('serial-in.bin', chunk)
            log.add('serial_read', port=info.device, raw=chunk)
        return chunk

    return write, read


def exchange(wire, write, read, timeout, log):
    log.artifact('request.bin', wire)
    print_hex(wire, label=f'TX-> {len(wire):,} bytes')
    write(wire)

    deadline = time.monotonic() + timeout
    offset = 0
    pending = b''
    try:
        while (remaining := deadline - time.monotonic()) > 0:
            chunk = read(min(100, math.ceil(remaining * 1000)))
            if not chunk:
                continue
            if not offset and not pending:
                console('RX->')
            data = pending + chunk
            end = len(data) // 16 * 16
            print_hex(data[:end], offset)
            offset += end
            pending = data[end:]
    finally:
        print_hex(pending, offset)
    received = offset + len(pending)
    if not received:
        raise ProbeError('No response bytes received before timeout')
    console(f'Received {received:,} bytes', flush=True)


def main(argv=None, *, vendor):
    parser = ArgumentParser(prog=f'MoapSTool {vendor} raw', allow_abbrev=False,
                            description='Send raw hex and capture the response on the current link.')
    add_usb_arguments(parser)
    if vendor == 'sharp':
        add_protocol_argument(parser, vendor, required=True)
        add_sharp_serial_arguments(parser)
    elif vendor == 'sony':
        add_protocol_argument(parser, vendor, required=True)
        parser.add_argument('--port', type=int, choices=(0,), default=0,
                            help='logical Maker port (default 0)')
    else:
        add_protocol_argument(parser, vendor, required=True)
        parser.add_argument('--port', type=int, choices=(0, 1, 2), default=0,
                            help='logical Maker port (default 0)')
    parser.add_argument('--ep-out', type=parse_int, help='USB bulk OUT endpoint address; supply with --ep-in')
    parser.add_argument('--ep-in', type=parse_int, help='USB bulk or interrupt IN endpoint address')
    parser.add_argument('--timeout', type=float, default=4,
                        help='write timeout and response capture window in seconds (default 4)')
    parser.add_argument('--output', type=Path, help='new directory for binary captures')
    parser.add_argument('hex', type=hex_bytes, help='wire bytes as continuous hex or quoted space-separated bytes')
    args = parser.parse_args(argv)
    if not 0 < args.timeout <= 120:
        parser.error('--timeout must be in (0, 120] seconds')

    use_serial = vendor == 'sharp' and serial_transport.uses_serial(args.serial_port,
                                                                  protocol=args.protocol, vid=args.vid, pid=args.pid)
    if vendor == 'sharp':
        try:
            sharp_serial_options(args)
        except ValueError as error:
            parser.error(str(error))
        if hasattr(args, 'baud') and not use_serial:
            parser.error('--baud requires Sharp serial transport')
    if args.ep_out is not None or args.ep_in is not None:
        if use_serial:
            parser.error('USB endpoint overrides require USB transport')
        if args.ep_out not in range(1, 16) or args.ep_in not in range(0x81, 0x90):
            parser.error('supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)')
        if vendor in ('fujitsu', 'sony') and args.port != 0:
            parser.error('USB endpoint overrides replace logical port selection')
    elif vendor in ('fujitsu', 'sony') and args.protocol in ('G1', 'G2', 'G3', 'G4') and args.port != 0:
        parser.error(f'{args.protocol} uses --port 0; specify endpoint addresses for another USB pair')

    output = args.output
    if output is None and logging_enabled():
        output = Path('logs') / f'{vendor}-raw-{time.time_ns()}'
    created_output = None
    try:
        log = CaptureLog(output)
        created_output = output
        with ExitStack() as stack:
            if use_serial:
                write, read = serial_io(args, log, stack)
            else:
                write, read = usb_io(args, vendor, log, stack)
            exchange(args.hex, write, read, args.timeout, log)
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr, flush=True)
        if created_output is not None:
            console(f'Capture: {created_output.resolve()}', failed=True, file=sys.stderr, flush=True)
        return 130
    except (OSError, RuntimeError, ValueError, fujitsu.FSAccessError) as error:
        console(str(error), failed=True, file=sys.stderr, flush=True)
        if created_output is not None:
            console(f'Capture: {created_output.resolve()}', failed=True, file=sys.stderr, flush=True)
        return 1
    if created_output is not None:
        console(f'Capture: {created_output.resolve()}')
    return 0
