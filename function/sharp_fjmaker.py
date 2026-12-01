import math
from pathlib import Path
import sys
import time
from types import SimpleNamespace

import usb.core
import usb.util

from common.cli import ArgumentParser, add_usb_arguments
from common.io import console, logging_enabled, save_log
from function.sharp_maker import activate_normal_c0, load_entry_transport
from protocol.makercmd.client import FSAccessError, MakerCmdClient
from protocol.shtestmode.client import find_sharp_devices


def send_entry(transport, probe, log, result):
    selected = activate_normal_c0(probe, transport)
    bulk_out = selected['bulk_out']
    preparation = probe.frame(b'\xff\xfe\x6c', b'\x83\x01')
    log.artifact('movement-start.bin', preparation)
    transport.write(bulk_out, preparation)
    result['preparation_written'] = True

    time.sleep(8)

    switch = probe.frame(probe.HOST_ROUTE, b'\xc1\x01\x82')
    log.artifact('mode-switch-request.bin', switch)
    result['switch_attempted'] = True
    try:
        transport.write(bulk_out, switch)
    except usb.core.USBError as exc:
        raise RuntimeError(f'FJMaker mode-switch write failed: {exc}') from exc
    result['switch_written'] = True


def find_entry_device(vid, pid):
    devices = find_sharp_devices(vid, pid)
    if len(devices) > 1:
        for device in devices:
            usb.util.dispose_resources(device)
        raise RuntimeError('FJMaker requires exactly one matching USB device')
    return devices[0] if devices else None


def main(argv=None):
    parser = ArgumentParser(description='Request Sharp Maker Command over normal USB C0.')
    add_usb_arguments(parser)
    parser.add_argument('--protocol', choices=('G5',), type=str.upper, required=True,
                        help='FJMaker uses the Sharp G5 MakerCmd path')
    parser.add_argument('--timeout', type=float, default=4, help='USB I/O timeout in seconds')
    parser.add_argument('--entry-timeout', type=float, default=90, help='USB re-enumeration timeout in seconds')
    parser.add_argument('--output', type=Path, help='new directory for the entry capture')
    args = parser.parse_args(argv)
    if not all(math.isfinite(value) and value > 0 for value in (args.timeout, args.entry_timeout)):
        parser.error('timeout and entry-timeout must be positive and finite')

    output = args.output
    if output is None and logging_enabled():
        output = Path('captures') / f'sharp-fjmaker-{time.time_ns()}'
    try:
        probe = load_entry_transport()
        log = probe.Log(output)
        result = dict(vid=hex(args.vid), pid=hex(args.pid), preparation_written=False,
                      switch_attempted=False, switch_written=False, maker_command_verified=False)
        try:
            def find_device():
                return find_entry_device(args.vid, args.pid)

            device = find_device()
            if device is None:
                raise RuntimeError('Sharp normal-mode USB device not found')

            options = SimpleNamespace(timeout=max(1, int(args.timeout * 1000)),
                                      set_configuration=1, model=0)
            transport = probe.USB(device, usb.util, options, log)
            try:
                send_entry(transport, probe, log, result)
            finally:
                try:
                    transport.close()
                except usb.core.USBError as exc:
                    result['release_usb_error'] = str(exc)
                    log.add('entry_release_usb_error', error=str(exc))
            client = MakerCmdClient(vid=args.vid, pid=args.pid, timeout=args.timeout,
                                    maker_wait=args.entry_timeout, protocol='G5', port=0)
            try:
                version = client.connect_after_switch(find_device)
            finally:
                client.close()
            result['maker_command_verified'] = True
            result['version'] = version
        except BaseException as exc:
            result['error'] = f'{type(exc).__name__}: {exc}'
            raise
        finally:
            if output is not None:
                save_log(output / 'result.log', result)
        capture = f'. Capture: {output.resolve()}' if output is not None else ''
        console('FJMaker ready (CGetVersion)' + capture)
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (FSAccessError, RuntimeError, ValueError, OSError, usb.core.USBError) as exc:
        console(str(exc), failed=True, file=sys.stderr)
        return 1
