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
from protocol.shtestmode.client import find_sharp_devices


def main(argv=None):
    parser = ArgumentParser(description='Send Sharp downloader entry request over normal USB C0.')
    add_usb_arguments(parser)
    parser.add_argument('--timeout', type=float, default=4, help='USB I/O timeout in seconds')
    parser.add_argument('--output', type=Path, help='new directory for the entry capture')
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('timeout must be positive and finite')

    output = args.output
    if output is None and logging_enabled():
        output = Path('captures') / f'sharp-shedl-{time.time_ns()}'
    try:
        probe = load_entry_transport()
        log = probe.Log(output)
        result = {'vid': hex(args.vid), 'pid': hex(args.pid), 'write_attempted': False,
                  'request_written': False}
        try:
            devices = find_sharp_devices(args.vid, args.pid)
            if len(devices) != 1:
                for dev in devices:
                    usb.util.dispose_resources(dev)
                raise RuntimeError('Sharp normal-mode entry requires exactly one matching USB device')

            options = SimpleNamespace(timeout=max(1, int(args.timeout * 1000)),
                                      set_configuration=1, model=0)
            transport = probe.USB(devices[0], usb.util, options, log)
            try:
                selected = activate_normal_c0(probe, transport)
                wire = probe.frame(b'\x55\x00\x42', b'\x01')
                log.artifact('shedl-request.bin', wire)
                result['write_attempted'] = True
                try:
                    transport.write(selected['bulk_out'], wire)
                except usb.core.USBError as exc:
                    raise RuntimeError(f'SHEDL USB write failed: {exc}') from exc
                result['request_written'] = True
            finally:
                try:
                    transport.close()
                except usb.core.USBError as exc:
                    result['release_usb_error'] = str(exc)
                    log.add('entry_release_usb_error', error=str(exc))
        except BaseException as exc:
            result['error'] = f'{type(exc).__name__}: {exc}'
            raise
        finally:
            if output is not None:
                save_log(output / 'result.log', result)
        capture = f' Capture: {output.resolve()}' if output is not None else ''
        console('SHEDL request sent.' + capture)
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (RuntimeError, ValueError, OSError, usb.core.USBError) as exc:
        console(str(exc), failed=True, file=sys.stderr)
        return 1
