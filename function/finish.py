from common.io import console, logging_enabled
from common.cli import run_cli, ArgumentParser, add_protocol_argument
from common.textlog import write_report
import math
from pathlib import Path
import sys
import tempfile
import time

import usb.core
import usb.util

from common.cli import (add_usb_arguments, require_usb_ids, usb_id,
                        add_sharp_serial_arguments, sharp_serial_options)
from function.sharp_maker import make_client
from protocol.makercmd.client import FSAccessError, MakerCmdClient
from protocol.makercmd.profiles import PROTOCOLS as FUJITSU_PROTOCOLS


def inventory(vid, pid):
    devices = list(usb.core.find(find_all=True, idVendor=vid, idProduct=pid) or [])
    if len(devices) > 1:
        for device in devices:
            usb.util.dispose_resources(device)
        raise RuntimeError('multiple matching USB devices found')
    return devices


def location(device):
    bus, address = getattr(device, 'bus', None), getattr(device, 'address', None)
    return (bus, address) if bus is not None and address is not None else None


def wait_reboot(args, before, result, checkpoint):
    target = args.pid if args.normal_pid is None else args.normal_pid
    deadline = time.monotonic() + args.reboot_timeout
    while time.monotonic() < deadline:
        devices = []
        try:
            devices = inventory(args.vid, args.pid)
            if not devices:
                result['usb_disappearance_seen'] = True
            elif target == args.pid and before is not None:
                current = location(devices[0])
                if current is not None and current[0] == before[0] and current[1] != before[1]:
                    result['usb_address_changed'] = True
            if target != args.pid:
                for device in devices:
                    usb.util.dispose_resources(device)
                devices = inventory(args.vid, target)
            transitioned = result.get('usb_disappearance_seen') or result.get('usb_address_changed')
            if transitioned and devices:
                device = devices[0]
                result['usb_reappearance_seen'] = True
                raw = bytes(device.ctrl_transfer(0xc1, 0x61, 0, 0, 64,
                                                  timeout=max(1, int(args.timeout * 1000))))
                result['normal_capability_hex'] = raw.hex()
                if not raw or raw[0] != len(raw) or 0xc0 not in raw[1:]:
                    result['last_observation_error'] = 'normal USB C0 capability was not confirmed'
                else:
                    normal = True
                    if args.vendor == 'sharp' and args.protocol == 'G5':
                        from protocol.shtestmode.client import has_shtest_layout
                        if has_shtest_layout(device):
                            result['last_observation_error'] = 'handset still exposes SHTESTMODE interfaces'
                            normal = False
                    if normal:
                        result.update(reboot_confirmed=True, post_reboot_usb_verified=True, normal_pid=target)
                        result.pop('last_observation_error', None)
                        checkpoint()
                        return
        except (OSError, usb.core.USBError) as error:
            result['last_observation_error'] = repr(error)
        finally:
            for device in devices:
                usb.util.dispose_resources(device)
        checkpoint()
        time.sleep(.25)
    hint = ' (check --normal-pid)' if args.vendor == 'sharp' else ''
    raise TimeoutError('reboot/normal USB was not confirmed' + hint)


def run(args):
    require_usb_ids(args)
    if args.vendor in ('fujitsu', 'sony') and args.normal_pid is not None:
        raise ValueError(f'--normal-pid is for Sharp only; {args.vendor.capitalize()} retains the supplied PID')
    supported = (FUJITSU_PROTOCOLS if args.vendor == 'fujitsu'
                 else (('G2',) if args.vendor == 'sony' else ('G1', 'G3', 'G4', 'G5')))
    if args.protocol not in supported:
        raise ValueError('supported --protocol is required')
    if args.normal_pid is not None and (type(args.normal_pid) is not int or not 0 <= args.normal_pid <= 65535):
        raise ValueError('normal PID must be in 0..65535')
    if not (math.isfinite(args.timeout) and 0 < args.timeout <= 120
            and math.isfinite(args.reboot_timeout) and 0 < args.reboot_timeout <= 600):
        raise ValueError('invalid timeout or reboot-timeout')
    serial_options = sharp_serial_options(args)
    if args.vendor != 'sharp' and serial_options:
        raise ValueError('--serial-port/--baud are for Sharp Maker operations only')
    from protocol.shtestmode.serial_transport import uses_serial, selected_port, matching_ports
    serial_mode = args.vendor == 'sharp' and uses_serial(getattr(args, 'serial_port', None),
                                                       protocol=args.protocol, vid=args.vid, pid=args.pid)
    if serial_mode:
        before = selected_port(args.vid, args.pid, getattr(args, 'serial_port', None))
        if args.normal_pid is not None and args.normal_pid != args.pid:
            if matching_ports(args.vid, args.normal_pid):
                raise RuntimeError('normal PID serial port already exists before END')
    else:
        found = inventory(args.vid, args.pid)
        if not found:
            raise RuntimeError('Maker device not found')
        before = location(found[0])
        usb.util.dispose_resources(found[0])
    if not serial_mode and args.normal_pid is not None and args.normal_pid != args.pid:
        existing = inventory(args.vid, args.normal_pid)
        for device in existing:
            usb.util.dispose_resources(device)
        if existing:
            raise RuntimeError('normal PID already exists before END')
    output = args.output
    temporary = None
    if output is None:
        if logging_enabled():
            output = Path('captures') / ('finish-' + str(time.time_ns()))
        else:
            temporary = tempfile.TemporaryDirectory(prefix='moapstool-finish-')
            output = Path(temporary.name) / 'finish'
    output.mkdir(parents=True, exist_ok=False)
    result = dict(vendor=args.vendor, protocol=args.protocol, complete=False,
                  finalize_attempted=False, finalize_written=False, reboot_confirmed=False,
                  post_reboot_usb_verified=False,
                  vid=args.vid, maker_pid=args.pid,
                  normal_pid=args.pid if args.normal_pid is None else args.normal_pid)
    result['transport'] = 'serial' if serial_mode else 'usb'

    def checkpoint():
        write_report(output / 'result.log', result)

    checkpoint()
    client = None
    try:
        if args.vendor in ('fujitsu', 'sony'):
            client = MakerCmdClient(args.vid, args.pid, args.timeout, 120, args.verbose,
                                    protocol=args.protocol, port=args.port, vendor=args.vendor)
            client.connect(negotiate=False)
        else:
            client = make_client(output / 'request', args.timeout, vid=args.vid,
                                  pid=args.pid, protocol=args.protocol, quiet=not args.verbose, **serial_options)
        try:
            if args.vendor in ('fujitsu', 'sony'):
                result['finalize_attempted'] = True
                checkpoint()
                finish_result = client.finish()
                if isinstance(finish_result, dict):
                    result.update(finish_result)
                result['finalize_written'] = True
            else:
                result.update(client.finish())
        except (FSAccessError, RuntimeError, ValueError, OSError, usb.core.USBError) as error:
            if args.vendor == 'sharp':
                request_state = dict(getattr(client, 'finish_result', {}))
                request_state.pop('error', None)
                result.update(request_state)
            if not result['finalize_attempted']:
                raise
            result['request_completion_error'] = repr(error)
        finally:
            try:
                client.close()
            except (FSAccessError, RuntimeError, OSError, usb.core.USBError) as error:
                result['old_handle_cleanup_error'] = repr(error)
            client = None
            checkpoint()
        console('Waiting for reboot and normal-mode response...', file=sys.stderr, flush=True)
        if serial_mode:
            wait_serial_reboot(args, before, result, checkpoint)
        else:
            wait_reboot(args, before, result, checkpoint)
        result['complete'] = True
        return result
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        if client is not None:
            try:
                client.close()
            except (FSAccessError, RuntimeError, OSError, usb.core.USBError) as error:
                result['old_handle_cleanup_error'] = repr(error)
        checkpoint()
        if temporary is not None:
            temporary.cleanup()


def wait_serial_reboot(args, before, result, checkpoint):
    from protocol.shtestmode.serial_transport import matching_ports, open_stream
    from protocol.shtestmode.entry import at_terminal
    target = args.pid if args.normal_pid is None else args.normal_pid
    deadline = time.monotonic() + args.reboot_timeout
    while time.monotonic() < deadline:
        old = matching_ports(args.vid, args.pid, before.device, strict=False)
        if not old:
            result['serial_disappearance_seen'] = True
        if result.get('serial_disappearance_seen'):
            ports = matching_ports(args.vid, target)
            if ports:
                stream = None
                try:
                    stream = open_stream(ports[0], min(args.timeout, max(.01, deadline - time.monotonic())),
                                         getattr(args, 'baud', 115200))
                    wire = b'AT\r'
                    if stream.write(wire) != len(wire):
                        raise OSError('short normal-mode AT write')
                    end = min(deadline, time.monotonic() + args.timeout)
                    raw = bytearray()
                    while time.monotonic() < end:
                        raw.extend(stream.read(max(1, min(4096, stream.in_waiting))))
                        terminal = at_terminal(bytes(raw))
                        if terminal:
                            break
                    if at_terminal(bytes(raw)) == 'ok':
                        result.update(reboot_confirmed=True, post_reboot_serial_verified=True,
                                      serial_reappearance_seen=True, normal_serial_port=ports[0].device,
                                      normal_at_reply_hex=raw.hex())
                        return
                    result['last_observation_error'] = 'normal-mode AT response not confirmed'
                except OSError as error:
                    result['last_observation_error'] = repr(error)
                finally:
                    if stream is not None:
                        stream.close()
            else:
                devices = []
                try:
                    devices = inventory(args.vid, target)
                    if devices:
                        device = devices[0]
                        raw = bytes(device.ctrl_transfer(0xc1, 0x61, 0, 0, 64,
                                                          timeout=max(1, int(args.timeout * 1000))))
                        normal = bool(raw and raw[0] == len(raw) and 0xc0 in raw[1:])
                        if normal and args.protocol == 'G5':
                            from protocol.shtestmode.client import has_shtest_layout
                            normal = not has_shtest_layout(device)
                        if normal:
                            result.update(reboot_confirmed=True, post_reboot_usb_verified=True,
                                          usb_reappearance_seen=True, normal_capability_hex=raw.hex())
                            return
                except (OSError, usb.core.USBError) as error:
                    result['last_observation_error'] = repr(error)
                finally:
                    for device in devices:
                        usb.util.dispose_resources(device)
        checkpoint()
        time.sleep(.25)
    raise TimeoutError('Maker serial disappearance and normal-mode AT response not confirmed')


def main(argv=None):
    parser = ArgumentParser(description='Finish Sharp/Fujitsu/Sony Maker mode and verify reboot.')
    vendors = parser.add_subparsers(dest='vendor', required=True)
    for vendor in ('sharp', 'fujitsu', 'sony'):
        command = vendors.add_parser(vendor, help='')
        add_usb_arguments(command)
        add_protocol_argument(command, vendor, required=True)
        if vendor == 'sharp':
            command.add_argument('--normal-pid', type=usb_id,
                                 help='Sharp PID after reboot (defaults to --pid)')
            command.set_defaults(port=0)
            add_sharp_serial_arguments(command)
        elif vendor == 'sony':
            command.set_defaults(normal_pid=None, serial_port=None)
            command.add_argument('--port', type=int, choices=(0,), default=0)
        else:
            command.set_defaults(normal_pid=None, serial_port=None)
            command.add_argument('--port', type=int, choices=(0, 1, 2), default=0)
        command.add_argument('--timeout', type=float, default=5)
        command.add_argument('--reboot-timeout', type=float, default=120)
        command.add_argument('--output', type=Path, default=None, help='optional capture directory')
        command.add_argument('-v', '--verbose', action='store_true')
    args = parser.parse_args(argv)
    if args.vendor == 'fujitsu' and args.protocol not in FUJITSU_PROTOCOLS:
        parser.error('Fujitsu finish requires --protocol G1|G2|G3|G4|G5')
    if args.vendor == 'sony' and args.protocol != 'G2':
        parser.error('Sony finish requires --protocol G2')
    if args.vendor == 'sharp':
        if args.protocol not in ('G1', 'G3', 'G4', 'G5'):
            parser.error('Sharp finish supports --protocol G1|G3|G4|G5')
    try:
        result = run(args)
        proof = 'serial + AT' if result.get('post_reboot_serial_verified') else 'USB + C0'
        console(f'Maker reboot verified ({proof})')
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (FSAccessError, RuntimeError, ValueError, OSError, usb.core.USBError) as error:
        console(str(error), failed=True, file=sys.stderr)
        return 1


if __name__ == '__main__':
    run_cli(main)
