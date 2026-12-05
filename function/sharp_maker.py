#!/usr/bin/env python3
from common.cli import run_cli, ArgumentParser, add_protocol_argument
import math
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
import usb.core
import usb.util
from common.io import console, logging_enabled, save_log
from common.cli import add_usb_arguments, usb_id, require_usb_ids, add_sharp_serial_arguments, sharp_serial_options
from protocol.shtestmode.client import Client, prepare_session, find_sharp_devices, has_shtest_layout


def make_client(output, timeout=4, *, vid, pid, protocol='G5', existing_output=False,
                serial_port=None, baud=115200, quiet=False):
    from protocol.shtestmode.serial_transport import (
        uses_serial, SerialClient, SerialG4Client, SerialG3Client, SerialG1Client,
    )
    if protocol not in ('G1', 'G3', 'G4', 'G5'):
        raise ValueError('Sharp protocol must be G1, G3, G4 or G5')
    if uses_serial(serial_port, protocol=protocol, vid=vid, pid=pid):
        client = {'G1': SerialG1Client, 'G3': SerialG3Client, 'G4': SerialG4Client, 'G5': SerialClient}[protocol]
        return client(output, timeout, vid=vid, pid=pid, port=serial_port, baud=baud,
                      existing_output=existing_output, quiet=quiet)
    if protocol in ('G1', 'G3', 'G4'):
        from protocol.shtestmode.g4 import G4Client
        from protocol.shtestmode.g3 import G3Client
        from protocol.shtestmode.g1 import G1Client
        client = {'G1': G1Client, 'G3': G3Client, 'G4': G4Client}[protocol]
        return client(output, timeout, vid=vid, pid=pid, existing_output=existing_output, quiet=quiet)
    return Client(output, timeout, vid=vid, pid=pid, existing_output=existing_output, quiet=quiet)


def load_entry_transport():
    try:
        import protocol.shtestmode.entry as shpdtfprobe
    except ImportError as exc:
        raise RuntimeError('normal-mode entry requires protocol.shtestmode.entry') from exc
    return shpdtfprobe


def activate_normal_c0(probe, transport, *, at_timeout=None):
    config = transport.configure()
    selected = probe.select_transport(config, 0, normal=True, model=0)
    transport.log.add('transport', **selected)
    transport.claim(selected)
    transport.negotiate(selected, cleanup=True, allow_closed=True)
    if at_timeout is not None:
        transport.negotiate(selected, mode=1)
        options = SimpleNamespace(cdc_lines=True, at_command=['AT'], at_link_mode=1,
                                  at_response_seconds=at_timeout)
        probe.at_session(transport, selected, options, transport.log, {})
        transport.negotiate(selected, cleanup=True, allow_closed=True)
    transport.negotiate(selected, mode=0xC0)
    return selected


def enter_shtestmode(dev, output, timeout, entry_timeout, *, vid, pid, serial_port=None,
                     verify_normal=False, protocol='G5', baud=115200):
    require_usb_ids(SimpleNamespace(vid=vid, pid=pid))
    if protocol not in ('G1', 'G3', 'G4', 'G5'):
        raise ValueError('Sharp protocol must be G1, G3, G4 or G5')
    probe = load_entry_transport()
    log = probe.Log(output)
    result = {'normal_vid': hex(dev.idVendor), 'normal_pid': hex(dev.idProduct),
              'target_vid': hex(vid), 'target_pid': hex(pid),
              'write_attempted': False, 'request_written': False,
              'target_seen': False, 'complete': False}
    transport = probe.USB(dev, usb.util,
                          SimpleNamespace(timeout=max(1, int(timeout * 1000)),
                                          set_configuration=1, model=0, baud=baud), log)
    try:
        try:
            options = dict(at_timeout=timeout) if protocol in ('G1', 'G3', 'G4') else {}
            selected = activate_normal_c0(probe, transport, **options)
            if verify_normal:
                options = SimpleNamespace(normal_endian='big', timeout=max(1, int(timeout * 1000)))
                probe.preflight_status(transport, selected, options, log, result)
            mode = 1 if protocol in ('G1', 'G3', 'G4') else 0x81
            wire = probe.frame(probe.HOST_ROUTE, bytes((0xc1, 1, mode)))
            log.artifact(f'c101{mode:02x}-request.bin', wire)
            result['write_attempted'] = True
            console('Requesting Sharp Maker mode...', file=sys.stderr, flush=True)
            try:
                transport.write(selected['bulk_out'], wire)
                result['request_written'] = True
            except usb.core.USBError as exc:
                result['write_usb_error'] = str(exc)
                log.add('entry_write_usb_error', error=str(exc))
        finally:
            try:
                transport.close()
            except usb.core.USBError as exc:
                result['release_usb_error'] = str(exc)
                log.add('entry_release_usb_error', error=str(exc))
        from protocol.shtestmode.serial_transport import uses_serial, wait_ready
        if uses_serial(serial_port):
            console(f'Waiting for Maker serial {vid:04X}:{pid:04X} (up to {entry_timeout:g} s)', file=sys.stderr, flush=True)
            target = wait_ready(vid, pid, entry_timeout, serial_port)
            result.update(target_seen=True, target_pid=hex(pid), complete=True, serial_port=target.device)
            return
        console(f'Waiting for Maker USB {vid:04X}:{pid:04X} (up to {entry_timeout:g} s)', file=sys.stderr, flush=True)
        deadline = time.monotonic() + entry_timeout
        while True:
            try:
                devices = find_sharp_devices(vid,pid)
            except usb.core.USBError as exc:
                result['last_discovery_usb_error'] = str(exc)
                devices = []
            if len(devices) > 1:
                raise RuntimeError('multiple matching USB devices detected')
            if devices:
                target = devices[0]
                try:
                    ready = has_shtest_layout(target)
                except usb.core.USBError as exc:
                    result['last_descriptor_usb_error'] = str(exc)
                    ready = False
                finally:
                    try:
                        usb.util.dispose_resources(target)
                    except usb.core.USBError as exc:
                        result['last_dispose_usb_error'] = str(exc)
                if ready:
                    result['target_seen'] = True
                    result['target_pid'] = hex(target.idProduct)
                    result['complete'] = True
                    log.add('shtestmode_detected', vid=hex(vid), pid=hex(target.idProduct))
                    return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('SHTESTMODE entry timed out: no matching device with supported test interfaces appeared')
            time.sleep(min(0.25, remaining))
    except BaseException as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        save_log(Path(output) / 'result.log',result)


def prepare_with_entry(output, timeout, entry_timeout, *, vid, pid, test_pid=None, protocol='G5',
                       serial_port=None, baud=115200):
    require_usb_ids(SimpleNamespace(vid=vid, pid=pid))
    from protocol.shtestmode.serial_transport import uses_serial
    if uses_serial(serial_port, protocol=protocol, vid=vid, pid=pid):
        return prepare_serial_entry(output, timeout, entry_timeout, vid=vid, pid=pid,
                                    test_pid=test_pid, protocol=protocol, serial_port=serial_port, baud=baud)
    if protocol in ('G1', 'G3', 'G4'):
        from protocol.shtestmode.g4 import prepare_with_entry as prepare_g4
        options = {}
        if protocol == 'G1':
            from protocol.shtestmode.g1 import G1Client
            options['client_type'] = G1Client
        elif protocol == 'G3':
            from protocol.shtestmode.g3 import G3Client
            options['client_type'] = G3Client
        if output is not None:
            return prepare_g4(output, timeout, entry_timeout, vid=vid, pid=pid, test_pid=test_pid, **options)
        with tempfile.TemporaryDirectory(prefix='moapstool-g4-') as temporary:
            return prepare_g4(Path(temporary) / 'session', timeout, entry_timeout,
                              vid=vid, pid=pid, test_pid=test_pid, **options)
    if protocol != 'G5':
        raise ValueError('Sharp protocol must be G1, G3, G4 or G5')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    summary = {'entry_needed': False, 'prepared': False}
    try:
        if test_pid is not None and (type(test_pid) is not int or not 0 <= test_pid <= 0xffff):
            raise ValueError('test PID must be an integer in 0..65535')
        target_pid = pid if test_pid is None else test_pid
        devices = find_sharp_devices(vid,pid)
        using_test_fallback = not devices and target_pid != pid
        if not devices and target_pid != pid:
            devices = find_sharp_devices(vid,target_pid)
        if len(devices) != 1:
            raise RuntimeError('Sharp Maker entry requires exactly one matching VID/PID device')
        dev = devices[0]
        if not has_shtest_layout(dev):
            if using_test_fallback:
                usb.util.dispose_resources(dev)
                raise RuntimeError('test PID device lacks SHTESTMODE interfaces')
            summary['entry_needed'] = True
            enter_shtestmode(dev, output / 'entry', timeout, entry_timeout, vid=vid, pid=target_pid)
            client_pid = target_pid
        else:
            client_pid = pid if test_pid is None else dev.idProduct
            usb.util.dispose_resources(dev)
        summary['test_pid'] = hex(client_pid)
        client = Client(output, timeout, vid=vid, pid=client_pid, existing_output=True, quiet=True)
        try:
            summary['prepared'] = prepare_session(client)
        finally:
            client.close()
        return 0 if summary['prepared'] else 1
    except BaseException as exc:
        summary['error'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        save_log(output / 'session.log',summary)

def prepare_serial_entry(output, timeout, entry_timeout, *, vid, pid, test_pid=None,
                         protocol='G5', serial_port=None, baud=115200):
    from protocol.shtestmode.serial_transport import matching_ports
    if protocol not in ('G1', 'G3', 'G4', 'G5'):
        raise ValueError('Sharp protocol must be G1, G3, G4 or G5')
    if test_pid is not None and (type(test_pid) is not int or not 0 <= test_pid <= 65535):
        raise ValueError('test PID must be in 0..65535')
    target_pid = pid if test_pid is None else test_pid
    existing = matching_ports(vid, target_pid, serial_port)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    summary = dict(entry_needed=False, prepared=False, transport='serial', test_pid=hex(target_pid))
    try:
        if existing:
            client = make_client(output, timeout, vid=vid, pid=target_pid, protocol=protocol,
                                 existing_output=True, serial_port=serial_port, baud=baud, quiet=True)
            try:
                summary['serial_port'] = client.port_info.device
                summary['prepared'] = prepare_session(client)
                if summary['prepared']:
                    if protocol in ('G1', 'G3', 'G4') and client.version_text:
                        console(f'Sharp {protocol} Maker version: ' + client.version_text.replace('\r', ' / '), flush=True)
                    return 0
                summary['serial_preflight_error'] = 'Maker handshake was rejected'
            except (RuntimeError, TimeoutError) as error:
                summary['serial_preflight_error'] = repr(error)
            finally:
                client.close()
            if target_pid != pid:
                raise RuntimeError('existing test PID serial port did not confirm Maker')
            existing = []
        if not existing:
            devices = find_sharp_devices(vid, pid)
            if len(devices) != 1:
                for device in devices:
                    usb.util.dispose_resources(device)
                raise RuntimeError('Sharp normal-mode entry requires exactly one matching USB device')
            summary['entry_needed'] = True
            options = dict(verify_normal=True) if summary.get('serial_preflight_error') else {}
            enter_shtestmode(devices[0], output / 'entry', timeout, entry_timeout,
                             vid=vid, pid=target_pid, serial_port=serial_port, protocol=protocol, baud=baud, **options)
        client = make_client(output, timeout, vid=vid, pid=target_pid, protocol=protocol,
                             existing_output=True, serial_port=serial_port, baud=baud, quiet=True)
        try:
            summary['serial_port'] = client.port_info.device
            summary['prepared'] = prepare_session(client)
        finally:
            client.close()
        if not summary['prepared']:
            raise RuntimeError('Sharp Maker serial session preparation was not confirmed')
        if protocol in ('G1', 'G3', 'G4') and client.version_text:
            console(f'Sharp {protocol} Maker version: ' + client.version_text.replace('\r', ' / '), flush=True)
        return 0
    except BaseException as error:
        summary['error'] = repr(error)
        raise
    finally:
        save_log(output / 'session.log', summary)


def main(argv=None):
    parser = ArgumentParser(description='Enter and prepare Sharp Maker mode.')
    add_usb_arguments(parser)
    add_protocol_argument(parser, 'sharp', required=True)
    parser.add_argument('--test-pid', type=usb_id, help='PID after entry (defaults to --pid)')
    parser.add_argument('--output', type=Path, help='optional capture directory')
    parser.add_argument('--timeout', type=float, default=4)
    parser.add_argument('--entry-timeout', type=float, default=90)
    add_sharp_serial_arguments(parser)
    args = parser.parse_args(argv)
    if not all(math.isfinite(value) and value > 0 for value in (args.timeout, args.entry_timeout)):
        parser.error('timeout and entry-timeout must be positive and finite')
    output = args.output
    reported_output = output
    temporary = None
    if output is None:
        if logging_enabled():
            output = Path('captures') / ('sharp-maker-' + str(time.time_ns()))
        else:
            temporary = tempfile.TemporaryDirectory(prefix='moapstool-maker-')
            output = Path(temporary.name) / 'session'
    try:
        options = sharp_serial_options(args)
    except ValueError as error:
        parser.error(str(error))
    try:
        code = prepare_with_entry(output, args.timeout, args.entry_timeout,
                                  vid=args.vid, pid=args.pid, test_pid=args.test_pid, protocol=args.protocol, **options)
        if code == 0:
            message = f'Sharp Maker ready ({args.protocol}).'
            if reported_output is not None or (logging_enabled() and output is not None):
                message += f' Capture: {output.resolve()}'
            console(message)
        else:
            message = 'Maker handshake failed.'
            if reported_output is not None or (logging_enabled() and output is not None):
                message += f' Capture: {output.resolve()}'
            console(message, failed=True, file=sys.stderr)
        return code
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (RuntimeError, ValueError, OSError, usb.core.USBError) as error:
        console(str(error), failed=True, file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == '__main__':
    run_cli(main)
