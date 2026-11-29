import math
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace

import usb.core
import usb.util

from common.io import console, logging_enabled, save_log
from common.cli import require_usb_ids
from protocol.logging import ToolLog
from . import entry
from .client import decode, find_sharp_devices, local_frame, print_reply


class CaptureLog(ToolLog):
    artifact = ToolLog.save
    chunk = ToolLog.append


def local_ok(row):
    frames = row.get('frames', [])
    return (not row.get('remaining_hex') and len(frames) == 1
            and frames[0].get('kind') == 'local'
            and frames[0].get('status') == 0
            and frames[0].get('text', '').strip('\r\n') == 'OK')


def version_ready(row):
    frames = row.get('frames', [])
    return (not row.get('remaining_hex') and len(frames) == 1
            and frames[0].get('kind') == 'local' and frames[0].get('status') == 0
            and frames[0].get('text', '').startswith('V'))


class G4Client:
    protocol = 'G4'
    quiet = False

    def __init__(self, output, timeout=4, *, vid, pid, existing_output=False, quiet=False):
        self.quiet = quiet
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('timeout must be positive')
        devices = find_sharp_devices(vid, pid)
        if len(devices) != 1:
            for device in devices:
                usb.util.dispose_resources(device)
            raise RuntimeError('G4 requires exactly one matching VID/PID device')
        self.dev = devices[0]
        self.vid, self.pid, self.timeout = vid, pid, timeout
        self.output = Path(output)
        self.rows = []
        self.prepared = False
        self.synchronized = True
        self.next_request_at = 0
        self.decoder = entry.Decoder()
        self.pending = []
        self.usb = None
        try:
            if existing_output:
                if not self.output.is_dir():
                    raise RuntimeError('existing capture directory is missing')
            else:
                self.output.mkdir(parents=True, exist_ok=False)
            self.log = CaptureLog(self.output, save_log=logging_enabled())
            options = SimpleNamespace(timeout=max(1, int(timeout * 1000)),
                                      set_configuration=1, model=0, baud=115200)
            self.usb = entry.USB(self.dev, usb.util, options, self.log)
            config = self.usb.configure()
            self.selected = entry.select_transport(config, 0, normal=True, model=0)
            self.usb.claim(self.selected)
            self.usb.negotiate(self.selected, cleanup=True, allow_closed=True)
            self.usb.negotiate(self.selected, mode=1)
            self.usb.cdc_lines(self.selected['control'])
            self._at_ready()
            self.usb.negotiate(self.selected, cleanup=True, allow_closed=True)
            self.usb.negotiate(self.selected, mode=0xc0)
        except BaseException:
            if self.usb is not None:
                self.usb.close()
            else:
                usb.util.dispose_resources(self.dev)
            raise

    def _at_ready(self):
        self.usb.write(self.selected['bulk_out'], b'AT\r')
        raw = bytearray()
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            raw.extend(self.usb.read(self.selected['bulk_in']))
            if b'\r\nOK\r\n' in raw:
                self.log.add('g4_at_ready', raw_hex=raw.hex())
                return
            if b'ERROR' in raw:
                break
        self.log.add('g4_at_failed', raw_hex=raw.hex())
        raise RuntimeError('Could not connect to the G4 handset')

    def close(self):
        save_log(self.output / 'result.log', self.rows)
        if self.usb is not None:
            self.usb.close()
            self.usb = None

    def request(self, name, wire, stream=False):
        if (wire[:3] != b'\xfcVB' or len(wire) < 9
                or int.from_bytes(wire[3:5], 'big') != len(wire) - 5
                or wire[5] != 0xf0
                or int.from_bytes(wire[7:9], 'big') != len(wire) - 9):
            raise ValueError('This operation is not supported on G4')
        text = wire[9:].decode('ascii')
        reads = ('F001\r', 'F003\r', 'F017\r', 'F194\r', 'F184\r', 'F000 0\r',
                 'F950 S\r', 'F950 O\r', 'F950 DIR\r')
        navigation = (re.fullmatch(r'F950 CD [\x21-\x7e]+\r', text)
                      or text in tuple(f'F950 {d}:\r' for d in 'CDEZ'))
        dbgflg = re.fullmatch(r'F952 (3|4) 00100001 (004|006) 1(?: ([0-9A-F]{2}))?\r', text)
        if dbgflg:
            operation, offset, value = dbgflg.groups()
            if (operation == '3' and value is not None
                    or operation == '4' and value is None
                    or operation == '4' and offset == '004' and value not in ('00', '01')
                    or operation == '4' and offset == '006'
                    and value not in ('2A', '30', '39', '62', '63', '81', '9A')):
                dbgflg = None
        if text not in reads and not navigation and not dbgflg:
            raise ValueError('This operation is not supported on G4')
        if not self.synchronized:
            raise RuntimeError('G4 response was incomplete; open a new session before another request')
        delay = self.next_request_at - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        packet = entry.frame(entry.HOST_ROUTE, wire[5:])
        row = dict(name=name, wire_hex=packet.hex(), inner_wire_hex=wire.hex(), reads=[], frames=[])
        self.rows.append(row)
        (self.output / f'{len(self.rows):02d}-request.bin').write_bytes(packet)
        try:
            self.synchronized = False
            self.usb.write(self.selected['bulk_out'], packet)
            row['bytes_written'] = len(packet)
            deadline = time.monotonic() + self.timeout
            complete = False
            while time.monotonic() < deadline:
                if not self.pending:
                    raw = self.usb.read(self.selected['bulk_in'])
                    if raw:
                        row['reads'].append(dict(endpoint=hex(self.selected['bulk_in']), hex=raw.hex()))
                    self.pending.extend(self.decoder.feed(raw))
                    if self.decoder.errors:
                        raise RuntimeError('malformed G4 escaped frame: ' + str(self.decoder.errors))
                while self.pending:
                    frame = self.pending.pop(0)
                    if frame['route_hex'] != entry.DEVICE_ROUTE.hex():
                        raise RuntimeError('unexpected G4 reply route')
                    body = bytes.fromhex(frame['payload_hex'])
                    if body in (b'\xc1\x01\x00', b'\xc1\x0e\x00', b'\xc1\x0f\x00'):
                        self.log.add('g4_startup_notification', payload_hex=body.hex())
                        continue
                    parsed = decode(body)
                    if parsed['kind'] != 'local':
                        raise RuntimeError('unexpected non-local G4 response')
                    row['frames'].append(parsed)
                    if parsed['status'] != 1:
                        complete = True
                        break
                if complete:
                    break
            if self.decoder.buf or self.decoder.active:
                row['remaining_hex'] = self.decoder.buf.hex()
                raise RuntimeError('incomplete G4 reply frame')
            if not complete:
                raise TimeoutError('G4 local response timeout')
            for frame in self.pending:
                if (frame['route_hex'] != entry.DEVICE_ROUTE.hex()
                        or bytes.fromhex(frame['payload_hex']) not in
                        (b'\xc1\x01\x00', b'\xc1\x0e\x00', b'\xc1\x0f\x00')):
                    raise RuntimeError('unexpected extra G4 response')
                self.log.add('g4_startup_notification', payload_hex=frame['payload_hex'])
            self.pending.clear()
            self.synchronized = True
            if stream:
                row['stream_completed'] = True
            self.next_request_at = time.monotonic() + 1
            if not self.quiet:
                print_reply(row)
            return row
        except BaseException as error:
            row['error'] = repr(error)
            raise
        finally:
            save_log(self.output / 'result.log', self.rows)

    def prepare_session(self):
        if not local_ok(self.request('F194/preflight', local_frame(b'F194\r'))):
            return False
        if not self.prepared:
            probe = self.request('F001/session-check', local_frame(b'F001\r'))
            if not version_ready(probe):
                frames = probe['frames']
                if (len(frames) != 1 or frames[0].get('text', '').strip() not in ('ERR', 'NON')):
                    return False
                if not local_ok(self.request('F184/session-prepare', local_frame(b'F184\r'))):
                    raise RuntimeError('Could not prepare the G4 session')
                if not local_ok(self.request('F194/verify', local_frame(b'F194\r'))):
                    return False
                if not version_ready(self.request('F001/session-verify', local_frame(b'F001\r'))):
                    return False
            self.prepared = True
        return True

    def switch_mode(self, mode):
        if mode not in (0, 0x81):
            raise ValueError('unsupported G4 session mode')
        wire = entry.frame(entry.HOST_ROUTE, bytes((0xc1, 1, mode)))
        self.log.artifact('exit-request.bin' if mode == 0 else 'entry-request.bin', wire)
        self.usb.write(self.selected['bulk_out'], wire)

    def finish(self):
        result = self.finish_result = dict(protocol='G4', finalize_attempted=False,
                                           finalize_written=False)
        try:
            if not self.prepare_session():
                raise RuntimeError('G4 session is not ready')
            row = self.request('F001/release-route', local_frame(b'F001\r'))
            if not version_ready(row):
                raise RuntimeError('F001 did not return a version')
            time.sleep(1)
            result['finalize_attempted'] = True
            self.switch_mode(0)
            result['finalize_written'] = True
            return result
        finally:
            save_log(self.output / 'finish.log', result)


def prepare_with_entry(output, timeout, entry_timeout, *, vid, pid, test_pid=None):
    require_usb_ids(SimpleNamespace(vid=vid, pid=pid))
    if test_pid is not None and test_pid != pid:
        raise ValueError('G4 keeps the same USB PID; --test-pid must match --pid')
    root = Path(output)
    root.mkdir(parents=True, exist_ok=False)
    summary = dict(protocol='G4', entry_needed=False, request_written=False, prepared=False)
    client = None
    try:
        client = G4Client(root / 'probe', timeout, vid=vid, pid=pid, quiet=True)
        try:
            already_test = local_ok(client.request('F194/detect-existing-mode', local_frame(b'F194\r')))
        except TimeoutError:
            already_test = False
        if already_test:
            summary['prepared'] = client.prepare_session()
            return 0 if summary['prepared'] else 1
        summary['entry_needed'] = True
        console('Requesting Sharp Maker mode (G4)...', file=sys.stderr, flush=True)
        try:
            client.switch_mode(0x81)
            summary['request_written'] = True
        except usb.core.USBError as error:
            summary['write_usb_error'] = str(error)
        client.close()
        client = None
        deadline = time.monotonic() + entry_timeout
        absent = False
        attempt = 0
        while time.monotonic() < deadline:
            devices = find_sharp_devices(vid, pid)
            count = len(devices)
            for device in devices:
                usb.util.dispose_resources(device)
            if count > 1:
                raise RuntimeError('multiple G4 devices appeared after entry')
            if count == 0:
                absent = True
            elif absent:
                summary['usb_reenumeration_seen'] = True
                attempt += 1
                client = G4Client(root / f'after-entry-{attempt}', timeout, vid=vid, pid=pid, quiet=True)
                try:
                    summary['prepared'] = client.prepare_session()
                    if summary['prepared']:
                        return 0
                except TimeoutError:
                    pass
                finally:
                    client.close()
                    client = None
            time.sleep(.25)
        raise RuntimeError('G4 entry was not confirmed by F194/F184/F194')
    except BaseException as error:
        summary['error'] = repr(error)
        raise
    finally:
        if client is not None:
            client.close()
        save_log(root / 'session.log', summary)
