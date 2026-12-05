from pathlib import Path
import re
import sys
import time
import usb.core
import usb.util
from common.io import print_result, save_log, logging_enabled
from common.textlog import append_event

def integer(s):
    return int(s, 0)


def ccpu_frame(command):
    body = bytes.fromhex('e4000000e000000040000000') + len(command).to_bytes(2, 'little') + b'\0\0' + command
    return b'UVB' + len(body).to_bytes(2, 'big') + body


def local_frame(command, field=0x0D):
    body = bytes([0xF0, field]) + len(command).to_bytes(2, 'big') + command
    return b'\xfcVB' + len(body).to_bytes(2, 'big') + body


def nv_read_command(area, group, item, offset, length):
    if not (1 <= area <= 4 and 1 <= group <= 100 and 1 <= item <= 1000 and
            0 <= offset <= 0xFFFF and 1 <= length <= 0x7FD):
        raise ValueError('invalid NV key or length')
    return bytes([0xC4, 0x04, area, group]) + item.to_bytes(2, 'big') + \
        offset.to_bytes(2, 'big') + length.to_bytes(2, 'big')


def nv_write_command(area, group, item, offset, data):
    if not (1 <= area <= 4 and 1 <= group <= 100 and 1 <= item <= 1000 and
            0 <= offset <= 0xFFFF and 1 <= len(data) <= 0x7FD):
        raise ValueError('invalid NV key or data length')
    return bytes([0xC4, 0x05, area, group]) + item.to_bytes(2, 'big') + \
        offset.to_bytes(2, 'big') + data




def decode(body):
    if len(body) >= 16 and body[:12] == bytes.fromhex('e0000000e400000040000000'):
        count = int.from_bytes(body[12:16], 'little')
        if count != len(body) - 16:
            raise ValueError('CCPU reply length mismatch')
        p = body[16:]
        return {'kind': 'ccpu', 'payload_hex': p.hex(), 'command_hex': p[:2].hex(),
                'status': p[2] if len(p) >= 3 else None, 'data_hex': p[3:].hex()}
    if len(body) >= 4 and body[0] == 0xF0:
        count = int.from_bytes(body[2:4], 'big')
        if count != len(body) - 4:
            raise ValueError('local text length mismatch')
        return {'kind': 'local', 'status': body[1], 'text': body[4:].decode('ascii', 'backslashreplace')}
    return {'kind': 'other', 'payload_hex': body.hex()}


def print_reply(row, *, summarize=False):
    frames = row['frames']
    last = frames[-1] if frames else {}
    failed = (last.get('status') != 0 or bool(row.get('remaining_hex'))
              or last.get('text', '').strip() in ('ERR', 'NG', 'ERROR'))
    display = row
    if summarize:
        display = {'name': row['name'], 'stream_completed': row['stream_completed'],
                   'final_text': last.get('text')}
    print_result({**display, 'complete': not failed}, file=sys.stderr, flush=True)


def parse_listing(frames):
    text = ''.join(f.get('text', '') for f in frames if f.get('status') == 1)
    lines = text.splitlines()
    counts = [int(m.group(1)) for line in lines if (m := re.fullmatch(r'(\d+)Files', line))]
    entries = []
    for line in lines:
        match = re.fullmatch(r'(.*?)\s+(\d{4}/\d{2}/\d{2} \d{2}:\d{2}\.\d{2}) (Dir|\d+(?:Byte|KB|MB))', line)
        if match:
            name, date, size = match.groups()
            entries.append({'name': name, 'name_truncated': name.endswith('~'),
                            'modified': date, 'kind': 'directory' if size == 'Dir' else 'file',
                            'display_size': size})
    count = counts[0] if len(counts) == 1 else None
    return {'text': text, 'declared_count': count, 'parsed_count': len(entries),
            'count_matches': count is not None and count == len(entries), 'entries': entries}


def prepare_session(client):
    if getattr(client, 'protocol', None) in ('G1', 'G3', 'G4'):
        return client.prepare_session()
    row = client.request('F194/preflight', local_frame(b'F194\r'))
    if any(f.get('text') == 'NON\r' for f in row['frames']):
        row = client.request('F184/session-prepare', local_frame(b'F184\r'))
        if not any(f.get('status') == 0 and f.get('text') == 'OK\r' for f in row['frames']):
            raise RuntimeError('F184 did not acknowledge session preparation')
        row = client.request('F194/verify', local_frame(b'F194\r'))
    return any(f.get('status') == 0 and f.get('text') == 'OK\r' for f in row['frames'])


def find_sharp_devices(vid, pid):
    if type(vid) is not int or type(pid) is not int or not 0 <= vid <= 0xffff or not 0 <= pid <= 0xffff:
        raise ValueError('SHTESTMODE access requires --vid and --pid')
    return list(usb.core.find(find_all=True, idVendor=vid, idProduct=pid) or [])


def has_shtest_layout(dev):
    try:
        config = dev.get_active_configuration()
    except usb.core.USBError:
        config = dev[0]
    interfaces, endpoints = set(), set()
    for interface in config:
        if interface.bAlternateSetting == 0 and interface.bInterfaceNumber in (0, 1):
            interfaces.add(interface.bInterfaceNumber)
            endpoints.update((ep.bEndpointAddress, ep.bmAttributes & 3) for ep in interface)
    return interfaces == {0, 1} and {(0x01, 2), (0x82, 2)} <= endpoints


class Client:
    quiet = False

    def __init__(self, output, timeout=4, *, vid, pid, existing_output=False, quiet=False):
        self.quiet = quiet
        from common.cli import require_usb_ids
        from types import SimpleNamespace
        require_usb_ids(SimpleNamespace(vid=vid,pid=pid))
        self.vid, self.pid = vid, pid
        self.output, self.timeout = Path(output), timeout
        if existing_output:
            if not self.output.is_dir():
                raise RuntimeError('existing capture directory is missing')
        else:
            self.output.mkdir(parents=True, exist_ok=False)
        devices = find_sharp_devices(vid,pid)
        self.dev = devices[0] if len(devices) == 1 else None
        self.claimed = []
        self.rows = []
        if self.dev is None:
            raise RuntimeError('requires exactly one matching VID/PID device; enter SHTESTMODE first')
        try:
            if not has_shtest_layout(self.dev):
                raise RuntimeError('Sharp device lacks supported SHTESTMODE interfaces; run sharp maker first')
        except BaseException:
            usb.util.dispose_resources(self.dev)
            raise
        try:
            for i in (0, 1):
                usb.util.claim_interface(self.dev, i)
                self.claimed.append(i)
        except BaseException:
            self.close()
            raise

    def close(self):
        save_log(self.output / 'result.log',self.rows)
        for i in reversed(self.claimed):
            usb.util.release_interface(self.dev, i)
        usb.util.dispose_resources(self.dev)

    def finish(self):
        result = self.finish_result = dict(protocol='G5', finalize_attempted=False,
                                           finalize_written=False)
        try:
            if not prepare_session(self):
                raise RuntimeError('Sharp session is not ready')
            row = self.request('F001/release-route', local_frame(b'F001\r'))
            frames = row.get('frames', [])
            if (len(frames) != 1 or row.get('remaining_hex')
                    or frames[0].get('kind') != 'local' or frames[0].get('status') != 0
                    or not frames[0].get('text', '').startswith('V')):
                raise RuntimeError('F001 did not return a version')
            result['f001_verified'] = True
            time.sleep(1)
            wire = bytes.fromhex('fc56420003c10100')
            (self.output / 'exit-request.bin').write_bytes(wire)
            result['finalize_attempted'] = True
            if logging_enabled():
                append_event(self.output / 'traffic.log', 'sharp_tx', endpoint=1,
                             raw_hex=wire.hex(), name='Maker END')
            count = int(self.dev.write(1, wire, timeout=max(1, int(self.timeout * 1000))))
            if count != len(wire):
                raise RuntimeError('short END write')
            result['finalize_written'] = True
            return result
        except BaseException as error:
            result['error'] = repr(error)
            raise
        finally:
            save_log(self.output / 'finish.log', result)

    def request(self, name, wire, stream=False):
        row = {'name': name, 'wire_hex': wire.hex(), 'reads': [], 'frames': []}
        self.rows.append(row)
        (self.output / f'{len(self.rows):02d}-request.bin').write_bytes(wire)
        if logging_enabled():
            append_event(self.output / 'traffic.log', 'sharp_tx', endpoint=1, raw_hex=wire.hex(), name=name)
        row['bytes_written'] = int(self.dev.write(1, wire, timeout=5000))
        if row['bytes_written'] != len(wire):
            raise RuntimeError('short USB write')
        buffer = bytearray()
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                chunk = bytes(self.dev.read(0x82, 4096, timeout=200))
            except usb.core.USBError as e:
                if getattr(e, 'backend_error_code', None) in (-7, -116) or 'timeout' in str(e).lower():
                    continue
                raise
            if logging_enabled():
                append_event(self.output / 'traffic.log', 'sharp_rx', endpoint=0x82, raw_hex=chunk.hex())
            row['reads'].append({'endpoint': '0x82', 'hex': chunk.hex()})
            buffer.extend(chunk)
            while len(buffer) >= 5:
                if buffer[:3] != b'V\xfcB':
                    row['unparsed_hex'] = buffer.hex()
                    break
                count = int.from_bytes(buffer[3:5], 'big')
                if len(buffer) < count + 5:
                    break
                body = bytes(buffer[5:count + 5])
                del buffer[:count + 5]
                row['frames'].append(decode(body))
            if row['frames'] and (not stream or row['frames'][-1].get('status') != 1):
                break
        if stream:
            row['stream_completed'] = bool(row['frames'] and row['frames'][-1].get('status') != 1 and not buffer)
        if buffer:
            row['remaining_hex'] = buffer.hex()
        if wire[:3] == b'UVB' and row['frames']:
            command = wire[21:]
            frame = row['frames'][0]
            if frame.get('kind') != 'ccpu' or frame.get('command_hex') != command[:2].hex():
                raise ValueError('reply does not match CCPU request')
            if frame.get('status') == 0:
                data = bytes.fromhex(frame['data_hex'])
                if command[:2] == b'\xc4\x04':
                    expected = int.from_bytes(command[8:10], 'big')
                elif command[:2] == b'\xc4\x02':
                    expected = int.from_bytes(command[7:9], 'big') * (4, 2, 1)[command[2]]
                elif command[:2] == b'\xc4\x05':
                    expected = 0
                else:
                    expected = None
                if expected is None:
                    row['data_length_verified'] = len(data)
                elif len(data) != expected:
                    raise ValueError(f'received {len(data)} data bytes, expected {expected}')
                row['data_length_verified'] = len(data)
                target = self.output / f'{len(self.rows):02d}-data.bin'
                target.write_bytes(data)
                row['data_file'] = str(target.resolve())
        if not self.quiet:
            print_reply(row, summarize=stream)
        save_log(self.output / 'result.log',self.rows)
        return row
