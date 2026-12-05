import math
from pathlib import Path
import sys
import time
from types import SimpleNamespace

import serial
from serial.tools import list_ports

from common.cli import require_usb_ids
from common.io import save_log
from .client import Client
from .g4 import CaptureLog, G4Client
from .g3 import G3Client
from .g1 import G1Client
from protocol.mcpc.framing import Decoder


def uses_serial(port=None, *, protocol='G5', vid=None, pid=None):
    if port is not None:
        return True
    if sys.platform != 'darwin':
        return False
    if protocol in ('G1', 'G3', 'G4'):
        return bool(matching_ports(vid, pid))
    return True


def matching_ports(vid, pid, port=None, *, strict=True):
    require_usb_ids(SimpleNamespace(vid=vid, pid=pid))
    matches = []
    for item in list_ports.comports():
        if (item.vid, item.pid) == (vid, pid):
            if port is None or item.device == port:
                matches.append(item)
    if port is None:
        paths = {item.device for item in matches}
        matches = [item for item in matches if not (
            item.device.startswith('/dev/tty.') and '/dev/cu.' + item.device[9:] in paths)]
    if len(matches) > 1:
        raise RuntimeError('multiple matching Sharp serial ports; specify --serial-port: ' +
                           ', '.join(sorted(item.device for item in matches)))
    if strict and port is not None and not matches:
        other = next((item for item in list_ports.comports() if item.device == port), None)
        if other is not None:
            raise ValueError('--serial-port VID/PID does not match --vid/--pid')
    return matches


def selected_port(vid, pid, port=None):
    matches = matching_ports(vid, pid, port)
    if not matches:
        raise RuntimeError('matching Sharp Maker serial port not found; enter Maker first or specify --serial-port')
    return matches[0]


def open_stream(info, timeout, baud):
    if not math.isfinite(timeout) or timeout <= 0 or type(baud) is not int or not 1 <= baud <= 4000000:
        raise ValueError('positive timeout and baud in 1..4000000 required')
    stream = serial.Serial()
    try:
        stream.port = info.device
        stream.baudrate = baud
        stream.timeout = min(.1, timeout)
        stream.write_timeout = timeout
        stream.xonxoff = stream.rtscts = stream.dsrdtr = False
        stream.dtr = stream.rts = False
        if sys.platform != 'win32':
            stream.exclusive = True
        stream.open()
        return stream
    except BaseException:
        stream.close()
        raise


class SerialIO:
    def __init__(self, stream):
        self.stream = stream

    def write(self, endpoint, data, **kwargs):
        written = self.stream.write(data)
        if written != len(data):
            raise RuntimeError(f'short serial write: {written}/{len(data)}')
        return written

    def read(self, endpoint, size=4096, **kwargs):
        available = self.stream.in_waiting
        return bytes(self.stream.read(max(1, min(size, available))))

    def close(self):
        self.stream.close()


def prepare_output(output, existing):
    output = Path(output)
    if existing:
        if not output.is_dir():
            raise RuntimeError('existing capture directory is missing')
    else:
        output.mkdir(parents=True, exist_ok=False)
    return output


class SerialClient(Client):
    protocol = 'G5'

    def __init__(self, output, timeout=4, *, vid, pid, port=None, baud=115200, existing_output=False, quiet=False):
        self.quiet = quiet
        info = selected_port(vid, pid, port)
        self.output = prepare_output(output, existing_output)
        self.vid, self.pid, self.timeout = vid, pid, timeout
        self.rows, self.claimed = [], []
        self.port_info = info
        self.dev = SerialIO(open_stream(info, timeout, baud))
        self.closed = False
        self.synchronized = True

    def request(self, name, wire, stream=False):
        if not self.synchronized:
            raise RuntimeError('incomplete Sharp serial response; open a new session before another request')
        self.synchronized = False
        row = super().request(name, wire, stream)
        if (row.get('remaining_hex') or row.get('unparsed_hex') or not row['frames']
                or not stream and len(row['frames']) != 1
                or stream and not row.get('stream_completed')):
            raise RuntimeError('missing, multiple or incomplete Sharp serial response')
        self.synchronized = True
        return row

    def close(self):
        if not self.closed:
            try:
                self.dev.close()
            finally:
                self.closed = True
                save_log(self.output / 'result.log', self.rows)


class SerialG4Client(G4Client):
    def __init__(self, output, timeout=4, *, vid, pid, port=None, baud=115200, existing_output=False, quiet=False):
        self.quiet = quiet
        info = selected_port(vid, pid, port)
        self.output = prepare_output(output, existing_output)
        self.vid, self.pid, self.timeout = vid, pid, timeout
        self.rows, self.pending = [], []
        self.prepared = False
        self.version_text = None
        self.synchronized = True
        self.next_request_at = 0
        self.decoder = Decoder()
        self.port_info = info
        self.selected = {'bulk_in': 0, 'bulk_out': 0}
        self.log = CaptureLog(self.output)
        self.usb = SerialIO(open_stream(info, timeout, baud))


class SerialG3Client(G3Client, SerialG4Client):
    pass


class SerialG1Client(G1Client, SerialG4Client):
    pass


def wait_ready(vid, pid, seconds, port=None):
    deadline = time.monotonic() + seconds
    last_error = None
    while True:
        try:
            matches = matching_ports(vid, pid, port)
        except OSError as error:
            last_error = str(error)
            matches = []
        if matches:
            return matches[0]
        if time.monotonic() >= deadline:
            raise TimeoutError(f'Sharp Maker serial port did not appear (expected VID=0x{vid:04X}, PID=0x{pid:04X}); '
                               'if Maker uses a different PID, pass --test-pid MAKER_PID' +
                               (': ' + last_error if last_error else ''))
        time.sleep(min(.25, max(0, deadline - time.monotonic())))
