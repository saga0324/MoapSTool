from __future__ import annotations
import struct
from protocol.mcpc.framing import frame, HOST_ROUTE

MAX_PACKET = 2048
MAX_DATA = MAX_PACKET - 10
MAX_SELECTOR_LINE = 256
G3_MAX_ID = 32


class ProtocolError(ValueError):
    pass


def _u32(value):
    if not 0 <= value <= 0xffffffff:
        raise ProtocolError('sequence outside uint32')
    return value.to_bytes(4, 'big')


def _checked(command, operation, tail):
    return bytes((0xc6, command, operation, sum(tail) & 255)) + tail


def host_wire(payload):
    return frame(HOST_ROUTE, payload)


def mode_info():
    return b'\xc6\x81'


def set_id(identity, max_len=255):
    if not 1 <= max_len <= 255:
        raise ProtocolError('max_len must be in 1..255')
    try:
        raw = identity.encode('ascii')
    except UnicodeError as exc:
        raise ProtocolError('ID must be ASCII') from exc
    if not raw or len(raw) > max_len or not identity.isalnum():
        raise ProtocolError(f'ID requires 1..{max_len} ASCII alphanumeric bytes')
    return b'\xc6\x82' + bytes((len(raw),)) + raw


def encode_selector_items(items, max_bytes=MAX_PACKET - 8):
    if not items:
        raise ProtocolError('selector list must not be empty')
    lines = []
    for item in items:
        if not isinstance(item, str) or '\r' in item or '\n' in item:
            raise ProtocolError('selector entry must be a single line without CR/LF')
        text = item.strip()
        if not text:
            raise ProtocolError('selector entry must not be empty')
        if len(text) > MAX_SELECTOR_LINE:
            raise ProtocolError(f'selector entry exceeds {MAX_SELECTOR_LINE} characters')
        lines.append(text)
    try:
        raw = ('\r\n'.join(lines) + '\r\n').encode('cp932')
    except UnicodeEncodeError as exc:
        raise ProtocolError('selector entry cannot be encoded as Shift-JIS (cp932)') from exc
    if len(raw) > max_bytes:
        raise ProtocolError(f'selector payload exceeds {max_bytes} bytes')
    return raw


def encode_selector_file(path: str, max_bytes=MAX_PACKET - 8):
    if not isinstance(path, str) or '\r' in path or '\n' in path:
        raise ProtocolError('selector file path must be a single line without CR/LF')
    text = path.strip()
    if not text:
        raise ProtocolError('selector file path must not be empty')
    if len(text) > MAX_SELECTOR_LINE:
        raise ProtocolError(f'selector file path exceeds {MAX_SELECTOR_LINE} characters')
    try:
        raw = text.encode('cp932')
    except UnicodeEncodeError as exc:
        raise ProtocolError('selector file path cannot be encoded as Shift-JIS (cp932)') from exc
    if len(raw) > max_bytes:
        raise ProtocolError(f'selector file path exceeds {max_bytes} bytes')
    return raw


def mm_info_get():
    return b'\xc6\x83'


def get_request(selector: bytes, ack_interval=1, extra_window=0, selector_file=False):
    if not selector or len(selector) > MAX_PACKET - 8:
        raise ProtocolError('selector must fit the 2048-byte packet')
    if not 1 <= ack_interval <= 255 or not 0 <= extra_window <= 255:
        raise ProtocolError('invalid window parameters')
    tail = bytes((ack_interval, extra_window)) + struct.pack('>H', len(selector)) + selector
    return _checked(0x86, int(selector_file), tail)


def get_ack(sequence, retransmit=False):
    return _checked(0x86, 0x21 if retransmit else 0x20, _u32(sequence))


def get_abort():
    return b'\xc6\x86\x40'


def put_begin(ack_interval=1, extra_window=0):
    if not 1 <= ack_interval <= 255 or not 0 <= extra_window <= 255:
        raise ProtocolError('invalid window parameters')
    return _checked(0x87, 0x80, bytes((ack_interval, extra_window)))


def reset_for_restore():
    return b'\xc6\x84'


def put_data(sequence, data: bytes, final=False):
    if not data or len(data) > MAX_DATA:
        raise ProtocolError(f'data requires 1..{MAX_DATA} bytes')
    tail = struct.pack('>H', len(data)) + _u32(sequence) + data
    return _checked(0x87, 0x91 if final else 0x90, tail)


def put_abort():
    return b'\xc6\x87\x40'


def size_get_request(selector: bytes, selector_file=False):
    if not selector or len(selector) > MAX_PACKET - 5:
        raise ProtocolError('selector must fit the 2048-byte packet')
    operation = 0x10 if selector_file else 0x00
    return bytes((0xc6, 0x89, operation)) + struct.pack('>H', len(selector)) + selector




def mode_change_zero():
    return b'\xc1\x01\x00'


def _checksum(payload):
    if len(payload) < 4 or payload[3] != sum(payload[4:]) & 255:
        raise ProtocolError('packet checksum mismatch')


def decode_device(payload: bytes):
    if payload == b'\xc1\x01\x00':
        return {'kind': 'mode-change-zero', 'payload_hex': payload.hex(), 'mode_raw': 0}
    if payload in (b'\xc1\x0e\x00',b'\xc1\x0f\x00'):
        return {'kind':'maker-status','payload_hex':payload.hex()}
    if len(payload) < 3 or payload[0] != 0xc6:
        raise ProtocolError('not a supported C6 device packet')
    command, operation = payload[1:3]
    row = {'command': command, 'operation': operation, 'payload_hex': payload.hex()}
    if command == 0x81:
        if len(payload) == 3 and operation != 0x11:
            return {**row, 'kind': 'mode-info', 'mode_raw': operation}
        if len(payload) == 6 and payload[2:5] == b'\x11\x03\xff':
            return {**row, 'kind': 'mode-error', 'detail': payload[5]}
    elif command == 0x82:
        if payload == b'\xc6\x82\x00':
            return {**row, 'kind': 'id-accepted'}
        if len(payload) == 6 and operation == 0x11 and payload[4] == 0xff:
            return {**row, 'kind': 'id-error', 'operation_code': payload[3], 'detail': payload[5]}
    elif command == 0x83:
        if len(payload) == 3 and operation in (0x00, 0x01):
            return {**row, 'kind': 'mm-info', 'mm_ready': operation == 0x01}
        if len(payload) == 6 and payload[2:5] == b'\x11\x04\xff':
            return {**row, 'kind': 'mm-info-error', 'detail': payload[5]}
    elif command == 0x84:
        if payload == b'\xc6\x84\x00':
            return {**row, 'kind': 'reset-accepted'}
        if len(payload) == 6 and payload[2:5] == b'\x11\x07\x46':
            return {**row, 'kind': 'reset-error', 'detail': payload[5]}
    elif command == 0x85:
        if len(payload) == 3 and operation in (0x00, 0x01):
            return {**row, 'kind': 'usb-status', 'status': operation}
    elif command == 0x89:
        if len(payload) == 7 and operation == 0x00:
            return {**row, 'kind': 'size-info', 'bytes': struct.unpack('>I', payload[3:7])[0]}
        if len(payload) == 6 and payload[2:5] == b'\x11\x06\xff':
            return {**row, 'kind': 'size-error', 'detail': payload[5]}
    elif command == 0x86 and operation in (0x90, 0x91):
        if len(payload) < 10:
            raise ProtocolError('short GET data header')
        length = int.from_bytes(payload[4:6], 'big')
        if not 0 <= length <= MAX_DATA or (length == 0 and operation != 0x91) or len(payload) != length + 10:
            raise ProtocolError('GET data length mismatch')
        _checksum(payload)
        return {**row, 'kind': 'get-data', 'sequence': int.from_bytes(payload[6:10], 'big'),
                'final': operation == 0x91, 'data': payload[10:]}
    elif command == 0x87 and operation in (0x20, 0x21):
        if len(payload) != 8:
            raise ProtocolError('PUT acknowledgement length mismatch')
        _checksum(payload)
        return {**row, 'kind': 'put-ack' if operation == 0x20 else 'put-gap',
                'sequence': int.from_bytes(payload[4:8], 'big')}
    elif (command, operation) in ((0x86, 0x92), (0x87, 0x22)) and len(payload) == 3:
        return {**row, 'kind': 'get-end' if command == 0x86 else 'put-end'}
    if command in (0x86, 0x87) and operation == 0x12 and len(payload) == 8:
        _checksum(payload)
        return {**row, 'kind': 'package-error', 'operation_code': payload[4],
                'error_code': payload[5], 'detail': payload[6], 'terminal_raw': payload[7]}
    raise ProtocolError('unrecognized or malformed device packet')


