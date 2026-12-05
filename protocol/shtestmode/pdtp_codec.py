from __future__ import annotations

import struct

from .pdtf_codec import ProtocolError

PROTOCOLS = ('G1', 'G3')

MODE_TRANSFER = 1
MODE_RESTORE = 2
MODE_RESET = 3
MODE_OTHER = 4
MODE_GET_SIZE = 5

VALID_MODES = (MODE_TRANSFER, MODE_RESTORE, MODE_RESET, MODE_OTHER, MODE_GET_SIZE)
VALID_MODES_BY_PROTOCOL = {
    'G1': (MODE_TRANSFER, MODE_RESTORE, MODE_RESET, MODE_OTHER),
    'G3': VALID_MODES,
}
MAX_ID_LEN = 32
MAX_CHUNK = 0x7EF
G1_APER_MAX_BURST = 20000
FATAL_STATUS_THRESHOLD = 0x40
PUT_TAIL_MORE = 0x00
PUT_TAIL_BURST_END = 0x01
PUT_TAIL_FINAL = 0x11
VALID_PUT_TAIL_FLAGS = (PUT_TAIL_MORE, PUT_TAIL_BURST_END, PUT_TAIL_FINAL)

_REQUEST_OPCODES = {
    'G1': {
        'init_check': 0x16,
        'start_session': 0x0E,
        'transfer_info': 0x12,
        'restore_info': 0x14,
        'get_data': 0x04,
        'put_data': 0x06,
        'end_mode': 0x08,
        'reset': 0x0A,
        'finish_session': 0x10,
    },
    'G3': {
        'init_check': 0x18,
        'start_session': 0x10,
        'transfer_info': 0x14,
        'restore_info': 0x16,
        'get_data': 0x04,
        'put_data': 0x06,
        'end_mode': 0x08,
        'reset': 0x0A,
        'get_size': 0x0C,
        'finish_session': 0x12,
    },
}

_REPLY_KINDS = {
    'G1': {
        0x17: 'init-reply',
        0x0F: 'start-reply',
        0x13: 'transfer-info',
        0x15: 'restore-info',
        0x04: 'get-data-more',
        0x05: 'get-data-burst-end',
        0x07: 'put-reply',
        0x09: 'end-reply',
        0x0B: 'other-reply',
        0x11: 'finish-reply',
    },
    'G3': {
        0x19: 'init-reply',
        0x11: 'start-reply',
        0x15: 'transfer-info',
        0x17: 'restore-info',
        0x04: 'get-data-more',
        0x05: 'get-data-burst-end',
        0x07: 'put-reply',
        0x09: 'end-reply',
        0x0B: 'other-reply',
        0x0D: 'size-reply',
        0x13: 'finish-reply',
    },
}


def _normalize_protocol(protocol: str) -> str:
    if not isinstance(protocol, str):
        raise ProtocolError(f'unsupported Sharp PDTP protocol: {protocol!r}')
    normalized = protocol.upper()
    if normalized not in PROTOCOLS:
        raise ProtocolError(f'unsupported Sharp PDTP protocol: {protocol!r}')
    return normalized


def _request_opcode(protocol: str, command: str) -> int:
    proto = _normalize_protocol(protocol)
    opcode = _REQUEST_OPCODES[proto].get(command)
    if opcode is None:
        raise ProtocolError(f'Sharp {proto} PDTP does not support {command}')
    return opcode


def validate_identity(identity: str) -> bytes:
    if not isinstance(identity, str):
        raise ProtocolError('ID must be a string')
    try:
        raw = identity.encode('ascii')
    except UnicodeError as exc:
        raise ProtocolError('ID must be ASCII') from exc
    if not raw or len(raw) > MAX_ID_LEN or not identity.isalnum():
        raise ProtocolError(f'ID requires 1..{MAX_ID_LEN} ASCII alphanumeric bytes')
    return raw


def build_request(opcode: int, arg1: int = 0, arg2: int = 0, data: bytes = b'', flag: int = 0) -> bytes:
    if not 0 <= opcode <= 255 or not 0 <= arg1 <= 255 or not 0 <= arg2 <= 255 or not 0 <= flag <= 255:
        raise ProtocolError('Sharp PDTP header byte out of range')
    if len(data) + 4 > 0xFFFF:
        raise ProtocolError('Sharp PDTP payload exceeds uint16 frame length')
    return (
        bytes((0xF0, flag))
        + struct.pack('>H', len(data) + 4)
        + bytes((0x6D, opcode, arg1, arg2))
        + data
    )


def init_check(protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'init_check'))


def _encode_g1_start_session(mode: int, raw_id: bytes) -> bytes:
    return bytes((0x39, ((mode & 0x07) << 5) | ((len(raw_id) - 1) & 0x1F))) + raw_id


def _decode_g1_transfer_info(data: bytes) -> str:
    if len(data) < 2 or data[0] != 0x4C:
        raise ProtocolError('unrecognized Sharp G1 PDTP transfer-info APER header')
    first = data[1]
    if first < 0x80:
        n, offset = first, 2
    elif (first & 0xC0) == 0x80 and len(data) >= 3:
        n, offset = ((first & 0x3F) << 8) | data[2], 3
    else:
        raise ProtocolError('unsupported Sharp G1 PDTP transfer-info APER length')
    if offset + n != len(data):
        raise ProtocolError('Sharp G1 PDTP transfer-info APER length mismatch')
    return data[offset:].decode('ascii', errors='replace')


def encode_g1_get_data_burst(raw: bytes) -> bytes:
    if len(raw) > G1_APER_MAX_BURST:
        raise ProtocolError(f'Sharp G1 PDTP burst exceeds {G1_APER_MAX_BURST} bytes')
    return b'\x14\x50' + struct.pack('>H', len(raw)) + raw


def decode_g1_get_data_burst(burst: bytes) -> bytes:
    if not burst:
        return b''
    if len(burst) < 4 or burst[:2] != b'\x14\x50':
        raise ProtocolError('unrecognized Sharp G1 PDTP get-data APER header')
    n = struct.unpack_from('>H', burst, 2)[0]
    if len(burst) != 4 + n:
        raise ProtocolError('Sharp G1 PDTP get-data APER length mismatch')
    return burst[4:]


def validate_timestamp(timestamp: str) -> bytes:
    if (not isinstance(timestamp, str) or len(timestamp) != 15 or not timestamp.isascii()
            or not timestamp[:14].isdigit() or timestamp[14] != 'Z'):
        raise ProtocolError('Sharp PDTP timestamp requires 15 ASCII chars (YYYYMMDDHHMMSSZ)')
    return timestamp.encode('ascii')


def encode_g1_put_data_burst(raw: bytes) -> bytes:
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ProtocolError('Sharp G1 PDTP put-data burst must be bytes')
    if len(raw) > G1_APER_MAX_BURST:
        raise ProtocolError(f'Sharp G1 PDTP burst exceeds {G1_APER_MAX_BURST} bytes')
    return b'\x18' + struct.pack('>H', len(raw)) + bytes(raw)


def decode_g1_put_data_burst(burst: bytes) -> bytes:
    if len(burst) < 3 or burst[0] != 0x18:
        raise ProtocolError('unrecognized Sharp G1 PDTP put-data APER header')
    n = struct.unpack_from('>H', burst, 1)[0]
    if len(burst) != 3 + n:
        raise ProtocolError('Sharp G1 PDTP put-data APER length mismatch')
    return burst[3:]


def start_session(mode: int, identity: str, protocol: str = 'G3') -> bytes:
    proto = _normalize_protocol(protocol)
    if mode not in VALID_MODES_BY_PROTOCOL[proto]:
        raise ProtocolError(f'unsupported Sharp {proto} PDTP mode: {mode}')
    raw_id = validate_identity(identity)
    body = _encode_g1_start_session(mode, raw_id) if proto == 'G1' else bytes((mode,)) + raw_id
    return build_request(_request_opcode(proto, 'start_session'), 0, 0, body)


def transfer_info(protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'transfer_info'))


def restore_info(timestamp: str, protocol: str = 'G3') -> bytes:
    proto = _normalize_protocol(protocol)
    ts_bytes = validate_timestamp(timestamp)
    body = b'\x50\x0f' + ts_bytes if proto == 'G1' else ts_bytes
    return build_request(_request_opcode(proto, 'restore_info'), 0, 0, body)


def get_data(protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'get_data'))


def put_data(chunk: bytes, *, tail_flag: int = PUT_TAIL_MORE, flag: int = 0, protocol: str = 'G3') -> bytes:
    proto = _normalize_protocol(protocol)
    if not isinstance(chunk, (bytes, bytearray, memoryview)):
        raise ProtocolError('Sharp PDTP put-data chunk must be bytes')
    if len(chunk) > MAX_CHUNK:
        raise ProtocolError(f'Sharp PDTP put-data frame exceeds {MAX_CHUNK} bytes')
    if tail_flag not in VALID_PUT_TAIL_FLAGS:
        raise ProtocolError(f'unsupported Sharp PDTP put-data tail_flag: 0x{tail_flag:02X}')
    return build_request(_request_opcode(proto, 'put_data'), 0, tail_flag, bytes(chunk), flag=flag)


def iter_put_data_frames(stream: bytes, protocol: str = 'G3'):
    proto = _normalize_protocol(protocol)
    if not isinstance(stream, (bytes, bytearray, memoryview)) or not stream:
        raise ProtocolError('empty Sharp PDTP restore stream')
    view = memoryview(stream)
    bursts = [bytes(view[pos:pos + G1_APER_MAX_BURST]) for pos in range(0, len(view), G1_APER_MAX_BURST)]
    last_burst = len(bursts) - 1
    for burst_idx, raw_burst in enumerate(bursts):
        is_final_burst = burst_idx == last_burst
        wire_burst = encode_g1_put_data_burst(raw_burst) if proto == 'G1' else raw_burst
        slices = [wire_burst[pos:pos + MAX_CHUNK] for pos in range(0, len(wire_burst), MAX_CHUNK)]
        last_slice = len(slices) - 1
        for slice_idx, chunk in enumerate(slices):
            if slice_idx < last_slice:
                tail_flag, frame_flag, progress = PUT_TAIL_MORE, 1, 0
            else:
                tail_flag = PUT_TAIL_FINAL if is_final_burst else PUT_TAIL_BURST_END
                frame_flag, progress = 0, len(raw_burst)
            yield put_data(chunk, tail_flag=tail_flag, flag=frame_flag, protocol=proto), tail_flag, progress


def end_mode(protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'end_mode'))


def get_size(protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'get_size'))


def finish_session(error_flag: int = 0, protocol: str = 'G3') -> bytes:
    return build_request(_request_opcode(protocol, 'finish_session'), error_flag & 0xFF, 0)


def cancel(code: int = 0) -> bytes:
    return bytes((0xC6, 0x85, code & 0xFF))


def decode_device(payload: bytes, protocol: str = 'G3') -> dict:
    proto = _normalize_protocol(protocol)
    if payload == b'\xc1\x01\x00':
        return {'kind': 'mode-change-zero', 'payload_hex': payload.hex(), 'mode_raw': 0}
    if len(payload) == 3 and payload[:2] == b'\xc6\x85':
        return {'kind': 'cancel', 'code': payload[2], 'payload_hex': payload.hex()}
    if len(payload) < 8 or payload[0] not in (0xF0, 0xF1) or payload[4] != 0x6D:
        raise ProtocolError(f'unrecognized or malformed Sharp {proto} PDTP device packet')
    inner_len = struct.unpack_from('>H', payload, 2)[0]
    if inner_len < 4 or len(payload) != 4 + inner_len:
        raise ProtocolError(f'Sharp {proto} PDTP frame length mismatch')
    lead, flag = payload[0], payload[1]
    opcode, status, tail_flag = payload[5], payload[6], payload[7]
    kind = _REPLY_KINDS[proto].get(opcode)
    if kind is None:
        raise ProtocolError(f'unrecognized Sharp {proto} PDTP opcode: 0x{opcode:02X}')
    data = payload[8:]
    row = {
        'kind': kind,
        'protocol': proto,
        'lead': lead,
        'flag': flag,
        'opcode': opcode,
        'status': status,
        'tail_flag': tail_flag,
        'fatal': status > FATAL_STATUS_THRESHOLD,
        'data': data,
        'payload_hex': payload.hex(),
    }
    if kind == 'transfer-info':
        if proto == 'G1':
            row['timestamp'] = _decode_g1_transfer_info(data) if data else ''
        else:
            row['timestamp'] = data.decode('ascii', errors='replace')
    elif kind == 'get-data-burst-end':
        row['final'] = tail_flag == 0x11
        row['more'] = tail_flag == 0x01
    elif kind == 'size-reply' and len(data) == 4:
        row['size_kb'] = struct.unpack('<I', data)[0]
    return row
