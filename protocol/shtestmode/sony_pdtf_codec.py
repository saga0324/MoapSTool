import struct

from crypto.misty1 import FormatError

MAX_ID_LEN = 32
MAX_FRAGMENT = 2031
CHANNEL = 0x02

OP_SCAN = 0x00
OP_GET_FIRST = 0x01
OP_GET_NEXT = 0x02
OP_GET_TIME = 0x03
OP_PUT_DATA = 0x05
OP_SET_TIME = 0x06
OP_FINALIZE_RESTORE = 0x07
OP_TOTAL_SIZE = 0x08
OP_SET_ID = 0x09
OP_SET_TOTAL_SIZE = 0x0A
OP_RESTORE_STATUS = 0x0B
OP_POLL_RESET = 0x0C
OP_POLL_INIT = 0x0D
OP_CHECK_STATE = 0x0E
OP_MODE_CONTROL = 0x20

RESP_SCAN = 0x80
RESP_GET_END = 0x81
RESP_GET_DATA = 0x82
RESP_GET_TIME = 0x83
RESP_PUT_DATA = 0x85
RESP_SET_TIME = 0x86
RESP_FINALIZE_RESTORE = 0x87
RESP_TOTAL_SIZE = 0x88
RESP_SET_ID = 0x89
RESP_SET_TOTAL_SIZE = 0x8A
RESP_RESTORE_STATUS = 0x8B
RESP_POLL_RESET = 0x8C
RESP_POLL_INIT = 0x8D
RESP_CHECK_STATE = 0x8E
RESP_MODE_CONTROL = 0xA1


def validate_identity(identity: str) -> bytes:
    if (not isinstance(identity, str) or not identity.isascii() or not identity.isalnum()
            or not 1 <= len(identity) <= MAX_ID_LEN):
        raise FormatError(f'Sony G2 transfer ID requires 1..{MAX_ID_LEN} ASCII alphanumeric bytes')
    return identity.encode('ascii')


def _f0(op: int, args: bytes = b'', *, flag: int = 0) -> bytes:
    inner = bytes((CHANNEL, op)) + args
    if len(inner) > 0xFFFF:
        raise FormatError('Sony G2 PDTF payload too large')
    return bytes((0xF0, flag)) + struct.pack('>H', len(inner)) + inner


def scan_request() -> bytes:
    return _f0(OP_SCAN)


def get_first() -> bytes:
    return _f0(OP_GET_FIRST)


def get_next() -> bytes:
    return _f0(OP_GET_NEXT)


def get_time() -> bytes:
    return _f0(OP_GET_TIME)


def put_fragment(chunk: bytes, *, more: bool) -> bytes:
    if not isinstance(chunk, (bytes, bytearray, memoryview)):
        raise FormatError('Sony G2 Put fragment must be bytes')
    data = bytes(chunk)
    if len(data) > MAX_FRAGMENT:
        raise FormatError(f'Sony G2 Put fragment exceeds {MAX_FRAGMENT} bytes')
    return _f0(OP_PUT_DATA, bytes((1 if more else 0,)) + data)


def iter_put_cp_frames(cp_blob: bytes, *, fragment_size: int = MAX_FRAGMENT):
    if not 1 <= fragment_size <= MAX_FRAGMENT:
        raise FormatError(f'Sony G2 Put fragment_size must be in 1..{MAX_FRAGMENT}')
    if not cp_blob:
        raise FormatError('Sony G2 CP container is empty')
    total = len(cp_blob)
    for offset in range(0, total, fragment_size):
        chunk = cp_blob[offset:offset + fragment_size]
        more = (offset + len(chunk)) < total
        yield put_fragment(chunk, more=more), more, len(chunk)


def set_time(year: int | None = None, month: int = 0, day: int = 0,
             hour: int = 0, minute: int = 0, second: int = 0) -> bytes:
    if year is None:
        return _f0(OP_SET_TIME)
    yr_off = year - 2000
    if not (0 <= yr_off <= 50 and 0 <= month <= 11 and 0 <= day <= 30
            and 0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise FormatError('Sony G2 set_time fields out of handset bounds')
    return _f0(OP_SET_TIME, bytes((yr_off, month, day, hour, minute, second)))


def finalize_restore(flag: int = 0) -> bytes:
    if not 0 <= flag <= 0xFF:
        raise FormatError('Sony G2 finalize_restore flag must be u8')
    return _f0(OP_FINALIZE_RESTORE, bytes((flag,)))


def total_size_request() -> bytes:
    return _f0(OP_TOTAL_SIZE)


def set_id(identity: str) -> bytes:
    raw = validate_identity(identity)
    return _f0(OP_SET_ID, bytes((len(raw),)) + raw)


def set_total_size_kb(size_kb: int) -> bytes:
    if not 0 <= size_kb <= 0xFFFFFFFF:
        raise FormatError('Sony G2 total size KB must fit in u32')
    return _f0(OP_SET_TOTAL_SIZE, struct.pack('<I', size_kb))


def restore_status_request() -> bytes:
    return _f0(OP_RESTORE_STATUS)


def poll_reset() -> bytes:
    return _f0(OP_POLL_RESET)


def poll_init() -> bytes:
    return _f0(OP_POLL_INIT)


def check_state() -> bytes:
    return _f0(OP_CHECK_STATE)


def mode_control(action: int) -> bytes:
    if action not in (0, 1):
        raise FormatError('Sony G2 mode_control action must be 0 or 1')
    return _f0(OP_MODE_CONTROL, bytes((action,)))


def mode_change_zero() -> bytes:
    return b'\xC1\x01\x00'


_SIMPLE_REPLIES = {
    RESP_SCAN: 'scan-reply',
    RESP_GET_END: 'get-end',
    RESP_PUT_DATA: 'put-reply',
    RESP_SET_TIME: 'set-time-reply',
    RESP_FINALIZE_RESTORE: 'finalize-restore-reply',
    RESP_SET_ID: 'set-id-reply',
    RESP_SET_TOTAL_SIZE: 'set-total-size-reply',
    RESP_RESTORE_STATUS: 'restore-status-reply',
    RESP_POLL_RESET: 'poll-reset-reply',
    RESP_POLL_INIT: 'poll-init-reply',
    RESP_CHECK_STATE: 'check-state-reply',
    RESP_MODE_CONTROL: 'mode-control-reply',
}


def decode_device(payload: bytes) -> dict:
    if len(payload) == 3 and payload[:2] == b'\xC1\x01':
        return {
            'kind': 'mode-change-zero' if payload[2] == 0 else 'mode-change',
            'mode_raw': payload[2],
            'payload_hex': payload.hex(),
        }
    if len(payload) < 7 or payload[0] != 0xF0:
        return {'kind': 'other', 'payload_hex': payload.hex()}
    flag = payload[1]
    inner_len = struct.unpack_from('>H', payload, 2)[0]
    if len(payload) != 4 + inner_len or inner_len < 3:
        raise FormatError(f'malformed Sony G2 F0 reply length: {payload.hex()}')
    if payload[4] != CHANNEL:
        return {'kind': 'other', 'channel': payload[4], 'payload_hex': payload.hex()}

    resp_op = payload[5]
    status = payload[6]
    extra = payload[7:]
    base = {
        'flag': flag,
        'opcode': resp_op,
        'status': status,
        'payload_hex': payload.hex(),
    }

    if resp_op == RESP_GET_DATA:
        if len(extra) < 1:
            raise FormatError('truncated Sony G2 get-data reply (missing seq byte)')
        seq = extra[0]
        return {
            **base,
            'kind': 'get-data',
            'seq': seq,
            'last_fragment': seq == 0,
            'data': extra[1:],
        }

    if resp_op == RESP_GET_TIME:
        if status == 0 and len(extra) == 6:
            yr_off, month, day, hour, minute, second = extra
            return {
                **base,
                'kind': 'get-time-reply',
                'year': 2000 + yr_off,
                'month': month,
                'day': day,
                'hour': hour,
                'minute': minute,
                'second': second,
                'raw_time': extra.hex(),
            }
        return {**base, 'kind': 'get-time-reply', 'extra_hex': extra.hex()}

    if resp_op == RESP_TOTAL_SIZE:
        if status == 0 and len(extra) == 28:
            vals = struct.unpack('>7I', extra)
            return {
                **base,
                'kind': 'total-size-reply',
                'total_kb': vals[0],
                'drive_counts': list(vals[1:]),
            }
        return {**base, 'kind': 'total-size-reply', 'extra_hex': extra.hex()}

    kind = _SIMPLE_REPLIES.get(resp_op, 'unknown')
    if extra:
        base['extra_hex'] = extra.hex()
    return {**base, 'kind': kind}
