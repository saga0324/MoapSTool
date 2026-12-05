import functools
import hashlib
import secrets
import struct

from .constants import SHARP_G3_IDENTITY_TABLE as IDENTITY
from .misty1 import FormatError, cbc, xor
from .models import device_name
from .symbian_cp import padded, unpad

MAX_CP = 0x400200
MIN_CP = 0xA8
MAX_ID_LEN = 32


@functools.lru_cache(maxsize=384)
def wrapping_key(device, identity, index):
    device_name(device)
    if (not isinstance(identity, str) or not identity.isascii() or not identity.isalnum()
            or not 1 <= len(identity) <= MAX_ID_LEN):
        raise FormatError(f'Sharp G3 transfer ID requires 1..{MAX_ID_LEN} ASCII alphanumeric bytes')
    if not 0 <= index < len(IDENTITY):
        raise FormatError('Sharp G3 identity index outside table')
    name = (device + identity).encode('ascii')
    size = ((len(name) + 63) // 64) * 64
    repeated = (name * ((size + len(name) - 1) // len(name)))[:size]
    fixed = bytes(IDENTITY[(index + i) % len(IDENTITY)] for i in range(64))
    return xor(hashlib.sha1(fixed).digest()[:16], hashlib.sha1(repeated).digest()[:16])


def cek_hash(key: bytes) -> bytes:
    if len(key) != 16:
        raise FormatError('Sharp G3 CP content key must be 16 bytes')
    padded_block = key + b'\x80' + b'\x00' * 39 + struct.pack('>Q', len(key) * 8)
    return hashlib.sha1(padded_block).digest()


def cp_info(blob, *, allow_trailing: bool = False) -> dict:
    view = memoryview(blob)
    length = len(view)

    def u16(offset):
        if not 0 <= offset <= length - 2:
            raise FormatError('Sharp G3 CP offset outside container')
        return struct.unpack_from('>H', view, offset)[0]

    def u32(offset):
        if not 0 <= offset <= length - 4:
            raise FormatError('Sharp G3 CP offset outside container')
        return struct.unpack_from('>I', view, offset)[0]

    def sub(offset, expected):
        if u32(offset) != expected or offset + 4 + expected > length:
            raise FormatError('Sharp G3 CP metadata size mismatch')
        return bytes(view[offset + 4:offset + 4 + expected])

    if length < MIN_CP or bytes(view[:4]) != b'CP\x01\x00' or u16(14) != 0x0101 or u16(32) != 4:
        raise FormatError('unsupported Sharp G3 CP header')

    off_sec1 = u32(20)
    off_sec2 = u32(34)
    off_sec5 = u32(38)

    # Section 1: [off_sec1 .. off_sec1 + 20 + len1 + len2 + len3)
    if off_sec1 + 16 > length:
        raise FormatError('Sharp G3 CP section 1 outside container')
    plain_size = u32(off_sec1 + 6)
    len1 = u16(off_sec1 + 14)
    p2 = off_sec1 + 16 + len1
    if len1 > 0x80 or p2 + 2 > length:
        raise FormatError('Sharp G3 CP field 1 outside container')
    field1 = bytes(view[off_sec1 + 16:p2])
    len2 = u16(p2)
    p3 = p2 + 2 + len2
    if len2 > 0x200 or p3 + 2 > length:
        raise FormatError('Sharp G3 CP field 2 outside container')
    field2 = bytes(view[p2 + 2:p3])
    len3 = u16(p3)
    sec1_end = p3 + 2 + len3
    if len3 > 0x80 or sec1_end > length:
        raise FormatError('Sharp G3 CP field 3 outside container')
    field3 = bytes(view[p3 + 2:sec1_end])

    # Section 2: [off_sec2 .. off_sec2 + 10)
    if u16(off_sec2) != 0x0101:
        raise FormatError('unsupported Sharp G3 CP cipher section')
    off_sec3 = u32(off_sec2 + 2)
    off_sec4 = u32(off_sec2 + 6)

    # Section 3: [off_sec3 .. off_sec3 + 12)
    iv = sub(off_sec3, 8)

    # Section 4: [off_sec4 .. off_sec4 + 4 + enc_len)
    enc_len = u32(off_sec4)
    expected_enc_len = ((plain_size // 8) + 1) * 8
    if (enc_len < 8 or enc_len % 8 != 0 or enc_len != expected_enc_len
            or enc_len > MAX_CP or off_sec4 + 4 + enc_len > length):
        raise FormatError('Sharp G3 CP content size mismatch')
    ciphertext = bytes(view[off_sec4 + 4:off_sec4 + 4 + enc_len])

    # Section 5: [off_sec5 .. off_sec5 + 6)
    index = u16(off_sec5)
    off_sec6 = u32(off_sec5 + 2)
    if index >= len(IDENTITY):
        raise FormatError('Sharp G3 CP identity index outside table')

    # Section 6: [off_sec6 .. off_sec6 + 16)
    if off_sec6 + 16 > length or u16(off_sec6) != 0x0101 or u16(off_sec6 + 10) != 1:
        raise FormatError('unsupported Sharp G3 CP key metadata')
    off_sec7 = u32(off_sec6 + 2)
    off_sec8 = u32(off_sec6 + 6)
    off_sec9 = u32(off_sec6 + 12)

    # Sections 7, 8, 9
    key_iv = sub(off_sec7, 8)
    wrapped_key = sub(off_sec8, 16)
    key_hash = sub(off_sec9, 20)

    intervals = sorted((
        (0, 44),
        (off_sec1, sec1_end),
        (off_sec2, off_sec2 + 10),
        (off_sec3, off_sec3 + 12),
        (off_sec4, off_sec4 + 4 + enc_len),
        (off_sec5, off_sec5 + 6),
        (off_sec6, off_sec6 + 16),
        (off_sec7, off_sec7 + 12),
        (off_sec8, off_sec8 + 20),
        (off_sec9, off_sec9 + 24),
    ))
    if intervals[0][0] != 0:
        raise FormatError('Sharp G3 CP section layout does not start at 0')
    for i in range(len(intervals) - 1):
        if intervals[i][1] != intervals[i + 1][0]:
            raise FormatError('Sharp G3 CP section layout has gap or overlap')
    total_size = intervals[-1][1]
    if total_size > MAX_CP:
        raise FormatError('Sharp G3 CP container exceeds maximum size')
    if not allow_trailing and total_size != length:
        raise FormatError('Sharp G3 CP container length mismatch')

    return {
        'plain_size': plain_size,
        'identity_index': index,
        'iv': iv,
        'key_iv': key_iv,
        'wrapped_key': wrapped_key,
        'key_hash': key_hash,
        'ciphertext': ciphertext,
        'field1': field1,
        'field2': field2,
        'field3': field3,
        'size': total_size,
    }


def iter_cp(stream_or_bytes):
    raw = stream_or_bytes if isinstance(stream_or_bytes, (bytes, bytearray, memoryview)) else stream_or_bytes.read()
    view = memoryview(raw)
    pos = 0
    total = len(view)
    while pos < total:
        if total - pos < MIN_CP or bytes(view[pos:pos + 4]) != b'CP\x01\x00':
            raise FormatError('truncated or invalid Sharp G3 CP stream')
        info = cp_info(view[pos:], allow_trailing=True)
        size = info['size']
        yield bytes(view[pos:pos + size])
        pos += size


def unwrap_key(info, identity, device):
    key = cbc(info['wrapped_key'], wrapping_key(device, identity, info['identity_index']), info['key_iv'], True)
    if len(key) != 16 or cek_hash(key) != info['key_hash']:
        raise FormatError('Sharp G3 CP content key hash mismatch: ID/model or damaged CP')
    return key


def cps_decode(blob, identity, device):
    info = cp_info(blob)
    key = unwrap_key(info, identity, device)
    plain = unpad(cbc(info['ciphertext'], key, info['iv'], True))
    if len(plain) != info['plain_size']:
        raise FormatError('Sharp G3 CP decoded length mismatch')
    return plain


def cps_encode(plain, identity, device, *, field1=b'', field2=b'', field3=b'',
               index=None, key=None, iv=None, key_iv=None):
    if not isinstance(plain, (bytes, bytearray, memoryview)):
        raise FormatError('Sharp G3 CP plaintext must be bytes')
    if len(field1) > 0x80 or len(field2) > 0x200 or len(field3) > 0x80:
        raise FormatError('Sharp G3 CP metadata field exceeds maximum length')
    index = secrets.randbelow(len(IDENTITY)) if index is None else index
    key = secrets.token_bytes(16) if key is None else key
    iv = secrets.token_bytes(8) if iv is None else iv
    key_iv = secrets.token_bytes(8) if key_iv is None else key_iv
    if len(key) != 16 or len(iv) != 8 or len(key_iv) != 8:
        raise FormatError('Sharp G3 CP requires 16-byte key and 8-byte IVs')

    wrapped = cbc(key, wrapping_key(device, identity, index), key_iv)
    cipher = cbc(padded(bytes(plain)), key, iv)

    off_sec1 = 0x2C
    off_sec2 = 0x40 + len(field1) + len(field2) + len(field3)
    off_sec3 = off_sec2 + 0x0A
    off_sec5 = off_sec3 + 0x0C
    off_sec6 = off_sec5 + 0x06
    off_sec7 = off_sec6 + 0x10
    off_sec8 = off_sec7 + 0x0C
    off_sec9 = off_sec8 + 0x14
    off_sec4 = off_sec9 + 0x18
    total = off_sec4 + 4 + len(cipher)
    if total > MAX_CP:
        raise FormatError('Sharp G3 CP plaintext outside container limit')

    out = bytearray(total)
    w16 = lambda pos, val: struct.pack_into('>H', out, pos, val)
    w32 = lambda pos, val: struct.pack_into('>I', out, pos, val)

    # Section 0
    out[:4] = b'CP\x01\x00'
    w16(14, 0x0101)
    w32(20, off_sec1)
    w16(32, 4)
    w32(34, off_sec2)
    w32(38, off_sec5)

    # Section 1
    w32(off_sec1 + 6, len(plain))
    p = off_sec1 + 14
    w16(p, len(field1))
    out[p + 2:p + 2 + len(field1)] = field1
    p += 2 + len(field1)
    w16(p, len(field2))
    out[p + 2:p + 2 + len(field2)] = field2
    p += 2 + len(field2)
    w16(p, len(field3))
    out[p + 2:p + 2 + len(field3)] = field3

    # Section 2 & 3
    w16(off_sec2, 0x0101)
    w32(off_sec2 + 2, off_sec3)
    w32(off_sec2 + 6, off_sec4)
    w32(off_sec3, 8)
    out[off_sec3 + 4:off_sec3 + 12] = iv

    # Section 5 & 6
    w16(off_sec5, index)
    w32(off_sec5 + 2, off_sec6)
    w16(off_sec6, 0x0101)
    w32(off_sec6 + 2, off_sec7)
    w32(off_sec6 + 6, off_sec8)
    w16(off_sec6 + 10, 1)
    w32(off_sec6 + 12, off_sec9)

    # Sections 7, 8, 9
    w32(off_sec7, 8)
    out[off_sec7 + 4:off_sec7 + 12] = key_iv
    w32(off_sec8, 16)
    out[off_sec8 + 4:off_sec8 + 20] = wrapped
    w32(off_sec9, 20)
    out[off_sec9 + 4:off_sec9 + 24] = cek_hash(key)

    # Section 4
    w32(off_sec4, len(cipher))
    out[off_sec4 + 4:] = cipher

    cp_info(out)
    return bytes(out)
