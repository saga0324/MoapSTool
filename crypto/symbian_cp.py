import functools
import hashlib
import secrets
import struct
from .misty1 import FormatError, cbc, xor
from .models import device_name

from .constants import SYMBIAN_G2_IDENTITY, SYMBIAN_IDENTITY_TABLE as IDENTITY
MAX_CP = 0x2000c0


def unpad(data):
    if not data or not 1 <= data[-1] <= 8 or data[-data[-1]:] != bytes((data[-1],))*data[-1]:
        raise FormatError('Symbian CP padding mismatch')
    return data[:-data[-1]]


def padded(data):
    return data + bytes((8-len(data)%8,))*(8-len(data)%8)


@functools.lru_cache(maxsize=384)
def wrapping_key(device, identity, index, table=IDENTITY):
    device_name(device)
    if not isinstance(identity, str) or not identity.isascii() or not identity.isalnum() or not 1 <= len(identity) <= 255:
        raise FormatError('Symbian transfer ID requires 1..255 ASCII alphanumeric bytes')
    if len(table) != 192:
        raise FormatError('Symbian identity table must be 192 bytes')
    if not 0 <= index < len(table):
        raise FormatError('Symbian identity index outside table')
    name = (device+identity).encode('ascii')
    size = (len(name)+63)//64*64
    repeated = (name*((size+len(name)-1)//len(name)))[:size]
    fixed = bytes(table[(index+i)%len(table)] for i in range(64))
    return xor(hashlib.sha1(fixed).digest()[:16], hashlib.sha1(repeated).digest()[:16])


def cp_info(blob):
    def u16(offset):
        if not 0 <= offset <= len(blob)-2:
            raise FormatError('Symbian CP offset outside container')
        return struct.unpack_from('>H', blob, offset)[0]
    def u32(offset):
        if not 0 <= offset <= len(blob)-4:
            raise FormatError('Symbian CP offset outside container')
        return struct.unpack_from('>I', blob, offset)[0]
    def sub(offset, expected):
        if u32(offset) != expected or offset+4+expected > len(blob):
            raise FormatError('Symbian CP metadata size mismatch')
        return bytes(blob[offset+4:offset+4+expected])
    if not 184 <= len(blob) <= MAX_CP or blob[:4] != b'CP\x01\x00' or u16(14) != 0x101 or u16(32) != 4:
        raise FormatError('unsupported Symbian CP header')
    count, crypto, ident = u32(20), u32(34), u32(38)
    if (count, crypto, ident) != (44, 64, 74) or any(u16(count+i) for i in (14,16,18)):
        raise FormatError('unsupported Symbian CP metadata layout')
    size, content = u32(count+6), u32(crypto+6)
    index, key = u16(ident), u32(ident+2)
    if u16(crypto) != 0x101 or index >= 192 or key != 80 or u16(key) != 0x101 or u16(key+10) != 1:
        raise FormatError('unsupported Symbian CP key/cipher metadata')
    if content != 172 or size < 1 or u32(content) != (size//8+1)*8 or content+4+u32(content) != len(blob):
        raise FormatError('Symbian CP content size mismatch')
    return {'plain_size': size, 'identity_index': index, 'iv': sub(u32(crypto+2),8),
            'key_iv': sub(u32(key+2),8), 'wrapped_key': sub(u32(key+6),24),
            'key_hash': sub(u32(key+12),20), 'ciphertext': bytes(blob[content+4:]),
            'header_hex': bytes(blob[:44]).hex(), 'count_hex': bytes(blob[44:64]).hex(),
            'size': len(blob)}


def unwrap_key(info, identity, device, *, table=IDENTITY):
    key = unpad(cbc(info['wrapped_key'], wrapping_key(device,identity,info['identity_index'],table), info['key_iv'], True))
    if len(key) != 16 or hashlib.sha1(key).digest() != info['key_hash']:
        raise FormatError('Symbian CP content key hash mismatch: ID/model or damaged CP')
    return key


def cps_decode(blob, identity, device, *, table=IDENTITY):
    info = cp_info(blob)
    key = unwrap_key(info,identity,device,table=table)
    plain = unpad(cbc(info['ciphertext'],key,info['iv'],True))
    if len(plain) != info['plain_size']:
        raise FormatError('Symbian CP decoded length mismatch')
    return plain


def cps_encode(plain, identity, device, *, index=None, key=None, iv=None, key_iv=None, envelope=None, table=IDENTITY):
    if not plain or 176+(len(plain)//8+1)*8 > MAX_CP:
        raise FormatError('Symbian CP plaintext outside container limit')
    index = secrets.randbelow(192) if index is None else index
    key = secrets.token_bytes(16) if key is None else key
    iv = secrets.token_bytes(8) if iv is None else iv
    key_iv = secrets.token_bytes(8) if key_iv is None else key_iv
    cipher = cbc(padded(plain),key,iv)
    out = bytearray(176+len(cipher))
    w16 = lambda pos,v: struct.pack_into('>H',out,pos,v)
    w32 = lambda pos,v: struct.pack_into('>I',out,pos,v)
    if envelope is not None:
        header, count = bytes.fromhex(envelope['header_hex']), bytes.fromhex(envelope['count_hex'])
        if len(header) != 44 or len(count) != 20:
            raise FormatError('invalid retained clear CP envelope')
        out[:64] = header+count
    out[:4] = b'CP\x01\x00'
    for pos,v in ((14,0x101),(32,4),(64,0x101),(74,index),(80,0x101),(90,1)):
        w16(pos,v)
    for pos,v in ((20,44),(34,64),(38,74),(50,len(plain)),(66,160),(70,172),(76,80),
                  (82,96),(86,108),(92,136),(96,8),(108,24),(136,20),(160,8),(172,len(cipher))):
        w32(pos,v)
    out[100:108] = key_iv
    out[112:136] = cbc(padded(key),wrapping_key(device,identity,index,table),key_iv)
    out[140:160] = hashlib.sha1(key).digest()
    out[164:172] = iv
    out[176:] = cipher
    cp_info(out)
    return bytes(out)
