import struct

from .constants import S7, S9
MASK = 0xFFFFFFFF


class FormatError(ValueError):
    pass


def fi(value, key):
    a, b = value >> 7, value & 127
    a = S9[a] ^ b
    b = S7[b] ^ (a & 127) ^ (key >> 9)
    a = S9[a ^ (key & 511)] ^ b
    return (b << 9) | a


class Misty1:
    def __init__(self, key):
        if len(key) != 16:
            raise FormatError('MISTY1 key must be 16 bytes')
        self.k = struct.unpack('>8H', key)
        self.ek = tuple(fi(self.k[i], self.k[(i+1)&7]) for i in range(8))

    def fo(self, x, i):
        k, ek = self.k, self.ek
        a, b = x >> 16, x & 65535
        a = fi(a ^ k[i&7], ek[(i+5)&7]) ^ b
        b = fi(b ^ k[(i+2)&7], ek[(i+1)&7]) ^ a
        a = fi(a ^ k[(i+7)&7], ek[(i+3)&7]) ^ b
        b ^= k[(i+4)&7]
        return (b << 16) | a

    def fl(self, x, i, inverse=False):
        a, b = x >> 16, x & 65535
        if i % 2 == 0:
            ka, kb = self.k[(i//2)&7], self.ek[(i//2+6)&7]
        else:
            ka, kb = self.ek[((i-1)//2+2)&7], self.k[((i-1)//2+4)&7]
        if inverse:
            a ^= b | kb
            b ^= a & ka
        else:
            b ^= a & ka
            a ^= b | kb
        return (a << 16) | b

    def encrypt_block(self, block):
        a, b = struct.unpack('>II', block)
        for i in (0, 2, 4, 6):
            a, b = self.fl(a, i), self.fl(b, i+1)
            b ^= self.fo(a, i)
            a ^= self.fo(b, i+1)
        return struct.pack('>II', self.fl(b, 9), self.fl(a, 8))

    def decrypt_block(self, block):
        b, a = struct.unpack('>II', block)
        a, b = self.fl(a, 8, True), self.fl(b, 9, True)
        for i in (6, 4, 2, 0):
            a ^= self.fo(b, i+1)
            b ^= self.fo(a, i)
            a, b = self.fl(a, i, True), self.fl(b, i+1, True)
        return struct.pack('>II', a, b)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc(data, key, iv, decrypt=False):
    if len(iv) != 8 or len(data) % 8:
        raise FormatError('CBC requires an 8-byte IV and complete 8-byte blocks')
    cipher = key if isinstance(key, Misty1) else Misty1(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), 8):
        block = data[i:i+8]
        if decrypt:
            out.extend(xor(cipher.decrypt_block(block), prev))
            prev = block
        else:
            prev = cipher.encrypt_block(xor(block, prev))
            out.extend(prev)
    return bytes(out)


