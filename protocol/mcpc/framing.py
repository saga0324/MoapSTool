HOST_ROUTE = bytes.fromhex("555642")
DEVICE_ROUTE = bytes.fromhex("565542")
NORMAL_ROUTE = bytes.fromhex("fffe6d")


def escape_packet(packet: bytes) -> bytes:
    out = bytearray((0xFF,))
    for byte in packet:
        if byte in (0xFD, 0xFE, 0xFF):
            out.extend((0xFD, byte ^ 0x10))
        else:
            out.append(byte)
    out.append(0xFE)
    return bytes(out)


def frame(route: bytes, payload: bytes, endian: str = "big") -> bytes:
    if len(route) != 3 or not 1 <= len(payload) <= 65535:
        raise ValueError("three route bytes and 1..65535 payload bytes required")
    body = route + len(payload).to_bytes(2, endian) + payload
    return escape_packet(body)


class Decoder:
    def __init__(self, endian="big"):
        self.endian = endian
        self.buf = bytearray()
        self.active = self.escaped = False
        self.errors = []

    def feed(self, raw):
        packets = []
        for b in raw:
            if not self.active:
                if b == 0xff:
                    self.active = True
                continue
            if self.escaped:
                self.escaped = False
                if b not in (0xed, 0xee, 0xef):
                    self.errors.append("invalid escape")
                    self.buf.clear()
                    self.active = b == 0xff
                    continue
                self.buf.append(b + 16)
            elif b == 0xfd:
                self.escaped = True
            elif b == 0xff:
                self.errors.append("unexpected start")
                self.buf.clear()
            elif b == 0xfe:
                decoded = bytes(self.buf)
                self.buf.clear()
                self.active = False
                if len(decoded) < 5:
                    self.errors.append("short header")
                elif int.from_bytes(decoded[3:5], self.endian) != len(decoded) - 5:
                    self.errors.append("length mismatch")
                else:
                    packets.append({"route_hex": decoded[:3].hex(),
                                    "payload_hex": decoded[5:].hex(),
                                    "decoded_hex": decoded.hex(),
                                    "length_endian": self.endian})
            else:
                self.buf.append(b)
            if len(self.buf) > 65540:
                self.errors.append("oversize frame")
                self.buf.clear()
                self.active = self.escaped = False
        return packets


def mode_info_reply(packet):
    if packet["route_hex"] != DEVICE_ROUTE.hex():
        return None
    body = bytes.fromhex(packet["payload_hex"])
    if not body.startswith(b"\xc6\x81"):
        return None
    if len(body) == 3 and body[2] != 0x11:
        return {"kind": "mode-info", "mode_raw": body[2], "ready": None}
    if len(body) == 6 and body[2:5] == b"\x11\x03\xff":
        return {"kind": "mode-info-error", "error_raw": body[5]}
    return None
