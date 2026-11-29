from typing import Optional
from protocol.mcpc.framing import escape_packet as mask_packet
from .errors import ProtocolError


def unmask_packet(frame: bytes) -> bytes:
    if len(frame) < 2 or frame[0] != 0xFF or frame[-1] != 0xFE:
        raise ProtocolError("invalid MakerCmd frame delimiters")

    out = bytearray()
    pos = 1
    while pos < len(frame) - 1:
        byte = frame[pos]
        if byte == 0xFD:
            if pos + 1 >= len(frame) - 1:
                raise ProtocolError("truncated MakerCmd escape sequence")
            out.append(frame[pos + 1] ^ 0x10)
            pos += 2
        else:
            out.append(byte)
            pos += 1
    return bytes(out)


class FrameReader:
    def __init__(self) -> None:
        self.buffer = bytearray()

    def clear(self) -> None:
        self.buffer.clear()

    def feed(self, data: bytes) -> Optional[bytes]:
        self.buffer.extend(data)
        while self.buffer and self.buffer[0] != 0xFF:
            del self.buffer[0]
        if not self.buffer:
            return None

        escaped = False
        for pos in range(1, len(self.buffer)):
            byte = self.buffer[pos]
            if escaped:
                escaped = False
                continue
            if byte == 0xFD:
                escaped = True
            elif byte == 0xFE:
                frame = bytes(self.buffer[:pos + 1])
                del self.buffer[:pos + 1]
                return frame
            elif byte == 0xFF:
                del self.buffer[:pos]
                return self.feed(b"")
        return None
