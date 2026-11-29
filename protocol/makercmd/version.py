import struct

VERSION_SELECTORS = (0,)


def version_request(selector):
    if selector not in VERSION_SELECTORS:
        raise ValueError("selector not in recovered CGetVersion allowlist")
    return bytes((0xC2, 1, selector))


def _is_printable_ascii(byte):
    return 0x20 <= byte <= 0x7E


def _decode_utf16le_ascii(raw):
    if len(raw) < 2 or len(raw) % 2 != 0:
        return None
    units = list(struct.unpack(f"<{len(raw) // 2}H", raw))
    start = 0
    end = len(units)
    padding = (0x0000, 0xFFFF, 0x0020)
    while start < end and units[start] in padding:
        start += 1
    while end > start and units[end - 1] in padding:
        end -= 1
    trimmed = units[start:end]
    if not trimmed:
        return None
    if not all(_is_printable_ascii(unit) or unit in (0x0000, 0xFFFF) for unit in trimmed):
        return None

    parts = []
    current = []
    for unit in trimmed:
        if unit in (0x0000, 0xFFFF):
            if current:
                segment = "".join(current).strip()
                if segment:
                    parts.append(segment)
                current = []
        else:
            current.append(chr(unit))
    if current:
        segment = "".join(current).strip()
        if segment:
            parts.append(segment)
    return " ".join(parts) if parts else None


def _has_ascii_run(data):
    run_len = 0
    has_non_space = False
    for byte in data:
        if _is_printable_ascii(byte):
            run_len += 1
            if byte != 0x20:
                has_non_space = True
            if run_len >= 2 and has_non_space:
                return True
        else:
            run_len = 0
            has_non_space = False
    return False


def _decode_version_block(raw):
    trimmed = raw.strip(b"\x00\xff ")
    if trimmed == b"":
        return "", "empty"
    if all(_is_printable_ascii(byte) for byte in trimmed):
        return trimmed.decode("ascii"), "ascii"

    utf16_text = _decode_utf16le_ascii(raw)
    if utf16_text is not None:
        return utf16_text, "utf-16-le"

    if all(_is_printable_ascii(byte) or byte in (0x00, 0xFF) for byte in raw):
        parts = []
        current = bytearray()
        for byte in raw:
            if byte in (0x00, 0xFF):
                if current:
                    segment = current.decode("ascii").strip()
                    if segment:
                        parts.append(segment)
                    current.clear()
            else:
                current.append(byte)
        if current:
            segment = current.decode("ascii").strip()
            if segment:
                parts.append(segment)
        return " ".join(parts), "ascii"

    non_ff = bytes(byte for byte in raw if byte != 0xFF).strip(b"\x00 ")
    if _has_ascii_run(non_ff):
        rendered = "".join(
            chr(byte) if _is_printable_ascii(byte) else f"\\x{byte:02x}"
            for byte in non_ff
        )
        return rendered, "mixed"

    return "", "binary"


def format_version_block(block):
    text = block.get("text", "").strip()
    if text and text.isprintable():
        return text
    if block.get("encoding") == "empty":
        return ""
    raw_hex = block.get("hex", "")
    if not raw_hex:
        return ""
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return raw_hex
    trimmed = raw.strip(b"\xff")
    if not trimmed or trimmed.strip(b"\x00 ") == b"":
        return ""
    return trimmed.hex()


def parse_version(reply, selector):
    if not reply.startswith(b"\xc2\x01\x00"):
        raise ValueError("CGetVersion rejected, truncated or mismatched: " + reply.hex())
    blocks = []
    for start in range(3, len(reply), 32):
        raw = reply[start:start+32]
        text, encoding = _decode_version_block(raw)
        blocks.append({"hex": raw.hex(), "text": text, "encoding": encoding})
    return {"selector": selector, "response_hex": reply.hex(),
            "blocks": blocks,
            "note": "HAL block labels are not established; status=0 alone does not validate HAL contents"}
