from __future__ import annotations

from protocol.makercmd.errors import ProtocolError
from protocol.makercmd.sony_files import build_fpcom_request, parse_fpcom_reply
from protocol.mcpc.framing import frame as mcpc_frame


SONY_NORMAL_INFO_HOST_ROUTE = bytes.fromhex("fffe6f")
SONY_NORMAL_INFO_DEVICE_ROUTE = bytes.fromhex("feff6f")

NORMAL_CMD_IMEI = 0x00
NORMAL_CMD_VERSION = 0x40
NORMAL_CMD_VENDOR_MODEL = 0x80

NORMAL_RESP_IMEI = 0x10
NORMAL_RESP_VERSION = 0x50
NORMAL_RESP_VENDOR_MODEL = 0x81

FPCOM_GROUP_INFO = 0x60
FPCOM_SUB_VERSION = 0x70
MAKER_VERSION_PAYLOAD_LEN = 50


def _clean_ascii(raw: bytes) -> str:
    trimmed = raw.strip(b"\x00\xff ")
    if not trimmed:
        return ""
    if all(0x20 <= b <= 0x7E for b in trimmed):
        return trimmed.decode("ascii")
    return ""


def build_normal_info_frame(subcmd: int) -> bytes:
    if subcmd not in (NORMAL_CMD_IMEI, NORMAL_CMD_VERSION, NORMAL_CMD_VENDOR_MODEL):
        raise ValueError(f"unsupported Sony normal info subcommand: 0x{subcmd:02X}")
    return mcpc_frame(SONY_NORMAL_INFO_HOST_ROUTE, bytes((subcmd,)), endian="big")


def parse_normal_version_reply(payload: bytes) -> dict:
    if len(payload) != 9 or payload[0] != NORMAL_RESP_VERSION:
        raise ProtocolError(
            f"unexpected Sony normal version reply ({len(payload)} bytes): {payload.hex(' ')}"
        )
    raw_ver = payload[1:9]
    return {
        "command": "6F/40",
        "name": "Software Version",
        "version": _clean_ascii(raw_ver),
        "raw_hex": raw_ver.hex(),
        "payload_hex": payload.hex(),
    }


def parse_normal_vendor_model_reply(payload: bytes) -> dict:
    if len(payload) != 97 or payload[0] != NORMAL_RESP_VENDOR_MODEL:
        raise ProtocolError(
            f"unexpected Sony normal vendor/model reply ({len(payload)} bytes): {payload.hex(' ')}"
        )
    body = payload[1:97]
    vendor = _clean_ascii(body[0:32])
    model = _clean_ascii(body[32:64])
    extra = _clean_ascii(body[64:96])
    parts = [p for p in (vendor, model, extra) if p]
    return {
        "command": "6F/80",
        "name": "Vendor / Model",
        "vendor": vendor,
        "model": model,
        "extra": extra,
        "version": " ".join(parts),
        "raw_hex": body.hex(),
        "payload_hex": payload.hex(),
    }


def build_maker_version_request() -> bytes:
    return build_fpcom_request(FPCOM_GROUP_INFO, FPCOM_SUB_VERSION)


def parse_maker_version_reply(response: bytes) -> dict:
    status, data = parse_fpcom_reply(response, FPCOM_GROUP_INFO, FPCOM_SUB_VERSION)
    if status != 0:
        raise ProtocolError(
            f"Sony Maker version F0 60/70 returned status 0x{status:04X}"
        )
    if len(data) < MAKER_VERSION_PAYLOAD_LEN:
        raise ProtocolError(
            f"Sony Maker version F0 60/70 payload too short ({len(data)} bytes; expected {MAKER_VERSION_PAYLOAD_LEN})"
        )
    fields = {
        "platform_code": _clean_ascii(data[0:6]),
        "software_version": _clean_ascii(data[6:14]),
        "baseband_ext": _clean_ascii(data[14:18]),
        "baseband_version": _clean_ascii(data[18:22]),
        "sysd1_hw": _clean_ascii(data[22:28]),
        "sysd1_version": _clean_ascii(data[28:36]),
        "cpucom_hw": _clean_ascii(data[36:42]),
        "cpucom_version": _clean_ascii(data[42:50]),
    }
    return {
        "probe": "f0-6070",
        "status": status,
        "fields": fields,
        "raw_hex": data.hex(),
        "response_hex": response.hex(),
    }


def format_maker_version(parsed: dict) -> str:
    f = parsed.get("fields", {})
    parts = []
    if f.get("platform_code") or f.get("software_version"):
        parts.append(" ".join(x for x in (f.get("platform_code"), f.get("software_version")) if x))
    if f.get("baseband_version") or f.get("baseband_ext"):
        bb = " ".join(x for x in (f.get("baseband_version"), f.get("baseband_ext")) if x)
        parts.append(f"BB={bb}")
    if f.get("sysd1_hw") or f.get("sysd1_version"):
        sysd1 = " ".join(x for x in (f.get("sysd1_hw"), f.get("sysd1_version")) if x)
        parts.append(f"SysD1={sysd1}")
    if f.get("cpucom_hw") or f.get("cpucom_version"):
        cc = " ".join(x for x in (f.get("cpucom_hw"), f.get("cpucom_version")) if x)
        parts.append(f"CpuCom={cc}")
    return " | ".join(parts)
