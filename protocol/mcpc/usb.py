import ctypes.util
import struct
import sys
import time

from .errors import ProbeError


def parse_config(raw):
    if len(raw) < 9 or raw[:2] != b"\x09\x02" or int.from_bytes(raw[2:4], "little") != len(raw):
        raise ProbeError("truncated/invalid USB configuration")
    interfaces = {}
    current = None
    offset = 0
    while offset < len(raw):
        if offset + 2 > len(raw):
            raise ProbeError("trailing descriptor byte")
        size, kind = raw[offset:offset + 2]
        if size < 2 or offset + size > len(raw):
            raise ProbeError("invalid USB descriptor length")
        b = raw[offset:offset + size]
        if kind == 4:
            if size < 9:
                raise ProbeError("short interface descriptor")
            key = (b[2], b[3])
            if key in interfaces:
                raise ProbeError("duplicate interface alternate")
            current = {"number": b[2], "alternate": b[3], "class": b[5], "endpoints": [],
                       "modes": {}, "union": [], "endpoint_count": b[4]}
            interfaces[key] = current
        elif kind == 5 and current is not None:
            if size < 7:
                raise ProbeError("short endpoint descriptor")
            current["endpoints"].append({"address": b[2], "type": b[3] & 3,
                                         "max_packet": int.from_bytes(b[4:6], "little")})
        elif kind == 0x24 and size >= 5 and b[2] == 6 and current is not None:
            current["union"].append(list(b[3:]))
        elif kind == 0x44 and size >= 5 and b[2] in (0x11, 0x12) and current is not None:
            current["modes"][b[2] - 0x11] = list(b[4:])
        offset += size
    for row in interfaces.values():
        if len(row["endpoints"]) != row["endpoint_count"]:
            raise ProbeError("endpoint count mismatch")
    return {"value": raw[5], "interfaces": interfaces}


def endpoint(row, kind, incoming):
    matches = [e["address"] for e in row["endpoints"]
               if e["type"] == kind and bool(e["address"] & 0x80) == incoming]
    if len(matches) != 1:
        raise ProbeError("interface lacks a unique requested endpoint")
    return matches[0]


def select_transport(config, number, normal=False, model=0):
    rows = config["interfaces"]
    control = rows.get((number, 0))
    if control is None:
        raise ProbeError("selected interface has no alternate 0")
    data = control
    if control["union"]:
        if len(control["union"]) != 1 or len(control["union"][0]) < 2 or control["union"][0][0] != number:
            raise ProbeError("ambiguous CDC Union pairing")
        candidates = []
        for slave_number in control["union"][0][1:]:
            candidate = rows.get((slave_number, 0))
            if candidate is None:
                continue
            bulk_in = [e["address"] for e in candidate["endpoints"]
                       if e["type"] == 2 and e["address"] & 0x80]
            bulk_out = [e["address"] for e in candidate["endpoints"]
                        if e["type"] == 2 and not e["address"] & 0x80]
            if len(bulk_in) == len(bulk_out) == 1:
                candidates.append(candidate)
        if len(candidates) != 1:
            raise ProbeError("CDC Union does not identify one unique bulk data interface")
        data = candidates[0]
    if normal and (data is control or 0xc0 not in control["modes"].get(model, [])):
        raise ProbeError("normal entry requires a CDC Union pair advertising model/C0")
    return {"control": number, "data": data["number"],
            "bulk_in": endpoint(data, 2, True), "bulk_out": endpoint(data, 2, False),
            "notify": endpoint(control, 3, True) if normal else None}


def timed_out(exc):
    return (getattr(exc, "backend_error_code", None) in (-7, -116)
            or getattr(exc, "errno", None) in (60, 110)
            or exc.__class__.__name__ == "USBTimeoutError")


class Notifications:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        self.buf.extend(data)
        out = []
        while len(self.buf) >= 8:
            if self.buf[0] not in (0xa1, 0xc1):
                del self.buf[0]
                continue
            length = 8 + int.from_bytes(self.buf[6:8], "little")
            if length > 4096:
                del self.buf[0]
                continue
            if len(self.buf) < length:
                break
            out.append(bytes(self.buf[:length]))
            del self.buf[:length]
        return out


def backend():
    try:
        import usb.backend.libusb1 as libusb1
        import usb.core
        import usb.util
    except ImportError as exc:
        raise ProbeError("install pyusb: python3 -m pip install pyusb") from exc
    candidates = [ctypes.util.find_library("usb-1.0"),
                                    "/opt/homebrew/lib/libusb-1.0.dylib",
                                    "/usr/local/lib/libusb-1.0.dylib"]
    for candidate in dict.fromkeys(candidates):
        if not candidate:
            continue
        try:
            found = libusb1.get_backend(find_library=lambda _, p=candidate: p)
        except (OSError, ValueError):
            found = None
        if found:
            return usb.core, usb.util, found
    found = libusb1.get_backend()
    if found:
        return usb.core, usb.util, found
    if sys.platform == "win32":
        import usb.backend.libusb0 as libusb0
        found = libusb0.get_backend()
        if found:
            return usb.core, usb.util, found
    raise ProbeError("PyUSB backend unavailable; install system libusb and a suitable USB driver")


def inventory(core, lib):
    rows = [{"vid": d.idVendor, "pid": d.idProduct, "bus": getattr(d, "bus", None),
             "address": getattr(d, "address", None)}
            for d in (core.find(find_all=True, backend=lib) or [])]
    return sorted(rows, key=lambda r: tuple(r[k] or -1 for k in ("vid", "pid", "bus", "address")))


def serial_inventory():
    try:
        from serial.tools import list_ports
    except ImportError:
        return None
    return sorted([{"port": p.device, "vid": p.vid, "pid": p.pid, "serial": p.serial_number}
                   for p in list_ports.comports()], key=lambda p: p["port"])


class USBTransport:
    def __init__(self, dev, util, args, log):
        self.dev, self.util, self.args, self.log = dev, util, args, log
        self.claimed = []

    def control(self, bm, request, value, index, data, label):
        length = data if isinstance(data, int) else len(data)
        self.log.add("control_request", label=label,
                     setup_hex=struct.pack("<BBHHH", bm, request, value, index, length).hex(),
                     data_hex=None if isinstance(data, int) else bytes(data).hex())
        reply = self.dev.ctrl_transfer(bm, request, value, index, data, timeout=self.args.timeout)
        if bm & 0x80:
            raw = bytes(reply)
            self.log.add("control_response", label=label, raw_hex=raw.hex())
            return raw
        self.log.add("control_response", label=label, written=int(reply))
        if int(reply) != length:
            raise ProbeError("short control write")
        return int(reply)

    def configure(self):
        descriptor = self.control(0x80, 6, 0x100, 0, 18, "device-descriptor")
        self.log.artifact("device-descriptor.bin", descriptor)
        current = self.control(0x80, 8, 0, 0, 1, "get-configuration")
        if len(current) != 1:
            raise ProbeError("invalid GET_CONFIGURATION reply")
        value = current[0]
        selected = self.args.set_configuration
        if selected is not None and value != selected:
            self.log.add("set_configuration", value=selected)
            self.dev.set_configuration(selected)
            if self.control(0x80, 8, 0, 0, 1, "configuration-after-set") != bytes((selected,)):
                raise ProbeError("SET_CONFIGURATION did not take effect")
            value = selected
        if not value:
            raise ProbeError("USB configuration is zero; pass --set-configuration 1")
        if int(self.dev.get_active_configuration().bConfigurationValue) != value:
            raise ProbeError("PyUSB/device configuration mismatch")
        if len(descriptor) != 18:
            raise ProbeError("short device descriptor")
        for index in range(descriptor[17]):
            head = self.control(0x80, 6, 0x200 | index, 0, 9, "config-header")
            if len(head) != 9 or not 9 <= int.from_bytes(head[2:4], "little") <= 65535:
                raise ProbeError("invalid configuration header")
            raw = self.control(0x80, 6, 0x200 | index, 0, int.from_bytes(head[2:4], "little"), "config")
            config = parse_config(raw)
            self.log.artifact(f"config-{index}.bin", raw)
            if config["value"] == value:
                return config
        raise ProbeError("active configuration not found in descriptors")

    def claim(self, transport):
        for number in dict.fromkeys((transport["control"], transport["data"])):
            self.util.claim_interface(self.dev, number)
            self.claimed.append(number)
            if self.control(0x81, 10, 0, number, 1, "get-interface") != b"\x00":
                raise ProbeError("interface alternate is not zero")

    def read(self, ep, timeout=100):
        try:
            raw = bytes(self.dev.read(ep, 16384, timeout=timeout))
        except Exception as exc:
            if timed_out(exc):
                return b""
            raise
        if raw:
            self.log.chunk(f"ep-{ep:02x}-in.bin", raw)
            self.log.add("endpoint_read", endpoint=ep, raw_hex=raw.hex())
        return raw

    def write(self, ep, raw):
        self.log.add("bulk_write_start", endpoint=ep, raw_hex=raw.hex())
        count = int(self.dev.write(ep, raw, timeout=self.args.timeout))
        self.log.add("bulk_write_result", endpoint=ep, written=count)
        if count != len(raw):
            raise ProbeError("short bulk write")

    def drain(self, ep):
        for _ in range(16):
            if not self.read(ep, 20):
                return
        raise ProbeError("notification endpoint did not become idle")

    def close(self):
        for number in reversed(self.claimed):
            try:
                self.util.release_interface(self.dev, number)
            except Exception as exc:
                self.log.add("release_error", interface=number, error=repr(exc))
        self.util.dispose_resources(self.dev)
