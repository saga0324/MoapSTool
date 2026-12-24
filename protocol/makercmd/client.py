#!/usr/bin/env python3

from __future__ import annotations
from common.io import console, logging_enabled
from common.progress import bar
from common.textlog import append_event

import errno
from pathlib import Path
import sys
import time
from typing import Optional

from .errors import (FSAccessError, DeviceConnectionError, ProtocolError, TransportError,
                     ResponseTimeout, ChecksumMismatch, RemoteError)
from .codec import mask_packet, unmask_packet, FrameReader
from .files import MakerFiles
from .profiles import PROTOCOLS, G2_USB_PROTOCOLS, G3_USB_PROTOCOLS
from .version import format_version_block, parse_version, version_request
from .sony_version import (
    build_maker_version_request,
    format_maker_version,
    parse_maker_version_reply,
)

import usb.core
import usb.util


EP_OUT = 0x03
EP_IN = 0x82
EP_CONTROL_REPLY = 0x81
READ_SIZE = 4096
REBOOT_SETTLE_SECONDS = 60
G5_VERSION_SETTLE_SECONDS = 30
FUJITSU_G5_END_RESPONSE_TIMEOUT_MS = 5000
FUJITSU_G5_END_OBSERVATION_IDENTITY = (0x04C5, 0x1285)
REQUEST_MAGIC = b"\x55\x56\x42"
RESPONSE_MAGIC = b"\x56\x55\x42"
FUJITSU_G5_END_FRAME = RESPONSE_MAGIC + b"\x00\x03\xc1\x01\x00"


def is_usb_timeout(exc: BaseException) -> bool:
    cause = getattr(exc, "__cause__", None)
    candidates = (exc, cause)
    for item in candidates:
        if item is None:
            continue
        if item.__class__.__name__ in {"USBTimeoutError", "TimeoutError"}:
            return True
        if getattr(item, "errno", None) in (errno.ETIMEDOUT, 60, 110):
            return True
        code = getattr(item, "backend_error_code", None)
        if code in (-7, -116):
            return True
        text = str(item).lower()
        if "reap_async" in text and ("timeout" in text or "timed out" in text or "超时" in text):
            return True
    return False


def usb_error_text(exc: BaseException) -> str:
    detail = getattr(exc, "strerror", None)
    if isinstance(detail, bytes):
        for encoding in ("utf-8", "mbcs", "gb18030"):
            try:
                return detail.decode(encoding).strip()
            except (UnicodeError, LookupError):
                continue
        return detail.decode("utf-8", errors="replace").strip()
    return str(exc)


class MakerCmdClient(MakerFiles):
    SONY_MAKER_VERSION_REQUEST = build_maker_version_request()

    def __init__(self, vid: int, pid: int, timeout: float,
                 maker_wait: float, verbose: bool = False, *,
                 protocol: str, port: int = 0, vendor: str = "fujitsu") -> None:
        if not isinstance(protocol, str) or protocol.upper() not in PROTOCOLS:
            raise FSAccessError("protocol must be G1, G2, G3, G4 or G5")
        if vendor not in ("fujitsu", "sony"):
            raise FSAccessError("vendor must be fujitsu or sony")
        if vendor == "sony" and protocol.upper() != "G2":
            raise FSAccessError("Sony MakerCmd only supports protocol G2")
        if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xffff
               for value in (vid, pid)):
            raise FSAccessError("VID and PID must be integers in 0..0xFFFF")
        self.vendor = vendor
        self.protocol = protocol.upper()
        self.vid = vid
        self.pid = pid
        self.timeout_ms = max(1, int(timeout * 1000))
        self.maker_wait = max(1.0, maker_wait)
        self.verbose = verbose
        self.maker_entered = False
        self.port = port
        self.interface = 0
        self.ep_in, self.ep_out, self.ep_notify = EP_IN, EP_OUT, EP_CONTROL_REPLY
        self.dev = None
        self.usb_core = None
        self.usb_util = None
        self.reader = FrameReader()
        self._primary_mode01_ready = False

    def _uses_g2_protocol(self) -> bool:
        return self.protocol in G2_USB_PROTOCOLS

    def _uses_g3_protocol(self) -> bool:
        return self.protocol in G3_USB_PROTOCOLS

    def _uses_mcpc_maker_entry(self) -> bool:
        return self._uses_g2_protocol() or self._uses_g3_protocol()

    def log(self, message: str, *, failed=False) -> None:
        if self.verbose:
            console(f"[debug] {message}", failed=failed, file=sys.stderr, flush=True)

    def connect(self, *, negotiate: bool = False, device: Optional[usb.core.Device] = None) -> None:
        self.usb_core = usb.core
        self.usb_util = usb.util
        if device is None:
            try:
                device = self.usb_core.find(idVendor=self.vid, idProduct=self.pid)
            except Exception as exc:
                raise DeviceConnectionError(f"USB discovery failed: {exc}") from exc
        elif (device.idVendor, device.idProduct) != (self.vid, self.pid):
            raise DeviceConnectionError("selected USB device does not match VID/PID")
        self.dev = device
        if self.dev is None:
            raise DeviceConnectionError(
                f"Phone not found (VID=0x{self.vid:04x}, PID=0x{self.pid:04x}). "
                "Connect the phone and check USB permissions."
            )
        if self.port != 0 and (
            self._uses_g3_protocol() or (negotiate and self._uses_g2_protocol())
        ):
            raise DeviceConnectionError(f"{self.protocol} Maker file service requires --port 0")
        self._ensure_configuration(allow_activate=negotiate)
        self.reader.clear()

        if not negotiate:
            if not self._uses_g2_protocol():
                candidates = self._select_fujitsu_maker_transports()
                _, self.interface, self.ep_notify, self.ep_in, self.ep_out, mode = candidates[0]
                self.log(f"Using existing Maker port: interface {self.interface}, "
                         f"mode {mode:02x}, IN {self.ep_in:02x}, OUT {self.ep_out:02x}")
            return

        if self._uses_mcpc_maker_entry():
            self._connect_mcpc_maker()
            return

        if not self.maker_entered:
            self.interface = 0
            self.ep_in, self.ep_out, self.ep_notify = EP_IN, EP_OUT, EP_CONTROL_REPLY
            try:
                supported = bytes(self._usb_call("query normal-mode C0", lambda: self.dev.ctrl_transfer(
                    0xc1, 0x61, 0, 0, 64, timeout=self.timeout_ms)))
            except TransportError as exc:
                self.log(f"Normal-mode query unavailable; checking for a Maker Command version reply: {exc}", failed=True)
            else:
                if not supported or supported[0] != len(supported) or 0xc0 not in supported[1:]:
                    raise ProtocolError("normal-mode capability reply does not advertise C0")
                self._enter_fujitsu_maker_mode(supported)
                self._connect_fujitsu_maker(after_reboot=True)
                return
        self._connect_fujitsu_maker()

    def _check_entry_endpoints(self) -> None:
        config = self.dev.get_active_configuration()
        expected = {0: {(EP_CONTROL_REPLY, 3)},
                    1: {(EP_IN, 2), (EP_OUT, 2)}}
        for number, endpoints in expected.items():
            try:
                interface = config[(number, 0)]
            except (KeyError, IndexError) as exc:
                raise DeviceConnectionError(f"Maker USB interface {number} is absent") from exc
            found = {(int(ep.bEndpointAddress), int(ep.bmAttributes) & 3)
                     for ep in interface}
            if not endpoints <= found:
                raise DeviceConnectionError(
                    f"Maker USB interface {number} has unexpected endpoints: {found}"
                )

    def _mode_ack(self, modes: set[int], label: str) -> None:
        deadline = time.monotonic() + self.timeout_ms / 1000
        buffered = bytearray()
        while time.monotonic() < deadline:
            try:
                raw = self.dev.read(self.ep_notify, 256, timeout=100)
                self.trace('maker_rx', endpoint=self.ep_notify, raw_hex=bytes(raw).hex(), label=label)
            except usb.core.USBError as exc:
                if is_usb_timeout(exc):
                    continue
                raise TransportError(f"Maker USB {label} notification failed: {exc}") from exc
            buffered.extend(raw)
            while len(buffered) >= 8:
                length = 8 + int.from_bytes(buffered[6:8], "little")
                if length > 4096:
                    raise ProtocolError("oversized Maker USB notification")
                if len(buffered) < length:
                    break
                packet = bytes(buffered[:length])
                del buffered[:length]
                self.log(f"Maker USB {label} notification: {packet.hex(' ')}")
                if packet[:2] != b"\xc1\x31" or int.from_bytes(packet[4:6], 'little') != self.interface:
                    continue
                result, mode = packet[2:4]
                if result == 1 and mode in modes:
                    return
                if label in ("deactivate", "close-link") and result == 0 and mode == 0xff:
                    self.log(f"Maker USB {label}: link already closed")
                    return
                raise ProtocolError(
                    f"Maker USB {label} rejected: result={result:02x}, mode={mode:02x}"
                )
        raise TransportError(f"Maker USB {label} ACK timeout")

    def _mode_control(self, request: int, value: int, data: bytes,
                      modes: set[int], label: str) -> None:
        for _ in range(16):
            try:
                raw = self.dev.read(self.ep_notify, 256, timeout=20)
            except usb.core.USBError as exc:
                if is_usb_timeout(exc):
                    break
                raise TransportError(f"Maker USB notification drain failed: {exc}") from exc
            if not raw:
                break
        else:
            raise ProtocolError("Maker USB notification endpoint did not become idle")
        self.trace('control_request', request=request, value=value, interface=self.interface,
                   raw_hex=data.hex(), label=label)
        written = self._usb_call(
            label, lambda: self.dev.ctrl_transfer(
                0x41, request, value, self.interface, data, timeout=self.timeout_ms
            )
        )
        self.trace('control_response', written=written, label=label)
        if written != len(data):
            raise TransportError(f"Maker USB {label}: short control write")
        self._mode_ack(modes, label)

    def connect_after_switch(self, find_device):
        self.usb_core = usb.core
        self.usb_util = usb.util
        self._wait_reenumeration(find_device=find_device)
        return self._connect_fujitsu_maker()

    def _wait_reenumeration(self, *, find_device=None) -> None:
        if find_device is None:
            def find_device():
                return self.usb_core.find(idVendor=self.vid, idProduct=self.pid)
        self.close()
        deadline = time.monotonic() + self.maker_wait
        absent = False
        while time.monotonic() < deadline:
            try:
                device = find_device()
            except usb.core.USBError as exc:
                self.log(f"USB inventory error: {exc}", failed=True)
                time.sleep(0.2)
                continue
            if device is None:
                absent = True
            elif absent:
                if self._uses_g3_protocol():
                    self.dev = device
                    self._ensure_configuration()
                    primary = self._select_fujitsu_maker_transports()[0]
                    self._negotiate_mcpc(primary, mode=1)
                    self._setup_maker_cdc()
                    self._primary_mode01_ready = True
                else:
                    self.usb_util.dispose_resources(device)
                self._handoff_wait("USB reconnected. Startup wait", REBOOT_SETTLE_SECONDS)
                device = find_device()
                if device is None:
                    raise DeviceConnectionError("USB device disappeared during the 60-second startup wait")
                if self._uses_g3_protocol():
                    self.usb_util.dispose_resources(device)
                else:
                    self.dev = device
                self._ensure_configuration()
                self.reader.clear()
                return
            else:
                self.usb_util.dispose_resources(device)
            time.sleep(0.2)
        raise DeviceConnectionError("USB re-enumeration was not confirmed")

    def _enter_fujitsu_maker_mode(self, supported: Optional[bytes] = None) -> None:
        self.interface = 0
        self.ep_in, self.ep_out, self.ep_notify = EP_IN, EP_OUT, EP_CONTROL_REPLY
        self._check_entry_endpoints()
        if supported is None:
            supported = bytes(self._usb_call("query normal-mode C0", lambda: self.dev.ctrl_transfer(
                0xc1, 0x61, 0, 0, 64, timeout=self.timeout_ms)))
        if not supported or supported[0] != len(supported) or 0xc0 not in supported[1:]:
            raise ProtocolError("Maker entry requires normal-mode C0 support")
        self._mode_control(0x60, 0, b"", {0}, "deactivate")
        self._mode_control(0x63, 0, b"", {0, 0xc0, 0xff}, "close-link")
        self._mode_control(0x62, 0, b"\x02\xc0", {0, 0xc0}, "set-link")
        self._mode_control(0x60, 0xc0, b"", {0xc0}, "activate-C0")
        selector = 1 if self._uses_mcpc_maker_entry() else 0x81
        brand = "Sony" if self.vendor == "sony" else "Fujitsu"
        console(f"Requesting {brand} Maker mode ({self.protocol})...", file=sys.stderr, flush=True)
        self.log(f"Sending Maker entry command C1 01 {selector:02X}")
        self._write_raw(mask_packet(REQUEST_MAGIC + b"\x00\x03\xc1\x01" + bytes([selector])))
        self._wait_reenumeration()

    def _select_fujitsu_maker_transports(self, port=None) -> list[tuple[int,int,int,int,int,int]]:
        config = self.dev.get_active_configuration()
        header = bytes(self._usb_call("Maker configuration header", lambda: self.dev.ctrl_transfer(
            0x80, 6, 0x200, 0, 9, timeout=self.timeout_ms)))
        if len(header) != 9 or header[:2] != b"\x09\x02":
            raise ProtocolError("invalid Maker configuration header")
        raw = bytes(self._usb_call("Maker configuration descriptor", lambda: self.dev.ctrl_transfer(
            0x80, 6, 0x200, 0, int.from_bytes(header[2:4], 'little'), timeout=self.timeout_ms)))
        if len(raw) < 9 or len(raw) != int.from_bytes(header[2:4], 'little') or raw[5] != config.bConfigurationValue:
            raise ProtocolError("Maker active configuration mismatch")
        rows = {}
        current = None
        offset = 0
        while offset < len(raw):
            if offset + 2 > len(raw) or raw[offset] < 2 or offset + raw[offset] > len(raw):
                raise ProtocolError("truncated Maker USB descriptor")
            descriptor = raw[offset:offset+raw[offset]]
            if descriptor[1] == 4 and len(descriptor) >= 9:
                current = dict(number=descriptor[2], alternate=descriptor[3],
                               endpoints=[], unions=[], modes=[])
                if (current['number'], current['alternate']) in rows:
                    raise ProtocolError("duplicate Maker USB alternate")
                rows[(current['number'],current['alternate'])] = current
            elif current is not None:
                if descriptor[1] == 5 and len(descriptor) >= 7:
                    current['endpoints'].append((descriptor[2],descriptor[3] & 3))
                elif descriptor[1] == 0x24 and len(descriptor) >= 5 and descriptor[2] == 6:
                    current['unions'].append(list(descriptor[3:]))
                elif descriptor[1] == 0x44 and len(descriptor) >= 5 and descriptor[2] == 0x11:
                    current['modes'] = list(descriptor[4:])
            offset += len(descriptor)
        candidates = []
        supported_modes = (0xc0, 0x60, 1) if self._uses_mcpc_maker_entry() else (0x60, 1)
        control_numbers = sorted(number for (number, alternate), row in rows.items()
                                 if alternate == 0 and row['unions'] and
                                 any(kind == 3 and ep & 0x80 for ep, kind in row['endpoints']))
        control_ports = {number: index for index, number in enumerate(control_numbers)}
        for (number, alternate), control in rows.items():
            if alternate or not (set(supported_modes) & set(control['modes'])) or len(control['unions']) != 1:
                continue
            union = control['unions'][0]
            if union[0] != number:
                continue
            notify = [ep for ep,kind in control['endpoints'] if kind == 3 and ep & 0x80]
            for slave in union[1:]:
                data = rows.get((slave,0), {'endpoints':[]})
                incoming = [ep for ep,kind in data['endpoints'] if kind == 2 and ep & 0x80]
                outgoing = [ep for ep,kind in data['endpoints'] if kind == 2 and not ep & 0x80]
                if len(notify) == len(incoming) == len(outgoing) == 1:
                    modes = [mode for mode in supported_modes if mode in control['modes']]
                    for mode in modes:
                        candidates.append((control_ports.get(number, number // 2),
                                           number,notify[0],incoming[0],outgoing[0],mode))
        if not candidates:
            raise DeviceConnectionError("Maker descriptor has no usable Maker CDC pair")
        requested_port = self.port if port is None else port
        candidates = [candidate for candidate in candidates if candidate[0] == requested_port]
        if not candidates:
            raise DeviceConnectionError(f"Maker logical port {requested_port} is not advertised")
        return candidates

    def _activate_fujitsu_maker(self, candidate=None) -> None:
        if candidate is None:
            candidate = self._select_fujitsu_maker_transports()[0]
        _, self.interface, self.ep_notify, self.ep_in, self.ep_out, mode = candidate
        self._mode_control(0x60, mode, b"", {mode}, f"activate-Maker-{mode:02x}")
        self._setup_maker_cdc()
        self.log(f"Maker mode{mode:02x}: interface {self.interface}, IN {self.ep_in:02x}, OUT {self.ep_out:02x}")

    def _setup_maker_cdc(self) -> None:
        for request,value,data in ((0x20,0,bytes.fromhex("00c20100000008")),(0x22,3,b"")):
            self._usb_call("Maker CDC setup", lambda: self.dev.ctrl_transfer(
                0x21,request,value,self.interface,data,timeout=self.timeout_ms))

    def _negotiate_mcpc(self, candidate, *, mode=None) -> None:
        _,self.interface,self.ep_notify,self.ep_in,self.ep_out,selected_mode = candidate
        mode = selected_mode if mode is None else mode
        self._mode_control(0x60,0,b"",{0},"deactivate")
        self._mode_control(0x63,0,b"",{0,0xc0,0xff},"close-link")
        supported = bytes(self._usb_call("query MCPC modes",lambda: self.dev.ctrl_transfer(
            0xc1,0x61,0,self.interface,64,timeout=self.timeout_ms)))
        if not supported or supported[0] != len(supported) or mode not in supported[1:]:
            raise ProtocolError(f"MCPC interface {self.interface} does not advertise mode {mode:02x}")
        self._mode_control(0x62,0,bytes([2,mode]),{0,mode},"set-link")
        self._mode_control(0x60,mode,b"",{mode},f"activate-Maker-{mode:02x}")
        self.reader.clear()

    def _verify_maker_ready(self):
        if self.vendor == "sony":
            response = self.request(
                self.SONY_MAKER_VERSION_REQUEST,
                timeout_ms=min(self.timeout_ms, 3000),
                require_handset_reply=True,
            )
            parsed = parse_maker_version_reply(response)
            self.maker_entered = True
            summary = format_maker_version(parsed)
            if summary:
                console(f"Sony Maker version: {summary}")
            else:
                console("Sony Maker version query F0 60/70 succeeded")
            return parsed
        response = self.request(
            version_request(0), timeout_ms=min(self.timeout_ms, 3000), require_handset_reply=True
        )
        try:
            version = parse_version(response, 0)
        except ValueError as exc:
            raise ProtocolError(str(exc)) from exc
        self.maker_entered = True
        printed = False
        for index, block in enumerate(version["blocks"], start=1):
            display = format_version_block(block)
            if display:
                console(f'Maker Command version block {index}: {display}')
                printed = True
        if not printed:
            console("CGetVersion succeeded with no version data")
        return version

    @staticmethod
    def _handoff_wait(label: str, seconds: int) -> None:
        with bar(total=seconds, desc=label, unit='s', leave=False) as progress:
            for remaining in range(seconds,0,-10):
                step = min(10,remaining)
                time.sleep(step)
                progress.update(step)

    def _mcpc_handoff_probe(self) -> None:
        payload = self.SONY_MAKER_VERSION_REQUEST if self.vendor == "sony" else version_request(0)
        self._write_raw(mask_packet(REQUEST_MAGIC + len(payload).to_bytes(2, "big") + payload))
        try:
            raw = self._read_frame(timeout_ms=500)
        except ResponseTimeout:
            return
        self.log(f"MCPC handoff probe reply: {raw.hex(' ')}")

    def _g2_control_reply(self) -> None:
        try:
            raw = self._usb_call("G2 control reply read", lambda: bytes(
                self.dev.read(self.ep_notify, 256, timeout=self.timeout_ms)))
            self.trace('maker_rx', endpoint=self.ep_notify, raw_hex=raw.hex(), label='G2-control')
        except TransportError as exc:
            if not is_usb_timeout(exc):
                raise
            self.log("G2 control notification timed out; waiting for a Maker Command version reply", failed=True)

    def _restore_g2_maker_link(self) -> None:
        primary = self._select_fujitsu_maker_transports()[0]
        _, self.interface, self.ep_notify, self.ep_in, self.ep_out, mode = primary
        if mode != 0xc0:
            raise DeviceConnectionError(f"{self.protocol} requires a primary C0 transport after reboot")
        for request, value, data in ((0x62, 0, b"\x02\xc0"), (0x60, 0xc0, b"")):
            self.trace('control_request', request=request, value=value,
                       interface=self.interface, raw_hex=data.hex(), label='G2-post-reboot-link')
            written = self._usb_call("G2 post-reboot link setup", lambda: self.dev.ctrl_transfer(
                0x41, request, value, self.interface, data, timeout=self.timeout_ms))
            self.trace('control_response', written=written, label='G2-post-reboot-link')
            if written != len(data):
                raise TransportError("short G2 post-reboot control write")
            self._g2_control_reply()
        self.reader.clear()
        self._verify_maker_ready()

    def _connect_mcpc_maker(self) -> None:
        primary = self._select_fujitsu_maker_transports()[0]
        secondary = (next((row for row in self._select_fujitsu_maker_transports(port=1)
                           if row[-1] == 0x60),None) if self._uses_g3_protocol() else None)
        if primary[-1] != 0xc0 or (self._uses_g3_protocol() and secondary is None):
            raise DeviceConnectionError(f"{self.protocol} requires primary C0 and secondary mode60")
        self._negotiate_mcpc(primary)
        try:
            self._verify_maker_ready()
            return
        except ResponseTimeout:
            self.log("No existing Maker Command version reply; entering old Maker once")
        self._primary_mode01_ready = False
        self._enter_fujitsu_maker_mode()
        if self._uses_g2_protocol():
            self._restore_g2_maker_link()
            return
        if not self._primary_mode01_ready:
            raise ProtocolError("Post-boot MCPC01 initialization was not completed")
        self._mcpc_handoff_probe()
        self._handoff_wait(f"{self.protocol} first-channel handoff",25)
        self._negotiate_mcpc(secondary)
        self._mcpc_handoff_probe()
        self._handoff_wait(f"{self.protocol} secondary-channel handoff",40)
        self._negotiate_mcpc(primary)
        self._verify_maker_ready()

    def _connect_fujitsu_maker(self, *, after_reboot=False):
        candidate = self._select_fujitsu_maker_transports()[0]
        self._activate_fujitsu_maker(candidate)
        if after_reboot:
            console(f'Waiting {G5_VERSION_SETTLE_SECONDS} s for Maker startup',
                    file=sys.stderr, flush=True)
            time.sleep(G5_VERSION_SETTLE_SECONDS)
        return self._verify_maker_ready()

    def _ensure_configuration(self, *, allow_activate: bool = True) -> None:
        assert self.dev is not None
        try:
            self.dev.get_active_configuration()
            return
        except Exception as exc:
            if self.usb_core is None or not isinstance(exc, self.usb_core.USBError):
                raise DeviceConnectionError(
                    f"cannot inspect USB configuration: {exc}"
                ) from exc
            self.log(f"USB configuration is not active: {exc}", failed=True)

        if not allow_activate:
            raise DeviceConnectionError("USB is not configured; establish a Maker connection first")
        try:
            self.dev.set_configuration()
            configuration = self.dev.get_active_configuration()
        except Exception as exc:
            raise DeviceConnectionError(
                f"cannot activate USB configuration: {exc}"
            ) from exc
        self.log(f"activated USB configuration {configuration.bConfigurationValue}")

    def close(self) -> None:
        if self.dev is not None and self.usb_util is not None:
            try:
                self.usb_util.dispose_resources(self.dev)
            except Exception:
                pass
        self.dev = None
        self.reader.clear()

    def _usb_call(self, description: str, callback):
        try:
            return callback()
        except Exception as exc:
            if self.usb_core is not None and isinstance(exc, self.usb_core.USBError):
                raise TransportError(f"USB {description} failed: {usb_error_text(exc)}") from exc
            raise

    def trace(self, event, **fields):
        if not logging_enabled():
            return
        if not hasattr(self, '_trace_path'):
            self._trace_path = Path('logs') / ('maker-' + str(time.time_ns())) / 'traffic.log'
        append_event(self._trace_path, event, **fields)

    def _write_raw(self, data: bytes) -> None:
        if self.dev is None:
            raise DeviceConnectionError("USB device is not connected")
        self.trace('maker_tx', endpoint=self.ep_out, raw_hex=data.hex())
        written = self._usb_call(
            "write", lambda: self.dev.write(self.ep_out, data, timeout=self.timeout_ms)
        )
        if written != len(data):
            raise TransportError(f"short USB write: {written}/{len(data)} bytes")

    def _read_frame(self, timeout_ms: Optional[int] = None) -> bytes:
        if self.dev is None:
            raise DeviceConnectionError("USB device is not connected")
        deadline = time.monotonic() + ((timeout_ms or self.timeout_ms) / 1000.0)
        while True:
            frame = self.reader.feed(b"")
            if frame is not None:
                return unmask_packet(frame)
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise ResponseTimeout("timed out waiting for MakerCmd response")
            try:
                chunk = self._usb_call(
                    "read",
                    lambda: bytes(
                        self.dev.read(self.ep_in, READ_SIZE, timeout=max(1, remaining_ms))
                    ),
                )
            except TransportError as exc:
                if is_usb_timeout(exc):
                    continue
                raise
            self.trace('maker_rx', endpoint=self.ep_in, raw_hex=chunk.hex())
            frame = self.reader.feed(chunk)
            if frame is not None:
                return unmask_packet(frame)

    def request(self, payload: bytes, timeout_ms: Optional[int] = None, *,
                require_handset_reply: bool = False) -> bytes:
        if len(payload) > 0xFFFF:
            raise ProtocolError("payload is too large for MakerCmd")
        packet = REQUEST_MAGIC + len(payload).to_bytes(2, "big") + payload
        self.log(f"> {payload.hex(' ')}")
        self._write_raw(mask_packet(packet))
        deadline = time.monotonic() + (timeout_ms or self.timeout_ms) / 1000
        handset_only = require_handset_reply or not self._uses_g2_protocol()
        while True:
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining <= 0:
                raise ResponseTimeout("timed out waiting for MakerCmd response")
            raw = self._read_frame(timeout_ms=remaining)
            if handset_only and raw in (
                    RESPONSE_MAGIC + b"\x00\x03\xc1\x01\x00",
                    RESPONSE_MAGIC + b"\x00\x03\xc1\x0e\x00",
                    RESPONSE_MAGIC + b"\x00\x03\xc1\x0f\x00"):
                self.log(f"Phone startup notification received: {raw[5:].hex(' ')}")
                continue
            if raw[:3] == REQUEST_MAGIC and (handset_only or raw == packet):
                self.log("Host-route echo ignored; waiting for a handset-originated reply")
                continue
            break
        if len(raw) < 5 or raw[:3] not in (RESPONSE_MAGIC, REQUEST_MAGIC):
            raise ProtocolError(f"unexpected response header: {raw[:5].hex(' ')}")
        declared = int.from_bytes(raw[3:5], "big")
        if len(raw) != 5 + declared:
            raise ProtocolError(
                f"truncated response: declared {declared}, received {len(raw) - 5}"
            )
        response = raw[5:5 + declared]
        self.log(f"< {response.hex(' ')}")
        return response


    def _observe_fujitsu_g5_end_response(self) -> dict:
        """Observe bounded bulk-IN traffic after END without asserting ACK semantics."""
        timeout_ms = min(self.timeout_ms, FUJITSU_G5_END_RESPONSE_TIMEOUT_MS)
        deadline = time.monotonic() + timeout_ms / 1000.0
        result = {
            "end_response_observation": "timeout",
            "end_response_observation_timeout_ms": timeout_ms,
            "end_response_marker_observed": False,
            "end_response_unexpected_frames": [],
            "end_response_unexpected_frame_count": 0,
            "end_response_framing_errors": [],
        }
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                partial = bytes(self.reader.buffer)
                result["end_response_partial_frame_hex"] = partial.hex()
                result["end_response_observation"] = (
                    "timeout_with_partial_frame" if partial else "timeout_no_complete_frame"
                )
                return result
            try:
                raw = self._read_frame(timeout_ms=remaining_ms)
            except ResponseTimeout:
                partial = bytes(self.reader.buffer)
                result["end_response_partial_frame_hex"] = partial.hex()
                result["end_response_observation"] = (
                    "timeout_with_partial_frame" if partial else "timeout_no_complete_frame"
                )
                return result
            except ProtocolError as exc:
                errors = result["end_response_framing_errors"]
                if len(errors) < 16:
                    errors.append(str(exc))
                result["end_response_observation"] = "malformed_frame_seen_waiting"
                continue
            except TransportError as exc:
                result["end_response_observation"] = "transport_error"
                result["end_response_transport_error"] = str(exc)
                result["end_response_partial_frame_hex"] = bytes(self.reader.buffer).hex()
                return result

            if len(raw) < 5 or raw[:3] not in (RESPONSE_MAGIC, REQUEST_MAGIC):
                error = f"unexpected Maker frame header: {raw[:5].hex()}"
                errors = result["end_response_framing_errors"]
                if len(errors) < 16:
                    errors.append(error)
                result["end_response_observation"] = "malformed_frame_seen_waiting"
                continue
            declared = int.from_bytes(raw[3:5], "big")
            if len(raw) != 5 + declared:
                error = f"Maker frame length mismatch: declared {declared}, received {len(raw) - 5}"
                errors = result["end_response_framing_errors"]
                if len(errors) < 16:
                    errors.append(error)
                result["end_response_observation"] = "malformed_frame_seen_waiting"
                continue

            if raw == FUJITSU_G5_END_FRAME:
                result["end_response_marker_observed"] = True
                result["end_response_observation"] = "device_route_c10100_observed_after_end"
                result["end_response_frame_hex"] = raw.hex()
                self.log("Device-route C1 01 00 observed after END; protocol meaning is unconfirmed")
                return result

            if raw.startswith(REQUEST_MAGIC):
                result["end_response_observation"] = "host_route_echo_seen_waiting"
                self.log("Host-route frame observed during END window; continuing bounded bulk-IN observation")
            else:
                result["end_response_observation"] = "unexpected_frame_seen_waiting"
                self.log(f"Unexpected Maker frame during END observation: {raw.hex()}", failed=True)
            result["end_response_unexpected_frame_count"] += 1
            frames = result["end_response_unexpected_frames"]
            if len(frames) < 16:
                frames.append(raw.hex())

    def finish(self) -> dict | None:
        payload = b"\xc1\x01\x00"
        observe_end_response = (
            self.vendor == "fujitsu" and self.protocol == "G5"
            and (self.vid, self.pid) == FUJITSU_G5_END_OBSERVATION_IDENTITY
        )
        result = {}
        try:
            self.log("Sending Maker END/reset C10100")
            self._write_raw(mask_packet(REQUEST_MAGIC + b"\x00\x03" + payload))
            if observe_end_response:
                result["end_write_completed"] = True
                result.update(self._observe_fujitsu_g5_end_response())
        finally:
            self.close()
        return result if observe_end_response else None


