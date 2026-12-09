#!/usr/bin/env python3
from __future__ import annotations
from protocol.mcpc.errors import ProbeError
from protocol.mcpc.framing import HOST_ROUTE, DEVICE_ROUTE, NORMAL_ROUTE, frame, Decoder, mode_info_reply
from protocol.mcpc.usb import (USBTransport, parse_config, endpoint, timed_out,
                               Notifications, backend, inventory, serial_inventory)
from protocol.logging import CaptureLog as Log
from protocol.mcpc.usb import select_transport
from common.cli import run_cli, ArgumentParser
from common.io import console, logging_enabled, print_result, save_log

import struct
import sys
import time
from pathlib import Path

VERSION = "0.4.0"
TLPC = {"status": 0x10, "export": 0x20, "import": 0x30, "reset": 0x40}
TLPC_READY_REPLY = {"export": "28a0", "import": "38c0", "reset": "48e0"}


class AckError(ProbeError):
    def __init__(self, label, result, mode):
        self.result, self.mode = result, mode
        super().__init__(f"{label}: negative ACK or unexpected mode ({mode:02x}{result:02x})")


def pdtf_switch_wire(args):
    selector = args.switch_selector
    if selector is None:
        selector = 1 if args.request == "export" else 4
    return frame(HOST_ROUTE, bytes((0xC1, 0x01, selector)))


class PdtfSwitch:
    def __init__(self, usb, selected, args, log, result):
        self.usb, self.selected, self.args, self.log, self.result = usb, selected, args, log, result
        self.started = time.monotonic()
        self.attempted = False

    def tick(self, packet=None, now=None):
        if self.attempted:
            return
        now = time.monotonic() if now is None else now
        expected = TLPC_READY_REPLY.get(self.args.request, "38c0")
        response = (packet is not None and packet["route_hex"] == "feff6d"
                    and packet["payload_hex"] == expected)
        delay = None if getattr(self.args, "require_preparation", False) else self.args.switch_after_seconds
        if not response and (delay is None or now - self.started < delay):
            return
        self.attempted = True
        self.result["mode_switch_attempted"] = True
        if response:
            self.result["switch_preparation_reply"] = expected
        trigger = "preparation-response" if response else "explicit-delay"
        wire = pdtf_switch_wire(self.args)
        self.log.artifact("mode-switch-request.bin", wire)
        self.log.add("mode_switch_request", direction=self.args.request, wire_hex=wire.hex(),
                     trigger=trigger, elapsed_after_prepare_ms=round((now - self.started) * 1000, 3))
        self.usb.write(self.selected["bulk_out"], wire)
        self.result["mode_switch_written"] = True
        self.result["mode_switch_trigger"] = trigger
        self.log.add("mode_switch_written", direction=self.args.request)


class USB(USBTransport):
    def ack(self, ep, interface, modes, label):
        decoder = Notifications()
        deadline = time.monotonic() + self.args.timeout / 1000
        while time.monotonic() < deadline:
            remaining = max(1, int((deadline - time.monotonic()) * 1000))
            for packet in decoder.feed(self.read(ep, min(250, remaining))):
                if len(packet) != 8 or packet[:2] != b"\xc1\x31":
                    continue
                value, iface = struct.unpack_from("<HH", packet, 2)
                result, mode = value & 255, value >> 8
                self.log.add("ack", label=label, interface=iface, result=result, mode=mode)
                if iface == interface:
                    if result != 1 or (modes is not None and mode not in modes):
                        raise AckError(label, result, mode)
                    return
        raise ProbeError(f"{label}: ACK timeout")

    def negotiate(self, transport, cleanup=False, mode=0xc0, allow_closed=False):
        ci, ep = transport["control"], transport["notify"]
        if cleanup:
            operations = [(0x60, 0, b"", {0}, "deactivate"),
                          (0x63, self.args.model, b"", {0, 0xc0, 0xff}, "close-link")]
        else:
            raw = self.control(0xc1, 0x61, self.args.model, ci, 64, "query-modes")
            if not raw or raw[0] != len(raw) or mode not in raw[1:]:
                raise ProbeError(f"query-modes did not advertise {mode:02x}")
            operations = [(0x62, self.args.model, bytes((2, mode)), {0, mode}, "set-link"),
                          (0x60, mode, b"", {mode}, "activate")]
        for request, value, data, modes, label in operations:
            self.drain(ep)
            self.control(0x41, request, value, ci, data, label)
            try:
                self.ack(ep, ci, modes, label)
            except AckError as exc:
                if cleanup and allow_closed and exc.result == 0 and exc.mode == 0xff:
                    self.log.add("link_already_closed", interface=ci, mode=0xff,
                                 note="Negative operation result with the no-link sentinel; no activation inferred")
                    return
                raise

    def close(self):
        super().close()
        self.claimed.clear()

    def cdc_lines(self, interface):
        for request, value, data, label in [
                (0x20, 0, struct.pack("<IBBB", self.args.baud, 0, 0, 8), "set-line-coding"),
                (0x22, getattr(self.args, "cdc_control_lines", 3), b"", "set-control-lines-dtr-rts")]:
            try:
                self.control(0x21, request, value, interface, data, label)
            except Exception as exc:
                self.log.add("cdc_setup_error", label=label, error=repr(exc))


def capture(read, args, log, result, watch=None, react=None):
    decoder = Decoder(args.normal_endian if args.action == "enter" else "big")
    deadline = time.monotonic() + args.listen_seconds
    next_inventory = 0
    connected = True
    while time.monotonic() < deadline:
        if watch and time.monotonic() >= next_inventory:
            watch()
            if args.action == "enter" and result.get("usb_reappearance_seen"):
                result["entry_reenumeration_confirmed"] = True
                log.add("entry_reenumeration_confirmed",
                        note="USB disappeared and the same VID/PID reappeared; ending entry watch")
                break
            next_inventory = time.monotonic() + 1
        if connected:
            try:
                raw = read()
            except Exception as exc:
                disconnected = (getattr(exc, "backend_error_code", None) == -4
                                or getattr(exc, "errno", None) == 19)
                log.add("read_error", error=repr(exc), disconnected=disconnected)
                switching = bool(result.get("mode_switch_written"))
                if not disconnected and not switching:
                    raise
                connected = False
                if disconnected:
                    result["transport_disconnected"] = True
                else:
                    result["transition_transport_error"] = repr(exc)
                    log.add("transition_transport_unavailable", error=repr(exc))
                continue
            for packet in decoder.feed(raw):
                log.add("frame", **packet)
                result["frame_count"] += 1
                if react:
                    react(packet)
                if (args.action == "enter" and getattr(args, "request", None) == "status"
                        and packet["route_hex"] == "feff6d"
                        and len(bytes.fromhex(packet["payload_hex"])) == 2
                        and packet["payload_hex"].startswith("18")):
                    result["normal_pc_transport_verified"] = True
                    result["tlpc_status_reply"] = packet["payload_hex"]
                    log.add("tlpc_status_reply", payload_hex=packet["payload_hex"])
                if args.action in ("mode-info", "listen") or getattr(args, "handoff_mode_info_ms", None) is not None:
                    info = mode_info_reply(packet)
                    if info:
                        log.add("mode_info_reply", **info)
                        result["mode_info_reply_received"] = True
                        result["mode_info"] = info
            for error in decoder.errors:
                log.add("parse_error", error=error)
            decoder.errors.clear()
        else:
            time.sleep(0.05)
    result["partial_frame_hex"] = decoder.buf.hex()
    result["partial_escape"] = decoder.escaped


def request_for(args):
    if args.action == "enter":
        return frame(NORMAL_ROUTE, bytes((TLPC[args.request],)), args.normal_endian)
    return frame(HOST_ROUTE, b"\xc6\x81")


def at_terminal(raw):
    lines = raw.replace(b"\r", b"\n").split(b"\n")[:-1]
    for line in reversed(lines):
        line = line.strip()
        if line in (b"OK", b"0"):
            return "ok"
        if line in (b"ERROR", b"4", b"NO CARRIER") or line.startswith((b"+CME ERROR:", b"+CMS ERROR:")):
            return "error"
    return None


def preflight_status(usb, selected, args, log, result):
    usb.drain(selected["bulk_in"])
    wire = frame(NORMAL_ROUTE, b"\x10", args.normal_endian)
    log.add("preflight_status_request", wire_hex=wire.hex())
    usb.write(selected["bulk_out"], wire)
    decoder = Decoder(args.normal_endian)
    deadline = time.monotonic() + args.timeout / 1000
    while time.monotonic() < deadline:
        for packet in decoder.feed(usb.read(selected["bulk_in"], timeout=100)):
            log.add("preflight_frame", **packet)
            body = bytes.fromhex(packet["payload_hex"])
            if packet["route_hex"] == "feff6d" and len(body) == 2 and body[0] == 0x18:
                result["normal_pc_transport_verified"] = True
                result["preflight_status_reply"] = body.hex()
                if body != b"\x18\x00":
                    raise ProbeError(f"preflight status differs from observed standby 1800: {body.hex()}")
                return
    raise ProbeError("preflight TLPC status reply timeout")


def at_session(usb, selected, args, log, result):
    ci = selected["control"]
    if args.cdc_lines:
        usb.cdc_lines(ci)
    replies = result.setdefault("at_replies", [])
    for index, command in enumerate(args.at_command or ["AT"]):
        raw = command.encode("ascii") + b"\r"
        log.artifact(f"at-request-{index:02d}.bin", raw)
        log.add("at_command", command=command, interface=ci, mode=args.at_link_mode)
        usb.write(selected["bulk_out"], raw)
        result["request_written"] = True
        response = bytearray()
        deadline = time.monotonic() + args.at_response_seconds
        terminal = None
        while time.monotonic() < deadline:
            response.extend(usb.read(selected["bulk_in"], timeout=100))
            if selected.get("notify") is not None:
                usb.read(selected["notify"], timeout=20)
            terminal = at_terminal(response)
            if terminal:
                break
        log.artifact(f"at-response-{index:02d}.bin", bytes(response))
        row = {"command": command, "terminal": terminal,
               "raw_hex": response.hex(), "ascii": response.decode("ascii", errors="replace")}
        replies.append(row)
        log.add("at_reply", **row)
        if terminal != "ok":
            raise ProbeError(f"AT command {command!r}: {terminal or 'response timeout'}")
    result["at_communication_verified"] = bool(replies)


def run(args, log, result):
    if not args.port:
        from common.cli import require_usb_ids
        require_usb_ids(args)
    if args.port:
        try:
            import serial
        except ImportError as exc:
            raise ProbeError("install pyserial for ACM: python3 -m pip install pyserial") from exc
        stream = serial.Serial()
        stream.port, stream.baudrate = args.port, args.baud
        stream.timeout, stream.write_timeout = 0.1, args.timeout / 1000
        stream.dtr = stream.rts = False
        log.add("serial_open", port=args.port, baud=args.baud, dtr=False, rts=False)
        stream.open()
        try:
            if args.action == "mode-info":
                raw = request_for(args)
                log.artifact("request.bin", raw)
                log.add("serial_write_start", raw_hex=raw.hex())
                count = stream.write(raw)
                if count != len(raw):
                    raise ProbeError("short serial write")
                result["request_written"] = True
                log.add("serial_write_result", written=count)

            def read_serial():
                raw = stream.read(4096)
                if raw:
                    log.chunk("serial-in.bin", raw)
                    log.add("serial_read", raw_hex=raw.hex())
                return raw

            capture(read_serial, args, log, result)
        finally:
            stream.close()
        return
    core, util, lib = backend()
    devices = list(core.find(find_all=True, backend=lib, idVendor=args.vid, idProduct=args.pid) or [])
    if not devices or (args.device_index is None and len(devices) != 1):
        raise ProbeError(f"found {len(devices)} matching devices; use list/--device-index")
    index = args.device_index if args.device_index is not None else 0
    if not 0 <= index < len(devices):
        raise ProbeError("device index out of range")
    dev = devices[index]
    usb = USB(dev, util, args, log)
    result["target"] = {"vid": dev.idVendor, "pid": dev.idProduct,
                        "bus": getattr(dev, "bus", None), "address": getattr(dev, "address", None)}
    try:
        config = usb.configure()
        normal = args.action in ("enter", "negotiate", "cleanup", "at")
        selected = select_transport(config, args.interface, normal, args.model)
        log.add("transport", **selected)
        usb.claim(selected)
        if getattr(args, "cleanup_other_links", False):
            cleaned = []
            for (number, alternate), row in config["interfaces"].items():
                if alternate or number == selected["control"] or not row["modes"]:
                    continue
                notify = endpoint(row, 3, True)
                util.claim_interface(dev, number)
                usb.claimed.append(number)
                usb.negotiate({"control": number, "notify": notify}, cleanup=True, allow_closed=True)
                cleaned.append(number)
            result["other_links_closed"] = cleaned
        management_ep = None
        management_interface = getattr(args, "management_interface", None)
        if management_interface is not None:
            row = config["interfaces"].get((management_interface, 0))
            if row is None or management_interface in (selected["control"], selected["data"]):
                raise ProbeError("management interface must be a distinct descriptor interface")
            management_ep = endpoint(row, 3, True)
            util.claim_interface(dev, management_interface)
            usb.claimed.append(management_interface)
            if usb.control(0x81, 10, 0, management_interface, 1, "management-get-interface") != b"\x00":
                raise ProbeError("management interface alternate is not zero")
            if args.resume_management:
                result["management_session_resumed"] = True
            else:
                usb.negotiate({"control": management_interface, "notify": management_ep}, mode=2)
                result["management_mode_acknowledged"] = True
            log.add("management_transport", interface=management_interface, notify=management_ep, mode=2)
        previous = [inventory(core, lib), serial_inventory()]

        def watch():
            current = [inventory(core, lib), serial_inventory()]
            if result.get("mode_switch_written"):
                present = any(row["vid"] == dev.idVendor and row["pid"] == dev.idProduct for row in current[0])
                if not present:
                    result["usb_disappearance_seen"] = True
                elif result.get("usb_disappearance_seen"):
                    result["usb_reappearance_seen"] = True
            if current != previous:
                log.add("inventory_change", before=previous[:], after=current)
                result["inventory_changed"] = True
                previous[:] = current

        log.add("inventory", usb=previous[0], serial=previous[1])
        if (args.action == "enter" and getattr(args, "preflight_at", False)
                and not getattr(args, "resume_session", False)):
            usb.negotiate(selected,cleanup=True,allow_closed=True)
            usb.negotiate(selected,mode=1)
            usb.cdc_lines(selected['control'])
            at_session(usb,selected,args,log,result)
        if normal and getattr(args, "resume_session", False):
            result["session_resumed_without_activation"] = True
            log.add("resume_session", interface=selected["control"])
        elif normal:
            if args.fresh_session and args.action != "at":
                usb.negotiate(selected, cleanup=True, allow_closed=True)
            if args.action == "at":
                usb.negotiate(selected, cleanup=True, allow_closed=True)
                usb.negotiate(selected, mode=args.at_link_mode)
            else:
                usb.negotiate(selected, cleanup=args.action == "cleanup")
            result["mcpc_acknowledged"] = True
        if args.action == "at":
            at_session(usb, selected, args, log, result)
            return
        if args.action == "enter" and args.cdc_lines:
            usb.cdc_lines(selected["control"])
        if args.action == "cleanup":
            return
        if args.action == "enter" and args.preflight_status:
            preflight_status(usb, selected, args, log, result)
        if args.action in ("enter", "mode-info"):
            raw = request_for(args)
            log.artifact("request.bin", raw)
            usb.write(selected["bulk_out"], raw)
            result["request_written"] = True
        switch = PdtfSwitch(usb, selected, args, log, result) if getattr(args, "switch_pdtf", False) else None
        if args.action == "enter" and selected.get("notify") is not None:
            reaction_started = time.monotonic()
            def handoff_mode_info():
                delay = getattr(args, "handoff_mode_info_ms", None)
                if delay is None or result.get("handoff_mode_info_written"):
                    return
                if args.handoff_after_export_response and not result.get("export_stage_response_received"):
                    return
                if (time.monotonic() - reaction_started) * 1000 < delay:
                    return
                if args.handoff_mode_info_mode == "01":
                    log.add("handoff_mcpc_mode", mode=1, basis="test reuse of the ordinary CDC interface during PDTF preparation")
                    usb.negotiate(selected, cleanup=True)
                    usb.negotiate(selected, mode=1)
                    usb.cdc_lines(selected["control"])
                    result["handoff_mode01_acknowledged"] = True
                wire = frame(HOST_ROUTE, b"\xc6\x81")
                log.artifact("handoff-mode-info.bin", wire)
                log.add("handoff_mode_info", delay_ms=delay, wire_hex=wire.hex(),
                        basis="test PDTF takeover during preparation", mcpc_mode=args.handoff_mode_info_mode)
                usb.write(selected["bulk_out"], wire)
                result["handoff_mode_info_written"] = True
            def attempt_mode40():
                if result.get("mode40_attempted"):
                    return
                result["mode40_attempted"] = True
                log.add("mcpc_mode40_request", mode=0x40)
                try:
                    usb.drain(selected["notify"])
                    usb.control(0x41, 0x62, args.model, selected["control"], b"\x02\x40", "set-link-mode40")
                    usb.ack(selected["notify"], selected["control"], {0, 0x40}, "set-link-mode40")
                    usb.drain(selected["notify"])
                    usb.control(0x41, 0x60, 0x40, selected["control"], b"", "activate-mode40")
                    usb.ack(selected["notify"], selected["control"], {0x40}, "activate-mode40")
                    result["mode40_acknowledged"] = True
                except Exception as exc:
                    result["mode40_error"] = repr(exc)
                    log.add("mode40_rejected", error=repr(exc))

            def read_entry_channels():
                if switch:
                    switch.tick()
                handoff_mode_info()
                if (args.mode_control_after_ms is not None and
                        (time.monotonic() - reaction_started) * 1000 >= args.mode_control_after_ms):
                    attempt_mode40()
                if result.get("control_link_closed"):
                    time.sleep(0.05)
                    return b""
                try:
                    bulk = usb.read(selected["bulk_in"], timeout=100)
                    usb.read(selected["notify"], timeout=20)
                    if management_ep is not None:
                        usb.read(management_ep, timeout=20)
                except Exception:
                    if result.get("mode_switch_written"):
                        usb.close()
                        result["control_link_closed"] = True
                    raise
                return bulk
            def react(packet):
                nonlocal reaction_started
                if switch:
                    switch.tick(packet)
                body = bytes.fromhex(packet["payload_hex"])
                if packet["route_hex"] == "feff6d" and body == b"\x28\xa0" and args.request == "export":
                    log.add("export_stage_response", payload_hex=body.hex(), response_enum=5)
                    if not result.get("export_stage_response_received"):
                        result["export_stage_response_received"] = True
                        if args.release_on_export_response:
                            log.add("release_on_export_response")
                            usb.negotiate(selected, cleanup=True)
                            usb.close()
                            result["control_link_closed"] = True
                        if args.handoff_after_export_response:
                            reaction_started = time.monotonic()
                            handoff_mode_info()
                if (not args.mode_control_reply or packet["route_hex"] != "012002"
                        or len(body) != 5 or body[1:] != b"\x80\x80\x01\x40"):
                    return
                log.add("mode_control_indication", field0=body[0], body_hex=body.hex())
                supported = usb.control(0xc1, 0x61, args.model, selected["control"], 64, "query-modes-during-transition")
                result["transition_modes_hex"] = supported.hex()
                if args.mode_control_reply == "close":
                    log.add("transition_link_close")
                    usb.negotiate(selected, cleanup=True)
                    usb.close()
                    result["control_link_closed"] = True
                    return
                if args.mode_control_reply == "mcpc40":
                    attempt_mode40()
                    return
                if args.mode_control_reply == "inspect" or result.get("mode_control_reply_written"):
                    return
                reply = bytes((body[0], 0x81)) + body[2:]
                wire = frame(bytes.fromhex("200102"), reply)
                log.add("mode_control_reply", payload_hex=reply.hex(), wire_hex=wire.hex())
                log.artifact("mode-control-reply-candidate.bin", wire)
                usb.write(selected["bulk_out"], wire)
                result["mode_control_reply_written"] = True
            capture(read_entry_channels, args, log, result, watch, react)
        else:
            capture(lambda: usb.read(selected["bulk_in"]), args, log, result, watch)
    finally:
        usb.close()
        log.add("host_handles_released")


def integer(text):
    return int(text, 0)


def parser():
    p = ArgumentParser(description='Sharp Symbian PDTF internal transport probe.')
    p.add_argument("action", nargs="?", default="preview", choices=("list", "preview", "enter", "negotiate", "mode-info", "listen", "cleanup", "at"))
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("--vid", type=integer, help="USB VID")
    p.add_argument("--pid", type=integer)
    p.add_argument("--device-index", type=int)
    p.add_argument("--interface", type=int, help="normal: MCPC control; transfer: bulk data or CDC control")
    p.add_argument("--set-configuration", type=int, choices=range(1, 256), metavar="N")
    p.add_argument("--model", type=integer, default=0)
    p.add_argument("--request", choices=tuple(TLPC), default="export")
    p.add_argument("--normal-endian", choices=("big", "little"), default="big", help="normal USB length encoding")
    p.add_argument("--port", help="ACM serial port (mode-info/listen only)")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--at-link-mode", type=integer, choices=(1, 0x60, 0xc0), default=1)
    p.add_argument("--at-command", action="append", help="AT action: command without CR; repeat for a response-gated sequence")
    p.add_argument("--at-response-seconds", type=float, default=3)
    p.add_argument("--cdc-lines", action="store_true", help="AT action: set CDC line coding and DTR/RTS")
    p.add_argument("--resume-session", action="store_true", help="enter/at: reuse retained session without link/activate")
    p.add_argument("--mode-control-reply", choices=("inspect", "ack81", "close", "mcpc40"), help="enter: transition action on 012002 indication")
    p.add_argument("--mode-control-after-ms", type=int, help="mcpc40: run after this delay if no indication arrives")
    p.add_argument("--management-interface", type=int, help="activate control-only mode-02 interface and capture notifications")
    p.add_argument("--resume-management", action="store_true", help="reuse already activated management interface")
    p.add_argument("--handoff-mode-info-ms", type=int, help="enter export: send one PDTF C681 query on the same bulk channel after this delay")
    p.add_argument("--handoff-mode-info-mode", choices=("current", "01"), default="current", help="optionally switch to CDC mode 01 before handoff query")
    p.add_argument("--handoff-after-export-response", action="store_true", help="start the handoff delay only after receiving TLPC 28a0")
    p.add_argument("--preflight-status", action="store_true", help="enter: drain stale bulk data and require a fresh 1800 status reply before export")
    p.add_argument("--preflight-at", action="store_true", help="enter: negotiate mode 01, set CDC lines, and confirm AT OK before C0")
    p.add_argument("--switch-pdtf", action="store_true", help="enter: send one mode switch after preparation; default C10101 export / C10104 import")
    p.add_argument("--switch-selector", type=integer, choices=(1, 4, 0x81), help="mode-switch selector; Sharp G4 PDTF uses 0x81 for both directions")
    p.add_argument("--require-preparation", action="store_true", help="with --switch-pdtf: require the preparation reply before switching; never switch on a delay")
    p.add_argument("--switch-after-seconds", type=float, help="with --switch-pdtf: switch after this delay if no preparation reply arrives")
    p.add_argument("--fresh-session", action="store_true", help="deactivate and close the selected MCPC link before negotiation")
    p.add_argument("--cleanup-other-links", action="store_true", help="enter/cleanup: deactivate and close other MCPC interfaces")
    p.add_argument("--release-on-export-response", action="store_true", help="enter export: close C0 after 28a0 and watch for USB takeover")
    p.add_argument("--cdc-control-lines", type=lambda x: int(x, 0), choices=range(4), default=3, help="CDC DTR/RTS control line bitmask (0 clears both)")
    p.add_argument("--timeout", type=int, default=3000, help="USB/serial transaction timeout, ms")
    p.add_argument("--listen-seconds", type=float, default=45)
    p.add_argument("--output", type=Path, help="new capture directory; existing paths are rejected")
    return p


def main(argv=None, *, result_sink=None):
    p = parser()
    args = p.parse_args(argv)
    if args.action != 'preview' and not args.port:
        from common.cli import require_usb_ids
        require_usb_ids(args, p)
    if (args.vid is not None and not 0 <= args.vid <= 65535) or (args.pid is not None and not 0 <= args.pid <= 65535):
        p.error("VID/PID must fit 16 bits")
    if not 0 <= args.model <= 255 or args.timeout <= 0 or not 0 < args.listen_seconds <= 3600:
        p.error("model 0..255, positive timeout and listen-seconds in (0,3600] required")
    if not 0 < args.at_response_seconds <= 120:
        p.error("AT response timeout must be in (0,120]")
    if args.at_command and args.action != "at":
        p.error("--at-command requires the at action")
    if args.resume_session and args.action not in ("enter", "at"):
        p.error("--resume-session requires enter or at")
    if args.mode_control_reply and args.action != "enter":
        p.error("--mode-control-reply requires enter")
    if args.resume_management and args.management_interface is None:
        p.error("--resume-management requires --management-interface")
    if args.handoff_mode_info_ms is not None and (args.action != "enter" or args.request != "export" or not 0 <= args.handoff_mode_info_ms <= 4000):
        p.error("--handoff-mode-info-ms requires enter export and a delay of 0..4000 ms")
    if args.handoff_mode_info_mode != "current" and args.handoff_mode_info_ms is None:
        p.error("--handoff-mode-info-mode requires --handoff-mode-info-ms")
    if args.handoff_after_export_response and args.handoff_mode_info_ms is None:
        p.error("--handoff-after-export-response requires --handoff-mode-info-ms")
    if args.preflight_status and (args.action != "enter" or args.request != "export"):
        p.error("--preflight-status requires enter export")
    if args.preflight_at and (args.action != "enter" or args.resume_session):
        p.error("--preflight-at requires enter without --resume-session")
    if args.switch_pdtf and (args.action != "enter" or args.request == "status"):
        p.error("--switch-pdtf requires enter export/import")
    if args.switch_selector is not None and (args.request == "status" or
            (args.action != "preview" and not args.switch_pdtf)):
        p.error("--switch-selector requires preview export/import or --switch-pdtf")
    if args.require_preparation and not args.switch_pdtf:
        p.error("--require-preparation requires --switch-pdtf")
    if args.require_preparation and args.switch_after_seconds is not None:
        p.error("--require-preparation cannot be combined with --switch-after-seconds")
    if args.switch_pdtf and (args.handoff_mode_info_ms is not None or args.release_on_export_response or args.mode_control_reply):
        p.error("--switch-pdtf cannot be combined with other handoff experiments")
    if args.switch_after_seconds is not None and (not args.switch_pdtf or not 0 <= args.switch_after_seconds <= 60):
        p.error("--switch-after-seconds requires --switch-pdtf and a delay of 0..60 seconds")
    if args.switch_after_seconds is not None and args.listen_seconds <= args.switch_after_seconds:
        p.error("--listen-seconds must exceed --switch-after-seconds")
    if args.fresh_session and (args.resume_session or args.action not in ("enter", "negotiate")):
        p.error("--fresh-session requires enter/negotiate without --resume-session")
    if args.cleanup_other_links and args.action not in ("enter", "cleanup"):
        p.error("--cleanup-other-links requires enter/cleanup")
    if args.release_on_export_response and (args.action != "enter" or args.request != "export" or args.handoff_mode_info_ms is not None):
        p.error("--release-on-export-response requires enter export without a handoff query")
    if args.mode_control_after_ms is not None and (args.mode_control_reply != "mcpc40" or not 50 <= args.mode_control_after_ms <= 2000):
        p.error("--mode-control-after-ms requires mcpc40 and a delay of 50..2000 ms")
    for command in args.at_command or []:
        if not command.upper().startswith("AT") or any(ord(c) < 32 or ord(c) >= 127 for c in command):
            p.error("AT commands must be printable ASCII starting with AT, without CR/LF")
    if args.action == "preview":
        mode_info_wire = frame(HOST_ROUTE, bytes((0xC6, 0x81))).hex(' ').upper()
        mode_switch_wire = pdtf_switch_wire(args).hex(' ').upper()
        lines = [
            f"Request: {args.request} (endian={args.normal_endian})",
            "TLPC: " + ", ".join(f"{k}=0x{v:02X}" for k, v in TLPC.items()),
            f"Normal wire: {frame(NORMAL_ROUTE, bytes((TLPC[args.request],)), args.normal_endian).hex(' ').upper()}",
            f"ModeInfo wire: {mode_info_wire}",
            *([f"ModeSwitch wire: {mode_switch_wire}"]
              if args.request in ("export", "import", "reset") else []),
        ]
        console("\n".join(lines))
        return 0
    if args.action == "list":
        core, util, lib = backend()
        devices = list(core.find(find_all=True, backend=lib,
                                 idVendor=args.vid, idProduct=args.pid) or [])
        rows = []
        for index, dev in enumerate(devices):
            row = {"index": index, "vid": f"0x{dev.idVendor:04x}", "pid": f"0x{dev.idProduct:04x}",
                   "bus": getattr(dev, "bus", None), "address": getattr(dev, "address", None)}
            try:
                row["interfaces"] = [{"config": c.bConfigurationValue, "interface": i.bInterfaceNumber,
                                      "alternate": i.bAlternateSetting, "class": i.bInterfaceClass,
                                      "endpoints": [{"address": f"0x{e.bEndpointAddress:02x}", "type": e.bmAttributes & 3} for e in i]}
                                     for c in dev for i in c]
            except Exception as exc:
                row["descriptor_error"] = repr(exc)
            finally:
                util.dispose_resources(dev)
            rows.append(row)
        print_result({"devices": rows, "serial": serial_inventory()})
        return 0
    if args.port and args.action not in ("mode-info", "listen"):
        p.error("--port is only for transfer mode-info/listen")
    if args.port and (args.interface is not None or args.set_configuration is not None or args.pid is not None):
        p.error("--port cannot be combined with USB interface/configuration/PID selection")
    if not args.port and (args.pid is None or args.interface is None or args.interface < 0):
        p.error("USB actions require --pid and --interface")
    result = {"version": VERSION, "action": args.action, "request_written": False,
              "normal_pc_transport_verified": False,
              "mode_info_reply_received": False, "frame_count": 0}
    directory = args.output
    if directory is None and logging_enabled():
        directory = Path("captures") / f"shpdtf-{args.action}-{time.time_ns()}"
    try:
        log = Log(directory)
    except OSError as exc:
        console(f"Capture directory unavailable: {exc}", failed=True, file=sys.stderr)
        return 1
    code = 0
    try:
        log.add("run", arguments={k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()}, version=VERSION)
        run(args, log, result)
        if args.switch_pdtf and not result.get("mode_switch_written"):
            code = 2
        if (args.action == "mode-info" or args.handoff_mode_info_ms is not None) and result.get("mode_info", {}).get("kind") != "mode-info":
            code = 2
    except KeyboardInterrupt:
        result["interrupted"] = True
        code = 130
    except Exception as exc:
        result["error"] = repr(exc)
        log.add("error", error=repr(exc))
        code = 1
    finally:
        result["exit_code"] = code
        if log.root is not None:
            save_log(log.root / "result.log",result)
        if result_sink is not None:
            result_sink.update(result)
        log.add("result", **result)
        if log.root is not None:
            console(f"Capture: {log.root.resolve()}", failed=code != 0, file=sys.stderr if code != 0 else None, flush=True)
    return code


if __name__ == "__main__":
    run_cli(main)
