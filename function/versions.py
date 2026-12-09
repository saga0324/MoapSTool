from common.cli import run_cli, ArgumentParser, add_protocol_argument
from common.io import console, logging_enabled, save_log
from common.cli import add_usb_arguments, require_usb_ids, add_sharp_serial_arguments, sharp_serial_options
from protocol.shtestmode.client import local_frame
from protocol.makercmd.version import VERSION_SELECTORS, format_version_block, parse_version, version_request
from protocol.makercmd.sony_version import (
    NORMAL_CMD_VENDOR_MODEL,
    NORMAL_CMD_VERSION,
    SONY_NORMAL_INFO_DEVICE_ROUTE,
    build_normal_info_frame,
    parse_normal_vendor_model_reply,
    parse_normal_version_reply,
)
import contextlib
from pathlib import Path
import sys
import time
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent


def sharp_versions(a):
    import function.sharp_maker as sh
    require_usb_ids(a)
    protocol = getattr(a, 'protocol', None) or 'G5'
    client = sh.make_client(a.output / "queries", a.timeout, vid=a.vid, pid=a.pid,
                            protocol=protocol, **sharp_serial_options(a))
    client.quiet = not getattr(a, 'verbose', False)
    rows = []
    try:
        if not sh.prepare_session(client):
            raise RuntimeError("Sharp Maker handshake was not confirmed")
        commands = {'G1': ('F001', 'F003'), 'G3': ('F001', 'F003'),
                    'G4': ('F001', 'F003', 'F017'), 'G5': ('F001', 'F017', 'F101')}[protocol]
        for command in commands:
            row = client.request(command, local_frame((command + "\r").encode("ascii")))
            frames = row["frames"]
            if (not frames or row.get("remaining_hex") or
                    any(f.get("kind") != "local" or f.get("status") != 0
                        or f.get('text', '').strip() in ('ERR', 'NON', 'NG') for f in frames)):
                raise RuntimeError("Rejected/incomplete Sharp query: " + command)
            query = {"command": command, "frames": frames}
            if command == 'F101':
                text = ''.join(f.get('text', '') for f in frames).strip()
                if not text or text in ('OK', 'ERROR'):
                    raise RuntimeError('Sharp SUS Version query returned no version: F101')
                query.update(name='SUS Version (F101)', version=text)
            rows.append(query)
            time.sleep(a.interval)
        return rows
    finally:
        client.close()


def fujitsu_versions(a):
    from protocol.makercmd.client import MakerCmdClient
    require_usb_ids(a)
    if getattr(a, 'protocol', None) is None:
        raise ValueError("Fujitsu version query requires --vid --pid --protocol G1|G2|G3|G4|G5")
    rows = []
    client = MakerCmdClient(vid=a.vid, pid=a.pid, protocol=a.protocol,
                            port=a.port, timeout=a.timeout, maker_wait=120, verbose=a.verbose)
    try:
        client.connect(negotiate=False)
        for selector in VERSION_SELECTORS:
            request = version_request(selector)
            name = f"version-{selector:02x}"
            (a.output / (name + "-request.bin")).write_bytes(request)
            response = client.request(request)
            (a.output / (name + "-response.bin")).write_bytes(response)
            rows.append(parse_version(response, selector))
            save_log(a.output / "queries.log",rows)
            time.sleep(a.interval)
        return rows
    finally:
        client.close()


def sony_versions(a):
    import protocol.shtestmode.entry as entry
    from protocol.logging import CaptureLog
    from protocol.mcpc.framing import Decoder
    from protocol.mcpc.usb import backend, select_transport

    require_usb_ids(a)
    if getattr(a, 'protocol', None) != 'G2':
        raise ValueError("Sony version query requires --protocol G2")

    core, util, lib = backend()
    devices = list(core.find(find_all=True, backend=lib, idVendor=a.vid, idProduct=a.pid) or [])
    if len(devices) != 1:
        for dev in devices:
            util.dispose_resources(dev)
        raise RuntimeError(f"Sony version requires exactly one matching VID/PID device (found {len(devices)})")

    usb_args = SimpleNamespace(
        timeout=max(1, int(a.timeout * 1000)),
        set_configuration=1,
        model=0,
    )
    log = CaptureLog(a.output / "queries")
    log.verbose = bool(getattr(a, 'verbose', False))
    usb = entry.USB(devices[0], util, usb_args, log)
    rows = []
    expected_route = SONY_NORMAL_INFO_DEVICE_ROUTE.hex()
    queries = (
        ("vendor-model", NORMAL_CMD_VENDOR_MODEL, parse_normal_vendor_model_reply),
        ("version", NORMAL_CMD_VERSION, parse_normal_version_reply),
    )
    try:
        config = usb.configure()
        selected = select_transport(config, 0, normal=True, model=0)
        usb.claim(selected)
        usb.negotiate(selected, cleanup=True, allow_closed=True)
        usb.negotiate(selected, mode=0xc0)

        decoder = Decoder("big")
        for index, (label, subcmd, parser_fn) in enumerate(queries):
            wire = build_normal_info_frame(subcmd)
            (a.output / f"sony-{label}-request.bin").write_bytes(wire)
            usb.write(selected["bulk_out"], wire)
            deadline = time.monotonic() + a.timeout
            matched = None
            while time.monotonic() < deadline and matched is None:
                remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
                raw = usb.read(selected["bulk_in"], min(250, remaining_ms))
                if not raw:
                    continue
                for packet in decoder.feed(raw):
                    if packet["route_hex"] == expected_route:
                        matched = bytes.fromhex(packet["payload_hex"])
                        break
                if decoder.errors:
                    raise RuntimeError("malformed Sony normal-mode MCPC frame: " + ", ".join(decoder.errors))
            if matched is None:
                raise TimeoutError(f"timed out waiting for Sony normal-mode {label} reply (route 6F, cmd 0x{subcmd:02X})")
            (a.output / f"sony-{label}-response.bin").write_bytes(matched)
            rows.append(parser_fn(matched))
            save_log(a.output / "queries.log", rows)
            if index + 1 < len(queries) and a.interval > 0:
                time.sleep(a.interval)
        return rows
    finally:
        usb.close()


def main(argv=None, *, vendor=None):
    if vendor == 'sharp':
        p = ArgumentParser(prog='MoapSTool sharp version',
                           description='Read Sharp device/software versions (G5 includes SUS Version via F101).')
        p.add_argument("--output", type=Path, help="save query results to a new directory")
        add_usb_arguments(p)
        add_protocol_argument(p, 'sharp', required=True)
        p.add_argument("--timeout", type=float, default=5)
        p.add_argument("--interval", type=float, default=1)
        p.add_argument("-v", "--verbose", action="store_true")
        add_sharp_serial_arguments(p)
        p.set_defaults(vendor='sharp', port=0)
    elif vendor == 'fujitsu':
        p = ArgumentParser(prog='MoapSTool fujitsu version',
                           description='Read Fujitsu MakerCmd CGetVersion blocks.')
        p.add_argument("--output", type=Path, help="save query results to a new directory")
        add_usb_arguments(p)
        add_protocol_argument(p, 'fujitsu', required=True)
        p.add_argument("--port", type=int, choices=(0, 1, 2), default=0)
        p.add_argument("--timeout", type=float, default=5)
        p.add_argument("--interval", type=float, default=1)
        p.add_argument("-v", "--verbose", action="store_true")
        p.set_defaults(vendor='fujitsu')
    elif vendor == 'sony':
        p = ArgumentParser(prog='MoapSTool sony version',
                           description='Read Sony Ericsson G2 normal-mode version and vendor/model over MCPC C0 (route 0x6F).')
        p.add_argument("--output", type=Path, help="save query results to a new directory")
        add_usb_arguments(p)
        add_protocol_argument(p, 'sony', required=True)
        p.add_argument("--timeout", type=float, default=5)
        p.add_argument("--interval", type=float, default=0.2)
        p.add_argument("-v", "--verbose", action="store_true")
        p.set_defaults(vendor='sony', port=0)
    else:
        p = ArgumentParser(description='Read Sharp, Fujitsu, and Sony Ericsson device/software versions.')
        p.add_argument("vendor", choices=("sharp", "fujitsu", "sony"))
        p.add_argument("--output", type=Path, help="save query results to a new directory")
        add_usb_arguments(p)
        p.add_argument('--protocol', choices=('G1', 'G2', 'G3', 'G4', 'G5'),
                       type=str.upper, required=True)
        p.add_argument("--port", type=int, choices=(0, 1, 2), default=0)
        p.add_argument("--timeout", type=float, default=5)
        p.add_argument("--interval", type=float, default=1)
        p.add_argument("-v", "--verbose", action="store_true")
        add_sharp_serial_arguments(p)
    a = p.parse_args(argv)
    try:
        serial_options = sharp_serial_options(a)
    except ValueError as error:
        p.error(str(error))
    if a.vendor != 'sharp' and serial_options:
        p.error('--serial-port/--baud are for Sharp Maker operations only')
    import math
    if not all(math.isfinite(v) for v in (a.timeout, a.interval)) or not (
            0 < a.timeout <= 120 and 0 <= a.interval <= 30):
        p.error("timeout/interval outside bounds")
    if a.vendor == "fujitsu" and (a.vid is None or a.pid is None or a.protocol is None):
        p.error("Fujitsu version query requires --vid --pid --protocol")
    if a.vendor == "sony" and a.protocol != 'G2':
        p.error("Sony version requires --protocol G2")
    if a.vendor == "sony" and a.port != 0:
        p.error("Sony version uses --port 0")
    if a.vendor == "sharp" and a.protocol not in ('G1', 'G3', 'G4', 'G5'):
        p.error('Sharp protocol must be G1, G3, G4 or G5')
    explicit_output = a.output is not None
    keep_capture = explicit_output or logging_enabled()
    with contextlib.ExitStack() as stack:
        if not explicit_output:
            if keep_capture:
                a.output = Path('captures') / f'{a.vendor}-version-{time.time_ns()}'
                a.output.mkdir(parents=True, exist_ok=False)
            else:
                a.output = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='moap-version-')))
        else:
            a.output.mkdir(parents=True, exist_ok=False)
        result = {"vendor": a.vendor, "complete": False,
                  "validation": "response-format-checked"}
        if a.vendor in ('sharp', 'sony'):
            result['protocol'] = a.protocol
        code = 1
        error_message = None
        try:
            if a.vendor == "sharp":
                result["queries"] = sharp_versions(a)
            elif a.vendor == "sony":
                result["queries"] = sony_versions(a)
            else:
                result["queries"] = fujitsu_versions(a)
            result["complete"] = True
            code = 0
        except KeyboardInterrupt:
            result["interrupted"] = True
            error_message = "Interrupted."
            code = 130
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
            error_message = str(exc)
        finally:
            save_log(a.output / "result.log",result)
            for query in result.get("queries", []):
                if "blocks" in query:
                    texts = [format_version_block(item) for item in query["blocks"]]
                    console(f"Version {query['selector']:02X}: " + (" | ".join(filter(None, texts)) or "No version data"))
                elif 'version' in query:
                    console(f"{query['name']}: {query['version']}")
                else:
                    texts = [frame['text'].strip() for frame in query['frames'] if frame.get('text')]
                    console(f"{query['command']}: " + (" | ".join(filter(None, texts)) or "No version data"))
            if error_message:
                console(error_message, failed=True, file=sys.stderr)
            if keep_capture:
                console(f"Capture: {a.output.resolve()}", failed=code != 0,
                        file=sys.stderr if code != 0 else None)
        return code


if __name__ == "__main__":
    run_cli(main)
