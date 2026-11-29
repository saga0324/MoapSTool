#!/usr/bin/env python3

from __future__ import annotations
from common.cli import run_cli, ArgumentParser, add_protocol_argument, add_usb_arguments, parse_int
from common.io import console
from function.fujitsu_systemdump import SystemDump

import argparse
import errno
import math
from pathlib import Path
import sys
from typing import Optional, Sequence



from protocol.makercmd.client import FSAccessError, MakerCmdClient
from protocol.makercmd.files import normalize_remote_path

def readonly_state(value: str) -> bool:
    state = value.lower()
    if state in ("1", "on", "true", "yes", "set"):
        return True
    if state in ("0", "off", "false", "no", "clear"):
        return False
    raise argparse.ArgumentTypeError(f"invalid readonly state: {value!r}; use on/off")


def build_parser() -> ArgumentParser:
    common = ArgumentParser(add_help=False, allow_abbrev=False)
    add_usb_arguments(common, required=False, default=argparse.SUPPRESS)
    add_protocol_argument(common, 'fujitsu', default=argparse.SUPPRESS,
                          help="Fujitsu protocol: G1/G2/G3/G4/G5")
    for flags, kwargs in [
        (("--timeout",), dict(type=float, help="USB timeout in seconds")),
        (("--port",), dict(type=parse_int, choices=(0, 1, 2),
                          help="logical Maker port (default 0)")),
        (("-v", "--verbose"), dict(action="store_true", help="debug output")),
    ]:
        common.add_argument(*flags, default=argparse.SUPPRESS, **kwargs)
    parser = ArgumentParser(description="Fujitsu Maker file operations.", parents=[common],
                                     allow_abbrev=False)
    parser._defaults.update(vid=None, pid=None, protocol=None, timeout=5.0,
                            port=0, verbose=False)
    actions = parser.add_subparsers(dest="action", required=True)

    def command(name):
        return actions.add_parser(name, help='', parents=[common], allow_abbrev=False)

    push = command("push")
    push.add_argument("local", metavar="LOCAL")
    push.add_argument("remote", metavar="REMOTE")
    pull = command("pull")
    pull.add_argument("remote", metavar="REMOTE")
    pull.add_argument("local", metavar="LOCAL")
    pull.add_argument("--no-resume", action="store_true", help="disable resume")
    pull.add_argument("--overwrite", action="store_true", help="overwrite local file")
    for name in ("mkdir", "delete", "listdir", "listfile"):
        operation = command(name)
        operation.add_argument("path", metavar="REMOTE")
    command("checkdavailable")
    command("listpartition")
    readonly = command("setreadonly")
    readonly.add_argument("path", metavar="REMOTE")
    readonly.add_argument("enabled", nargs="?", type=readonly_state, default=True,
                          metavar="STATE", help="on/off (default: on)")
    dump = command("systemdump")
    dump.add_argument('--output',type=Path,required=True)
    dump.add_argument('--resume',action='store_true')
    return parser


def _format_file_info(info: dict) -> str:
    if not info:
        return "No file information"
    parts = [str(info.get("path") or "?")]
    if info.get("size") is not None:
        parts.append(f"size={info['size']:,} bytes")
    attrs = ",".join(str(item) for item in (info.get("attributes") or ())) or "none"
    raw = info.get("attributes_raw")
    if isinstance(raw, int) and not isinstance(raw, bool):
        attrs += f" (0x{raw:02X})"
    parts.append(f"attributes={attrs}")
    if info.get("year") is not None:
        parts.append(f"year={info['year']}")
    if info.get("timestamp_raw"):
        parts.append(f"timestamp={info['timestamp_raw']}")
    return "; ".join(parts)


def run(args: argparse.Namespace) -> int:
    dump = (SystemDump(args.output,vid=args.vid,pid=args.pid,protocol=args.protocol,
                       port=args.port,resume=args.resume)
            if args.action == 'systemdump' else None)
    client = MakerCmdClient(
        args.vid, args.pid, args.timeout, 120.0, args.verbose,
        port=args.port,
        protocol=args.protocol,
    )
    try:
        if dump is not None:
            client._trace_path = dump.metadata_path('traffic.log')
        client.connect(negotiate=False)
        if dump is not None:
            return dump.run(client)
        if args.action == "push":
            count = client.push(Path(args.local), args.remote)
            console(f"Uploaded {count:,} bytes to {normalize_remote_path(args.remote)}")
        elif args.action == "pull":
            count = client.pull(
                args.remote, Path(args.local), not args.no_resume, args.overwrite
            )
            console(f"Downloaded {count:,} bytes to {Path(args.local).expanduser()}")
        elif args.action == "mkdir":
            client.mkdir(args.path)
            console(f"Created {normalize_remote_path(args.path)}")
        elif args.action == "delete":
            client.delete_file(args.path)
            console(f"Deleted {normalize_remote_path(args.path)}")
        elif args.action == "checkdavailable":
            available = client.check_d_available()
            console(f"D: {available:,} bytes free")
        elif args.action == "listdir":
            for entry in client.list_directory(args.path):
                console(entry)
        elif args.action == "listfile":
            info = client.list_file(args.path)
            console(_format_file_info(info))
        elif args.action == "listpartition":
            for partition in client.list_partitions():
                console(partition)
        elif args.action == "setreadonly":
            client.set_readonly(args.path, args.enabled)
            console(f"Readonly {'enabled' if args.enabled else 'disabled'}: {normalize_remote_path(args.path)}")
        else:
            raise FSAccessError("unknown file action")
        return 0
    except BaseException as error:
        if dump is not None:
            dump.abort(error)
        raise
    finally:
        client.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    missing = ["--" + name for name in ("vid", "pid", "protocol") if getattr(args, name) is None]
    if missing:
        parser.error("required arguments: " + " ".join(missing))
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        return run(args)
    except KeyboardInterrupt:
        console("Interrupted.", failed=True, file=sys.stderr)
        return 130
    except (FSAccessError, ValueError) as exc:
        console(exc, failed=True, file=sys.stderr)
        return 1
    except OSError as exc:
        detail = exc.strerror or str(exc)
        if exc.errno == errno.ENOSPC:
            detail = "local disk is full"
        console(detail, failed=True, file=sys.stderr)
        return 1


if __name__ == "__main__":
    run_cli(main)
