#!/usr/bin/env python3

from __future__ import annotations

import argparse
import errno
import math
from pathlib import Path
import sys
from typing import Optional, Sequence

from common.cli import (
    ArgumentParser,
    add_protocol_argument,
    add_usb_arguments,
    parse_int,
    run_cli,
)
from common.io import console
from protocol.makercmd.client import FSAccessError, MakerCmdClient
from protocol.makercmd.sony_files import (
    UPLOAD_CHUNK_SIZE,
    SonyFpComFiles,
    normalize_sony_remote_path,
)


def build_parser() -> ArgumentParser:
    common = ArgumentParser(add_help=False, allow_abbrev=False)
    add_usb_arguments(common, required=False, default=argparse.SUPPRESS)
    add_protocol_argument(
        common,
        "sony",
        default=argparse.SUPPRESS,
        help="Sony Ericsson protocol: G2",
    )
    for flags, kwargs in [
        (("--timeout",), dict(type=float, help="USB timeout in seconds")),
        (
            ("--port",),
            dict(
                type=parse_int,
                choices=(0,),
                help="logical Maker port (default 0)",
            ),
        ),
        (("-v", "--verbose"), dict(action="store_true", help="debug output")),
    ]:
        common.add_argument(*flags, default=argparse.SUPPRESS, **kwargs)

    parser = ArgumentParser(
        prog="MoapSTool sony fs",
        description="Sony Ericsson G2 ADJ-mode F0/FpCom (group 0x72) file operations.",
        parents=[common],
        allow_abbrev=False,
    )
    parser._defaults.update(
        vid=None,
        pid=None,
        protocol=None,
        timeout=5.0,
        port=0,
        verbose=False,
    )
    actions = parser.add_subparsers(dest="action", required=True)

    def command(name: str, *, help_text: str = ""):
        return actions.add_parser(
            name, help=help_text, parents=[common], allow_abbrev=False
        )

    for alias in ("ls", "listdir"):
        ls = command(alias, help_text="list directory contents (sub 0x08/0x09)")
        ls.add_argument("path", metavar="REMOTE", help="remote directory (e.g. C: or C:\\Data)")

    pull = command("pull", help_text="download a remote file (sub 0x0F/0x01)")
    pull.add_argument("remote", metavar="REMOTE", help="remote file path (e.g. C:\\Data\\file.bin)")
    pull.add_argument("local", metavar="LOCAL", help="local destination path")
    pull.add_argument("--overwrite", action="store_true", help="overwrite existing local file")
    pull.add_argument(
        "--log-only",
        action="store_true",
        help="use whitelisted log-read sub 0x00 instead of arbitrary-path sub 0x0F",
    )

    push = command("push", help_text="upload a local file (sub 0x03/0x04)")
    push.add_argument("local", metavar="LOCAL", help="local source file")
    push.add_argument("remote", metavar="REMOTE", help="remote destination path")
    push.add_argument(
        "--chunk-size",
        type=parse_int,
        default=UPLOAD_CHUNK_SIZE,
        help=f"bytes per write chunk (default {UPLOAD_CHUNK_SIZE})",
    )

    mkdir = command("mkdir", help_text="create a remote directory (sub 0x0D/0x0C)")
    mkdir.add_argument("path", metavar="REMOTE", help="remote directory path")
    mkdir.add_argument(
        "--no-parents",
        action="store_true",
        help="use single-level RFs::MkDir (sub 0x0C) instead of MkDirAll (sub 0x0D)",
    )

    delete = command("delete", help_text="delete a remote file (sub 0x06)")
    delete.add_argument("path", metavar="REMOTE", help="remote file path to delete")
    delete.add_argument(
        "--yes",
        action="store_true",
        help="confirm deleting the remote file",
    )

    errlog = command("errlog", help_text="dump rotating d:\\Log\\LogSrv\\error*.txt (sub 0x07)")
    errlog.add_argument("local", metavar="LOCAL", help="local destination path")
    errlog.add_argument("--overwrite", action="store_true", help="overwrite existing local file")

    return parser


def run(args: argparse.Namespace) -> int:
    if args.action == "delete" and not args.yes:
        raise FSAccessError("refusing to delete remote file without --yes")

    client = MakerCmdClient(
        args.vid,
        args.pid,
        args.timeout,
        120.0,
        args.verbose,
        port=args.port,
        protocol=args.protocol,
        vendor="sony",
    )
    try:
        client.connect(negotiate=False)
        fs = SonyFpComFiles(client)
        if args.action in ("ls", "listdir"):
            for entry in fs.list_directory(args.path):
                console(entry)
        elif args.action == "pull":
            count = fs.pull(
                args.remote,
                Path(args.local),
                overwrite=args.overwrite,
                restricted_log_only=args.log_only,
            )
            console(f"Downloaded {count:,} bytes to {Path(args.local).expanduser()}")
        elif args.action == "push":
            count = fs.push(
                Path(args.local),
                args.remote,
                chunk_size=args.chunk_size,
            )
            console(
                f"Uploaded {count:,} bytes to {normalize_sony_remote_path(args.remote)}"
            )
        elif args.action == "mkdir":
            fs.mkdir(args.path, parents=not args.no_parents)
            console(f"Created {normalize_sony_remote_path(args.path)}")
        elif args.action == "delete":
            fs.delete_file(args.path)
            console(f"Deleted {normalize_sony_remote_path(args.path)}")
        elif args.action == "errlog":
            count = fs.pull_error_logs(Path(args.local), overwrite=args.overwrite)
            console(f"Downloaded {count:,} bytes to {Path(args.local).expanduser()}")
        else:
            raise FSAccessError("unknown Sony fs action")
        return 0
    finally:
        client.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    missing = [
        "--" + name
        for name in ("vid", "pid", "protocol")
        if getattr(args, name) is None
    ]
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
