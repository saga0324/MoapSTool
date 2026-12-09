#!/usr/bin/env python3
from pathlib import Path
from importlib import import_module
import sys

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from common.io import console, configure_logging
from common.cli import run_cli, OFFLINE_PDTF, device_arguments, sharp_protocol_arguments
ROUTES = {
    ("sharp", "pdtf"): "function.symbian_pdtf",
    ("fujitsu", "pdtf"): "function.symbian_pdtf",
    ("sony", "pdtf"): "function.symbian_pdtf",
    ("sharp", "maker"): "function.sharp_maker",
    ("sharp", "fjmaker"): "function.sharp_fjmaker",
    ("sharp", "shedl"): "function.sharp_shedl",
    ("fujitsu", "maker"): "function.fujitsu_maker",
    ("sony", "maker"): "function.sony_maker",
    ("sharp", "prdflag"): "function.sharp_commands",
    ("sharp", "dbgflg"): "function.sharp_commands",
    ("sharp", "filemgrkey"): "function.sharp_commands",
    ("fujitsu", "dbgflg"): "function.fujitsu_dbgflg",
    ("sharp", "finish"): "function.finish",
    ("fujitsu", "finish"): "function.finish",
    ("sony", "finish"): "function.finish",
    ("sharp", "fs"): "function.sharp_commands",
    ("fujitsu", "fs"): "function.fujitsu_files",
    ("sony", "fs"): "function.sony_files",
    ("sharp", "nv"): "function.nv",
    ("fujitsu", "nv"): "function.nv",
    ("sony", "nv"): "function.nv",
    ("sharp", "version"): "function.versions",
    ("fujitsu", "version"): "function.versions",
    ("sony", "version"): "function.versions",
    ("sharp", "raw"): "function.raw",
    ("fujitsu", "raw"): "function.raw",
    ("sony", "raw"): "function.raw",
}


def dispatch(module_name, argv, **kwargs):
    try:
        main = import_module(module_name).main
        return main(argv, **kwargs) if kwargs else main(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    configure_logging(any(flag in args for flag in ("-savelog", "--savelog")))
    args = [arg for arg in args if arg not in ("-savelog", "--savelog")]
    if not args or args[0] in ("-h", "--help"):
        print("usage: MoapSTool.py <vendor> <tool> [options]")
        print()
        for vendor in ("sharp", "fujitsu", "sony"):
            names = ", ".join(sorted(tool for brand, tool in ROUTES if brand == vendor))
            print(f"  {vendor}: {names}")
        print()
        print("Help: python MoapSTool.py <vendor> <tool> [<action>] --help")
        print("USB: --vid VID --pid PID   |   Diagnostic logs: -savelog")
        return 0
    key = tuple(args[:2])
    if key not in ROUTES:
        command = " ".join(key)
        if len(key) == 1 and command in ("sharp", "fujitsu", "sony"):
            message = f"missing tool for {command}"
        else:
            message = f"unknown command: {command}"
        print("usage: MoapSTool.py <vendor> <tool> [options]", file=sys.stderr)
        print(f"MoapSTool.py: error: {message}", file=sys.stderr)
        return 2
    vendor, tool = key
    rest = args[2:]
    if vendor == 'sharp':
        rest = sharp_protocol_arguments(rest)
    help_requested = any(x in rest for x in ("-h", "--help"))
    offline = tool == "pdtf" and bool(rest) and rest[0] in OFFLINE_PDTF
    if not help_requested and not offline:
        rest = device_arguments(rest, f"MoapSTool.py {' '.join(key)}")
    if tool == "nv":
        if any(x.startswith("--transport") for x in rest):
            console("Transport is selected by the vendor command", failed=True, file=sys.stderr)
            return 2
        return dispatch(ROUTES[key], rest, vendor=vendor)
    if tool == "version":
        return dispatch(ROUTES[key], rest, vendor=vendor)
    if tool == "finish":
        rest = [vendor, *rest]
    elif vendor == "sharp" and tool in ("prdflag", "dbgflg", "filemgrkey"):
        rest = [tool, *rest]
    elif tool == "fs" and vendor == "sharp":
        if not help_requested and not any(x in rest for x in ("ls", "copy", "delete", "tree")):
            console("Sharp fs requires ls, copy, delete or tree.", failed=True, file=sys.stderr)
            return 2
        return dispatch(ROUTES[key], rest, fs_only=True)
    if tool in ('pdtf', 'raw'):
        return dispatch(ROUTES[key], rest, vendor=vendor)
    return dispatch(ROUTES[key], rest)


if __name__ == "__main__":
    run_cli(main)
