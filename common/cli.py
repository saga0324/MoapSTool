import argparse
import sys
import traceback

from common.io import console
from protocol.makercmd.profiles import PROTOCOLS as FUJITSU_PROTOCOLS


ArgumentParser = argparse.ArgumentParser


def run_cli(main):
    try:
        code = main()
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        code = 130
    except Exception:
        console(traceback.format_exc(), failed=True, file=sys.stderr, end='')
        code = 1
    raise SystemExit(code)


def parse_int(value):
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc


def usb_id(text):
    try:value=int(text,0)
    except ValueError as e:raise argparse.ArgumentTypeError('Use a decimal USB ID or a hexadecimal USB ID prefixed with 0x') from e
    if not 0<=value<=65535:raise argparse.ArgumentTypeError('USB ID must be in the range 0..65535')
    return value


OFFLINE_PDTF = frozenset(("unpack", "inspect", "build", "prepare-restore",
                          "cpsencode", "cpsdecode", "encrypt", "decrypt"))
MODEL_PDTF = frozenset(("backup", "unpack", "inspect", "build", "prepare-restore",
                        "restore", "reset", "cpsencode", "cpsdecode"))


def require_usb_ids(args, parser=None):
    try:
        values = (getattr(args, "vid", None), getattr(args, "pid", None))
        if any(type(value) is not int or not 0 <= value <= 0xFFFF for value in values):
            raise ValueError("device operations require --vid and --pid (0..0xFFFF)")
        return values
    except ValueError as error:
        if parser is not None:
            parser.error(str(error))
        raise


def device_arguments(argv, prog):
    flags = ArgumentParser(prog=prog, add_help=False, allow_abbrev=False)
    add_usb_arguments(flags, required=False)
    args, rest = flags.parse_known_args(argv)
    require_usb_ids(args, flags)
    return ["--vid", hex(args.vid), "--pid", hex(args.pid), *rest]


def add_usb_arguments(parser, *, required=True, default=None):
    for flag, label in (("--vid", "VID"), ("--pid", "PID")):
        parser.add_argument(flag, type=usb_id, required=required, default=default,
                            help=f"USB {label}")


PROTOCOLS = {
    "sharp": ("G1", "G3", "G4", "G5"),
    "fujitsu": FUJITSU_PROTOCOLS,
    "sony": ("G2",),
}


def add_protocol_argument(parser, vendor=None, **kwargs):
    choices = PROTOCOLS[vendor] if vendor else FUJITSU_PROTOCOLS
    parser.add_argument('--protocol', choices=choices, type=str.upper, **kwargs)


def sharp_protocol_arguments(argv):
    flags = ArgumentParser(add_help=False, allow_abbrev=False)
    add_protocol_argument(flags, 'sharp')
    flags.add_argument('--serial-port')
    flags.add_argument('--baud', type=int)
    args, rest = flags.parse_known_args(argv)
    options = ['--protocol', args.protocol] if args.protocol else []
    if args.serial_port is not None:
        options += ['--serial-port', args.serial_port]
    if args.baud is not None:
        options += ['--baud', str(args.baud)]
    return options + rest


def add_sharp_serial_arguments(parser, *, default=None):
    parser.add_argument('--serial-port', default=default,
                        help='Sharp Maker serial port (e.g. /dev/cu.usbmodem... or COM3)')
    parser.add_argument('--baud', type=int, default=argparse.SUPPRESS,
                        help='serial baud rate (default 115200)')


def sharp_serial_options(args):
    port = getattr(args, 'serial_port', None)
    baud = getattr(args, 'baud', 115200)
    if type(baud) is not int or not 1 <= baud <= 4000000:
        raise ValueError('baud must be in 1..4000000')
    return dict(serial_port=port, baud=baud) if port is not None or baud != 115200 else {}
