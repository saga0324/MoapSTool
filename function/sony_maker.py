#!/usr/bin/env python3
from common.io import console
from common.cli import run_cli, ArgumentParser, add_protocol_argument, add_usb_arguments
import math
import sys
from protocol.makercmd.client import FSAccessError, MakerCmdClient


def main(argv=None):
    parser = ArgumentParser(
        prog='MoapSTool sony maker',
        description='Enter and verify Sony Ericsson G2 Maker mode via F0 FpCom version query.',
    )
    add_usb_arguments(parser)
    add_protocol_argument(parser, 'sony', required=True)
    parser.add_argument('--port', type=int, choices=(0,), default=0)
    parser.add_argument('--timeout', type=float, default=5)
    parser.add_argument('--maker-wait', type=float, default=120)
    parser.add_argument('-v', '--verbose', action='store_true')
    args = parser.parse_args(argv)
    if not all(math.isfinite(value) and value > 0 for value in (args.timeout, args.maker_wait)):
        parser.error('timeout and maker-wait must be positive and finite')
    client = MakerCmdClient(
        args.vid, args.pid, args.timeout, args.maker_wait, args.verbose,
        protocol=args.protocol, port=args.port, vendor='sony',
    )
    try:
        client.connect(negotiate=True)
        console(f'Sony Maker ready at {args.vid:04X}:{args.pid:04X} ({args.protocol}, port {args.port})')
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (FSAccessError, OSError, ValueError) as error:
        console(str(error), failed=True, file=sys.stderr)
        return 1
    finally:
        client.close()


if __name__ == '__main__':
    run_cli(main)
