#!/usr/bin/env python3
from common.cli import run_cli, ArgumentParser, add_protocol_argument, add_usb_arguments
from common.io import console, logging_enabled, configure_logging

from common.io import read_metadata, metadata_exists
from common.cli import OFFLINE_PDTF, MODEL_PDTF, require_usb_ids
import argparse
import math
from pathlib import Path
import sys
import time
from crypto.misty1 import FormatError
from crypto.models import DEFAULT_ID, device_name
import function.sharp_g3_archive as g3_archive
import function.sony_g2_archive as sony_g2_archive
import function.symbian_archive as archive
import crypto.sharp_g3_cp as g3_crypto
import crypto.sony_g2_cp as sony_g2_crypto
import crypto.symbian_cp as crypto


def _is_sharp_pdtp(args):
    return args.vendor == 'sharp' and getattr(args, 'protocol', None) in ('G1', 'G3')


def _is_sony_g2(args):
    return args.vendor == 'sony' and getattr(args, 'protocol', None) == 'G2'


def _cp_table(args):
    if args.vendor == 'fujitsu' and getattr(args, 'protocol', None) in ('G1', 'G2'):
        return crypto.SYMBIAN_G2_IDENTITY
    return crypto.IDENTITY


def parser_for_tool(vendor=None):
    flags = ArgumentParser(add_help=False)
    suppress = argparse.SUPPRESS
    flags.add_argument('--device', '--model', dest='device', default=suppress,
                       help='CP model; required for backup/archive/CP operations')
    add_usb_arguments(flags, required=False, default=suppress)
    if vendor == 'fujitsu':
        add_protocol_argument(flags, 'fujitsu', default=suppress,
                              help='Fujitsu protocol (G1/G2/G3/G4/G5)')
    elif vendor == 'sharp':
        flags.add_argument('--protocol', choices=('G1', 'G3', 'G4', 'G5'), type=str.upper,
                           default=suppress, help='Sharp platform (G1/G3/G4/G5)')
    elif vendor == 'sony':
        flags.add_argument('--protocol', choices=('G2',), type=str.upper,
                           default=suppress, help='Sony Ericsson platform (G2)')
    else:
        add_protocol_argument(flags, None, default=suppress,
                              help='Platform protocol (G1/G2/G3/G4/G5)')
    flags.add_argument('--interface',type=int,default=suppress)
    flags.add_argument('--timeout',type=int,default=suppress)
    flags.add_argument('--response-timeout',type=float,default=suppress)
    flags.add_argument('--transfer-timeout',type=float,default=suppress)
    flags.add_argument('--entry-wait',type=float,default=suppress)
    flags.add_argument('--in-pdtf',action='store_true',default=suppress,help='Handset is already in PDTF; skip entry from normal mode')
    flags.add_argument('-v','--verbose',action='store_true',default=suppress)
    flags.add_argument('-savelog','--savelog',action='store_true',default=suppress)
    parser = ArgumentParser(description='Sharp / Fujitsu / Sony Symbian PDTF: plaintext backup, CP encoding/decoding and restore.',parents=[flags])
    parser._defaults.update(device=None,vid=None,pid=None,interface=0,
                            timeout=3000,response_timeout=60,transfer_timeout=7200,entry_wait=90,
                            in_pdtf=False,verbose=False,savelog=False,
                            protocol=None,vendor=vendor)
    sub = parser.add_subparsers(dest='command',required=True)
    def command(name):
        return sub.add_parser(name,help='',parents=[flags])
    def output(p,required=True):
        p.add_argument('--output',required=required)
    command('devices')
    p = command('finish');output(p,False)
    p = command('backup');p.add_argument('--id',default=None)
    p.add_argument('--select',action='append',default=[],help='Inline backup path or folder (trailing backslash recurses, repeatable)')
    p.add_argument('--select-list',type=Path,default=None,help='UTF-8 file with one backup selector path per line')
    p.add_argument('--selector-file',default=None,help='Handset-side Shift-JIS selector list path for C6 86 01')
    output(p)
    p = command('unpack');p.add_argument('capture');p.add_argument('--id');output(p)
    p = command('inspect');p.add_argument('backup')
    p = command('build');p.add_argument('backup');output(p)
    p = command('prepare-restore');p.add_argument('backup');output(p)
    p = command('restore')
    p.add_argument('source');p.add_argument('--yes',dest='apply',action='store_true',required=True,help='Confirm writing to the device');output(p,False)
    p = command('reset')
    p.add_argument('--yes',dest='apply',action='store_true',required=True,
                   help='Confirm deleting user data')
    p.add_argument('--id',default=DEFAULT_ID,help='PDTF transfer ID')
    if vendor != 'fujitsu':
        from common.cli import usb_id
        p.add_argument('--normal-pid',type=usb_id,help='Sharp PID after reboot (defaults to --pid)')
    else:
        p.set_defaults(normal_pid=None)
    p.add_argument('--reboot-timeout',type=float,default=120,help='seconds to wait for reboot (1..600)')
    output(p,False)
    for name in ('cpsdecode','cpsencode'):
        p = command(name)
        p.add_argument('input');p.add_argument('--id',default=DEFAULT_ID);output(p)
    return parser


def summary(m):
    console(f"Model: {m['device']}; plaintext native records: {len(m['records']):,}")
    if m.get('summary'):
        s = m['summary']
        line = f"Files and directories: {s['files_and_directories']:,}; file content: {s['content_bytes']:,} bytes"
        if 'pa_int_items' in s or 'pa_buf_items' in s:
            line += f"; PA properties: {s.get('pa_int_items', 0):,} int, {s.get('pa_buf_items', 0):,} buf"
        console(line)


def main(argv=None, *, vendor=None):
    parser = parser_for_tool(vendor)
    args = parser.parse_args(argv);args.savelog = getattr(args,'savelog',False) or logging_enabled();configure_logging(args.savelog)
    if args.command in MODEL_PDTF and args.device is None:
        parser.error('--device/--model is required')
    if args.command not in OFFLINE_PDTF and args.command != 'devices':
        if args.vendor == 'fujitsu' and args.protocol is None:
            parser.error('Fujitsu PDTF requires --protocol G1|G2|G3|G4|G5')
        if args.vendor == 'sharp' and args.protocol is None:
            parser.error('Sharp PDTF requires --protocol G1|G3|G4|G5')
        if args.vendor == 'sony' and args.protocol is None:
            parser.error('Sony PDTF requires --protocol G2')
    if not 1 <= args.timeout <= 60000 or args.response_timeout <= 0 or args.transfer_timeout <= 0 or not 10 <= args.entry_wait <= 300:
        parser.error('Timeout parameters are out of range')
    if args.command == 'reset' and (not math.isfinite(args.reboot_timeout) or not 1 <= args.reboot_timeout <= 600
            or not math.isfinite(args.response_timeout) or not math.isfinite(args.transfer_timeout)):
        parser.error('reset timeouts must be finite; --reboot-timeout must be in 1..600 seconds')
    if args.command == 'backup' and getattr(args, 'selector_file', None) and (getattr(args, 'select', None) or getattr(args, 'select_list', None)):
        parser.error('--selector-file cannot be combined with --select or --select-list')
    if (args.command == 'backup' and (_is_sharp_pdtp(args) or _is_sony_g2(args))
            and (getattr(args, 'select', None) or getattr(args, 'select_list', None)
                 or getattr(args, 'selector_file', None))):
        label = f'Sony {args.protocol} PDTF' if _is_sony_g2(args) else f'Sharp {args.protocol} PDTP'
        parser.error(f'{label} transfers the full handset manifest automatically; '
                     '--select/--select-list/--selector-file are not supported')
    if args.command not in OFFLINE_PDTF:
        require_usb_ids(args, parser)
    try:
        if args.device is not None:
            device_name(args.device)
        if args.command == 'devices':
            from protocol.mcpc.usb import backend
            core, util, library = backend()
            devices = list(core.find(find_all=True, backend=library,
                                     idVendor=args.vid, idProduct=args.pid) or [])
            console(f"{len(devices)} matching device(s)")
            for index, device in enumerate(devices):
                console(f"  {index}: {device.idVendor:04X}:{device.idProduct:04X}")
                util.dispose_resources(device)
            return 0
        if args.command == 'finish':
            from protocol.pdtf.symbian import finish_existing
            output = args.output or (('logs/symbian-finish-' + str(time.time_ns())) if args.savelog else None)
            result = finish_existing(args, output)
            if not result['finalize_reply_seen']:
                raise FormatError('PDTF exit reply was not confirmed')
            console('PDTF exit acknowledged. Wait for reboot.')
        elif args.command == 'reset':
            from protocol.pdtf.symbian import reset_device
            result = reset_device(args,args.output,apply=args.apply)
            console('Reset acknowledged. Reboot and normal USB verified.')
            console('Session: '+result['output'])
        elif args.command == 'unpack':
            capture_protocol = read_metadata(Path(args.capture) / 'capture.json').get('protocol')
            use_sony = capture_protocol == sony_g2_archive.PROTOCOL or _is_sony_g2(args)
            use_g3 = capture_protocol == g3_archive.PROTOCOL or _is_sharp_pdtp(args)
            if use_sony:
                m = sony_g2_archive.unpack_capture(args.capture, args.output, args.id, args.device)
            elif use_g3:
                m = g3_archive.unpack_capture(args.capture, args.output, args.id, args.device)
            else:
                m = archive.unpack_capture(args.capture, args.output, args.id, args.device, table=_cp_table(args))
            summary(m)
            console('Plaintext backup saved: '+args.output)
        elif args.command == 'backup':
            from protocol.pdtf.symbian import backup_capture
            capture = Path(str(args.output)+'.capture')
            backup_capture(args,capture)
            if _is_sony_g2(args):
                manifest = sony_g2_archive.unpack_capture(capture,args.output,args.id,args.device)
            elif _is_sharp_pdtp(args):
                manifest = g3_archive.unpack_capture(capture,args.output,args.id,args.device)
            else:
                manifest = archive.unpack_capture(capture,args.output,args.id,args.device,table=_cp_table(args))
            summary(manifest)
            if (manifest.get('summary',{}).get('files_and_directories') == 0
                    and manifest.get('summary',{}).get('pa_int_items', 0) == 0
                    and manifest.get('summary',{}).get('pa_buf_items', 0) == 0):
                console('PDTF returned no files. File backup incomplete.', failed=True, file=sys.stderr)
            console('Plaintext backup saved: '+args.output)
        elif args.command == 'inspect':
            backup_protocol = read_metadata(Path(args.backup) / 'backup.json').get('protocol')
            if backup_protocol == sony_g2_archive.PROTOCOL or _is_sony_g2(args):
                summary(sony_g2_archive.load_backup(args.backup, args.device))
            elif backup_protocol == g3_archive.PROTOCOL or _is_sharp_pdtp(args):
                summary(g3_archive.load_backup(args.backup, args.device))
            else:
                summary(archive.load_backup(args.backup, args.device))
            console('Backup validation passed')
        elif args.command == 'build':
            backup_protocol = read_metadata(Path(args.backup) / 'backup.json').get('protocol')
            if backup_protocol == sony_g2_archive.PROTOCOL or _is_sony_g2(args):
                m = sony_g2_archive.build_backup(args.backup, args.output, args.device)
            elif backup_protocol == g3_archive.PROTOCOL or _is_sharp_pdtp(args):
                m = g3_archive.build_backup(args.backup, args.output, args.device)
            else:
                from function.symbian_rebuild import build_backup
                m = build_backup(args.backup, args.output, args.device)
            summary(m)
            changes = m['changes']
            if changes and all(isinstance(c, dict) and 'action' in c for c in changes):
                added = sum(1 for c in changes if c['action'] == 'added')
                modified = sum(1 for c in changes if c['action'] == 'modified')
                deleted = sum(1 for c in changes if c['action'] == 'deleted')
                console(
                    f"Rebuilt backup saved: {args.output}; "
                    f"{len(changes):,} changes ({added:,} added, {modified:,} modified, {deleted:,} deleted)"
                )
            else:
                console(f"Rebuilt backup saved: {args.output}; {len(changes):,} files changed")
        elif args.command == 'prepare-restore':
            backup_protocol = read_metadata(Path(args.backup) / 'backup.json').get('protocol')
            if backup_protocol == sony_g2_archive.PROTOCOL or _is_sony_g2(args):
                plan = sony_g2_archive.prepare_restore(args.backup, args.output, device=args.device)
            elif backup_protocol == g3_archive.PROTOCOL or _is_sharp_pdtp(args):
                plan = g3_archive.prepare_restore(args.backup, args.output, device=args.device)
            else:
                plan = archive.prepare_restore(args.backup, args.output, device=args.device, table=_cp_table(args))
            console(f"Restore plan saved: {args.output}; {len(plan['records']):,} CPs, {plan['bytes']:,} bytes; ID: {plan['pdtf_id']}")
        elif args.command == 'restore':
            root = Path(args.source)
            if metadata_exists(root/'backup.json'):
                backup_protocol = read_metadata(root / 'backup.json').get('protocol')
                is_sony_backup = backup_protocol == sony_g2_archive.PROTOCOL
                is_g3_backup = backup_protocol == g3_archive.PROTOCOL
                if is_sony_backup != _is_sony_g2(args) or is_g3_backup != _is_sharp_pdtp(args):
                    raise FormatError(
                        f'Backup protocol ({backup_protocol}) does not match selected protocol ({args.vendor} {args.protocol})'
                    )
                mod = sony_g2_archive if is_sony_backup else (g3_archive if is_g3_backup else archive)
                m = mod.load_backup(root, args.device)
                if not args.apply:
                    raise FormatError('restore requires --yes')
                default_log = ('logs/sony-g2-restore' if is_sony_backup
                               else ('logs/sharp-pdtp-restore' if is_g3_backup else 'logs/sharp-symbian-restore'))
                destination = Path(args.output or default_log)
                plan_root = destination/'plan'
                if is_sony_backup:
                    sony_g2_archive.prepare_restore(root, plan_root, device=args.device)
                elif is_g3_backup:
                    g3_archive.prepare_restore(root, plan_root, device=args.device)
                else:
                    archive.prepare_restore(root, plan_root, device=args.device, table=_cp_table(args))
                from protocol.pdtf.symbian import upload
                result = upload(args, plan_root, destination, True, prepared_here=True)
            else:
                from protocol.pdtf.symbian import upload
                result = upload(args,root,args.output,args.apply)
            if result.get('put_complete'):
                console('Restore transfer acknowledged')
            else:
                console('Restore incomplete', failed=True, file=sys.stderr)
        else:
            model = args.device
            data = Path(args.input).read_bytes()
            if _is_sony_g2(args) or args.vendor == 'sony':
                out = sony_g2_crypto.cps_decode(data,args.id,model) if args.command == 'cpsdecode' else sony_g2_crypto.cps_encode(data,args.id,model)
            elif _is_sharp_pdtp(args):
                out = g3_crypto.cps_decode(data,args.id,model) if args.command == 'cpsdecode' else g3_crypto.cps_encode(data,args.id,model)
            else:
                table = _cp_table(args)
                out = crypto.cps_decode(data,args.id,model,table=table) if args.command == 'cpsdecode' else crypto.cps_encode(data,args.id,model,table=table)
            path = Path(args.output);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(out)
            console(f'Saved {len(out):,} bytes: {path}')
        return 0
    except KeyboardInterrupt:
        console('Interrupted.', failed=True, file=sys.stderr)
        return 130
    except (ValueError,OSError,TimeoutError,KeyError) as exc:
        if args.verbose:
            raise
        console(str(exc), failed=True, file=sys.stderr)
        return 1


if __name__ == '__main__':
    run_cli(main)
