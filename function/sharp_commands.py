#!/usr/bin/env python3
from common.io import console, logging_enabled
from common.cli import run_cli, ArgumentParser, add_protocol_argument, add_usb_arguments
import argparse
import math
from pathlib import Path
import re
import sys
import tempfile
import time
import usb.core
from common.cli import require_usb_ids, add_sharp_serial_arguments, sharp_serial_options
from common.progress import bar
from common.textlog import write_report
from function.sharp_maker import make_client
from function.sharp_files import file_path, list_directory, file_operation
from function.sharp_prdflag import production_flag
from function.sharp_dbgflg import dbgflg_operation
from protocol.shtestmode.client import local_frame, prepare_session

FILEMGRKEY_RECORD = '00100001'
FILEMGRKEY_OFFSETS = {'enabled': 4, 'key': 6}
FILEMGRKEY_KEYS = {'digit0': 0x30, 'digit9': 0x39, 'offhook': 0x62,
                   'power': 0x63, 'shutter': 0x81}


def filemgrkey_key_label(value, protocol='G5'):
    name = next((name for name, raw in FILEMGRKEY_KEYS.items()
                 if raw == value and (protocol != 'G3' or name in ('digit0', 'digit9'))), None)
    return f'{name} (0x{value:02X})' if name is not None else f'unknown (0x{value:02X})'


def filemgrkey_read(client, field):
    offset = FILEMGRKEY_OFFSETS[field]
    text = f'F952 3 {FILEMGRKEY_RECORD} {offset:03d} 1\r'
    row = client.request(f'filemgrkey-read-{field}', local_frame(text.encode('ascii')))
    frames = row.get('frames', [])
    if row.get('remaining_hex') or len(frames) != 1:
        raise RuntimeError(f'F952 read of File Manager {field} was incomplete')
    frame = frames[0]
    if frame.get('kind') != 'local' or frame.get('status') != 0:
        raise RuntimeError(f'F952 read of File Manager {field} failed')
    match = re.fullmatch(r'OK\s+([0-9A-Fa-f]{2})', frame.get('text', '').strip())
    if not match:
        raise RuntimeError(f'F952 read of File Manager {field} returned an unexpected value')
    return int(match.group(1), 16)


def filemgrkey_write(client, field, value):
    offset = FILEMGRKEY_OFFSETS[field]
    text = f'F952 4 {FILEMGRKEY_RECORD} {offset:03d} 1 {value:02X}\r'
    row = client.request(f'filemgrkey-write-{field}', local_frame(text.encode('ascii')))
    frames = row.get('frames', [])
    if row.get('remaining_hex') or len(frames) != 1:
        raise RuntimeError(f'F952 write of File Manager {field} was incomplete')
    frame = frames[0]
    if (frame.get('kind') != 'local' or frame.get('status') != 0
            or frame.get('text', '').strip() != 'OK'):
        raise RuntimeError(f'F952 write of File Manager {field} was not acknowledged')
    actual = filemgrkey_read(client, field)
    if actual != value:
        raise RuntimeError(f'F952 readback of File Manager {field} does not match')
    return actual


def filemgrkey_operation(client, action, key_name=None):
    if action not in ('read', 'on', 'off'):
        raise ValueError('filemgrkey action must be read, on or off')
    if key_name is not None and (action != 'on' or key_name not in FILEMGRKEY_KEYS):
        raise ValueError('--key is only valid for filemgrkey on')
    if getattr(client, 'protocol', None) == 'G3' and key_name not in (None, 'digit0', 'digit9'):
        raise ValueError('G3 filemgrkey supports --key digit0 or digit9')
    with bar(total=3 if action == 'read' else None, desc=f'FILEMGRKEY {action}', unit='step') as progress:
        if not prepare_session(client):
            raise RuntimeError('F194 did not confirm session preparation')
        progress.update(1)
        enabled = filemgrkey_read(client, 'enabled')
        progress.update(1)
        key_val = filemgrkey_read(client, 'key')
        progress.update(1)
        state = {'enabled': enabled, 'key': key_val}
        if action == 'read':
            final_enabled = state['enabled']
        else:
            write_report(Path(client.output) / 'filemgrkey-before.log', {
                'format': 'MoapSTool.sharp-filemgrkey.v1', 'record': FILEMGRKEY_RECORD,
                'protocol': getattr(client, 'protocol', 'G5'),
                'enabled': state['enabled'], 'key': state['key'],
            })
            writes = []
            if action == 'off':
                if state['enabled'] != 0:
                    writes.append(('enabled', 0))
            else:
                if key_name is not None:
                    key = FILEMGRKEY_KEYS[key_name]
                    if state['key'] != key:
                        writes.append(('key', key))
                if state['enabled'] != 1:
                    writes.append(('enabled', 1))
            progress.total = 3 + len(writes) + 2
            progress.refresh()
            for field, value in writes:
                filemgrkey_write(client, field, value)
                progress.update(1)
            final_enabled = filemgrkey_read(client, 'enabled')
            progress.update(1)
            final_key = filemgrkey_read(client, 'key')
            progress.update(1)
            final = {'enabled': final_enabled, 'key': final_key}
    if action == 'read':
        state_text = 'Enabled FILEMGRKEY' if final_enabled == 1 else 'Disabled FILEMGRKEY'
        console(f'{state_text}; key: {filemgrkey_key_label(state["key"], getattr(client, "protocol", "G5"))}')
        return True
    if final['enabled'] != (0 if action == 'off' else 1):
        raise RuntimeError('File Manager enable flag readback does not match')
    if final['key'] != (FILEMGRKEY_KEYS[key_name] if key_name is not None else state['key']):
        raise RuntimeError('File Manager key readback does not match')
    state_text = 'Enabled FILEMGRKEY' if final['enabled'] == 1 else 'Disabled FILEMGRKEY'
    console(f'{state_text}; key: {filemgrkey_key_label(final["key"], getattr(client, "protocol", "G5"))}')
    return True

def main(argv=None, *, fs_only=False):
    common = ArgumentParser(add_help=False)
    suppress = argparse.SUPPRESS
    add_usb_arguments(common, required=False, default=suppress)
    add_protocol_argument(common, 'sharp', default=suppress)
    common.add_argument('--output', type=Path, default=suppress)
    common.add_argument('--timeout', type=float, default=suppress)
    add_sharp_serial_arguments(common, default=suppress)
    if fs_only:
        p = ArgumentParser(prog='MoapSTool sharp fs',
                           description='Sharp F950 file operations in existing Maker mode.', parents=[common])
    else:
        p = ArgumentParser(description='Sharp Maker mode operations.', parents=[common])
    p._defaults.update(vid=None, pid=None, protocol=None, output=None, timeout=4)
    actions = p.add_subparsers(dest='action', required=True)
    def command(*args, **kwargs):
        return actions.add_parser(*args, parents=[common], **kwargs)
    if not fs_only:
        flag = command('prdflag', help='')
        flag.add_argument('state', nargs='?', choices=('read', 'on', 'off'), default='read')
        flag.add_argument('--yes', action='store_true', help='confirm writing the production flag')
        manager = command('filemgrkey', help='File Manager activation key (G3/G4/G5).',
                          description='Read or change File Manager activation settings through F952. '
                                      'G3 supports --key digit0 or digit9.')
        manager_actions = manager.add_subparsers(dest='manager_action', required=True)
        manager_actions.add_parser('read', help='')
        enable = manager_actions.add_parser('on', help='')
        enable.add_argument('--key', choices=tuple(FILEMGRKEY_KEYS), help='set the start key before enabling')
        enable.add_argument('--yes', action='store_true', required=True,
                            help='confirm writing File Manager settings')
        disable = manager_actions.add_parser('off', help='')
        disable.add_argument('--yes', action='store_true', required=True,
                             help='confirm writing File Manager settings')
        debug = command('dbgflg', help='G4 NOR debug flag',
                        description='Read or toggle NOR DBGFLG at offset 0x033F through F011/F012. '
                                    'Requires --protocol G4; G5 is not supported.')
        debug_actions = debug.add_subparsers(dest='debug_action', required=True)
        debug_actions.add_parser('read', help='read NOR offset 0x33F')
        for action in ('on', 'off'):
            change = debug_actions.add_parser(action)
            change.add_argument('--yes', action='store_true', required=True,
                                help='confirm NOR settings write')
    ls = command('ls', help='')
    ls.add_argument('path', nargs='?', default='D:\\', help='absolute C:/D:/E:/Z: directory, no spaces')
    cp = command('copy', help='')
    cp.add_argument('source', help='absolute handset file path')
    cp.add_argument('destination', nargs='?', default='E:\\', help='existing handset destination DIRECTORY (default E:\\)')
    rm = command('delete', help='')
    rm.add_argument('path', help='absolute handset file path, no wildcards')
    tree = command('tree', help='')
    tree.add_argument('source', help='absolute handset source directory')
    tree.add_argument('destination', help='absolute handset output file, may be overwritten')
    for command_parser in (cp, rm, tree):
        command_parser.add_argument('--yes', required=True, action='store_true', help='confirm handset file changes')
    a = p.parse_args(argv)
    require_usb_ids(a, p)
    if a.protocol is None:
        p.error('Sharp commands require --protocol G1|G3|G4|G5')
    if not math.isfinite(a.timeout) or a.timeout <= 0:
        p.error('timeout must be positive')
    if a.action == 'prdflag' and a.state != 'read' and not a.yes:
        p.error('F000 on/off writes the production flag and requires --yes')
    if a.action == 'dbgflg' and a.protocol != 'G4':
        p.error('Sharp dbgflg uses the G4 F011/F012 NOR path; G1, G3 and G5 are not supported')
    if a.protocol == 'G1' and a.action != 'prdflag':
        p.error('This operation is not supported on G1')
    if (a.protocol == 'G3' and a.action == 'filemgrkey'
            and getattr(a, 'key', None) not in (None, 'digit0', 'digit9')):
        p.error('G3 filemgrkey supports --key digit0 or digit9')
    if a.protocol in ('G3', 'G4') and a.action not in ('ls', 'prdflag', 'filemgrkey', 'dbgflg'):
        p.error(f'This operation is not supported on {a.protocol}')
    file_actions = ('ls', 'copy', 'delete', 'tree')
    if a.action in file_actions:
        try:
            if a.action in ('ls', 'delete'):
                a.path = file_path(a.path, directory=a.action == 'ls')
            else:
                a.source = file_path(a.source, directory=a.action == 'tree')
                a.destination = file_path(a.destination, directory=a.action == 'copy')
                if a.action == 'copy' and a.source.upper() == (
                        a.destination.rstrip('\\') + '\\' + a.source.rsplit('\\', 1)[-1]).upper():
                    raise ValueError('COPY source and destination file are identical')
        except ValueError as error:
            p.error(str(error))
    needs_backup = (
        (a.action == 'filemgrkey' and a.manager_action != 'read')
        or (a.action == 'dbgflg' and a.debug_action != 'read')
    )
    explicit_output = a.output is not None
    keep_capture = explicit_output or logging_enabled() or needs_backup
    temporary = None
    if not explicit_output:
        if keep_capture:
            a.output = Path('captures') / ('shtest-' + str(time.time_ns()))
        else:
            temporary = tempfile.TemporaryDirectory(prefix='moapstool-sharp-')
            a.output = Path(temporary.name) / 'session'
    client = None
    try:
        try:
            serial_options = sharp_serial_options(a)
            client = make_client(a.output, a.timeout, vid=a.vid, pid=a.pid, protocol=a.protocol,
                                 quiet=True, **serial_options)
            try:
                if a.action == 'prdflag':
                    success = production_flag(client, a.state)
                elif a.action == 'filemgrkey':
                    success = filemgrkey_operation(client, a.manager_action, getattr(a, 'key', None))
                elif a.action == 'dbgflg':
                    success = dbgflg_operation(client, a.debug_action)
                elif a.action == 'ls':
                    success = list_directory(client, a.path)
                else:
                    success = file_operation(client, a.action, a.path if a.action == 'delete' else a.source,
                                             None if a.action == 'delete' else a.destination)
            finally:
                client.close()
        except KeyboardInterrupt:
            console('Interrupted.', failed=True, file=sys.stderr)
            return 130
        except (RuntimeError, ValueError, OSError, usb.core.USBError) as error:
            console(error, failed=True, file=sys.stderr)
            if client is not None and keep_capture:
                console('Capture: ' + str(a.output.resolve()), failed=True, file=sys.stderr)
            return 1
        if a.action != 'filemgrkey' and (explicit_output or logging_enabled()):
            console('Capture: ' + str(a.output.resolve()))
        return 0 if success else 1
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == '__main__':
    run_cli(main)
