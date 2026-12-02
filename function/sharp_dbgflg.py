from pathlib import Path
import re

from common.io import console, save_log
from common.textlog import write_report
from protocol.shtestmode.client import local_frame, prepare_session

DBGFLG_OFFSET = 0x033F


def nor_reply(client, text, name):
    if client.protocol != 'G4':
        raise ValueError(f'Sharp NOR dbgflg is not supported on {client.protocol}')
    row = client.request(name, local_frame(text.encode('ascii')))
    frames = row.get('frames', [])
    if (row.get('remaining_hex') or len(frames) != 1
            or frames[0].get('kind') != 'local' or frames[0].get('status') != 0):
        raise RuntimeError('NOR dbgflg response was rejected or incomplete')
    return frames[0].get('text', '').strip('\r\n')


def dbgflg_read(client):
    text = nor_reply(client, f'F011 3 {DBGFLG_OFFSET:08X}\r', 'dbgflg/read')
    if not re.fullmatch(r'[0-9A-Fa-f]{2}', text):
        raise RuntimeError('NOR dbgflg returned an unexpected value: ' + repr(text))
    return int(text, 16)


def dbgflg_operation(client, action):
    if client.protocol != 'G4':
        raise ValueError(f'Sharp NOR dbgflg is not supported on {client.protocol}')
    if action not in ('read', 'on', 'off'):
        raise ValueError('dbgflg action must be read, on or off')
    result = {'protocol': 'G4', 'source': 7, 'offset': DBGFLG_OFFSET,
              'action': action, 'complete': False, 'write_attempted': False,
              'readback_verified': False}
    path = Path(client.output) / 'dbgflg.log'
    try:
        if not prepare_session(client):
            raise RuntimeError('F194 did not confirm session preparation')
        before = dbgflg_read(client)
        result['before'] = before
        after = before
        if action != 'read':
            target = 2 if action == 'on' else 0
            result['target'] = target
            if before != target:
                write_report(Path(client.output) / 'dbgflg-before.log', {
                    'format': 'MoapSTool.sharp-nor-dbgflg.v1',
                    'vid': client.vid, 'pid': client.pid, 'protocol': 'G4',
                    'source': 7, 'offset': DBGFLG_OFFSET, 'original_value': before,
                })
                result['write_attempted'] = True
                save_log(path, result)
                reply = nor_reply(client, f'F012 3 {DBGFLG_OFFSET:08X} {target:02X}\r',
                                  'dbgflg/set-' + action)
                if reply != 'OK':
                    raise RuntimeError('NOR dbgflg write was not acknowledged: ' + repr(reply))
                result['write_reply_verified'] = True
                after = dbgflg_read(client)
                result['readback'] = after
                if after != target:
                    raise RuntimeError('NOR dbgflg readback does not match requested value')
                result['readback_verified'] = True
            else:
                result['write_skipped_already_matches'] = True
        result['complete'] = True
        state = 'Enabled DBGFLG' if after == 2 else 'Disabled DBGFLG'
        console(f'{state}')
        return True
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        save_log(path, result)
