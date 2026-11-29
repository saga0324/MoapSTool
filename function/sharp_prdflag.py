from common.io import console, save_log
from protocol.shtestmode.client import local_frame, prepare_session

def prdflag_request(client, parameter, name):
    if parameter not in ('0', '*', '#'):
        raise ValueError('F000 parameter must be 0, * or #')
    row = client.request(name, local_frame(('F000 ' + parameter + '\r').encode('ascii')), stream=True)
    frames = row.get('frames', [])
    if (not row.get('stream_completed') or row.get('remaining_hex') or len(frames) != 1
            or frames[0].get('kind') != 'local' or frames[0].get('status') != 0):
        raise RuntimeError('F000 missing, rejected or incomplete local response')
    text = frames[0].get('text', '').strip('\r\n')
    if text not in ('ON', 'OFF'):
        raise RuntimeError('F000 returned unexpected text: ' + repr(text))
    return text == 'ON'


def production_flag(client, action):
    if action not in ('read', 'on', 'off'):
        raise ValueError('F000 action must be read, on or off')
    result = {'command': 'F000', 'field': '0x1000', 'action': action,
              'complete': False, 'write_attempted': False, 'write_reply_verified': False,
              'readback_verified': False}
    path = client.output / 'prdflag.log'
    try:
        if not prepare_session(client):
            raise RuntimeError('F194 did not confirm session preparation')
        before = prdflag_request(client, '0', 'F000/read-before')
        result['before'] = 'ON' if before else 'OFF'
        message = 'PRDFLAG: ' + result['before']
        if action != 'read':
            target = action == 'on'
            result['target'] = 'ON' if target else 'OFF'
            if before == target:
                result['write_skipped_already_matches'] = True
                message += ' (already set)'
            else:
                result['write_attempted'] = True
                result['write_parameter'] = '*' if target else '#'
                save_log(path,result)
                reply = prdflag_request(client, result['write_parameter'], 'F000/set-' + action)
                if reply != target:
                    raise RuntimeError('F000 write response does not match requested state')
                result['write_reply_verified'] = True
                after = prdflag_request(client, '0', 'F000/readback')
                result['readback'] = 'ON' if after else 'OFF'
                if after != target:
                    raise RuntimeError('F000 immediate readback does not match requested state')
                result['readback_verified'] = True
                message += ' -> ' + result['readback'] + ' (verified)'
        result['complete'] = True
        console(message)
        return True
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        save_log(path,result)
