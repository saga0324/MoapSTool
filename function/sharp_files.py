import re
from common.io import console, save_log
from protocol.shtestmode.client import local_frame, prepare_session, parse_listing

def file_path(path, *, directory=False):
    path = path.replace('/', '\\')
    if directory and re.fullmatch(r'[CDEZcdez]:', path):
        path += '\\'
    if (not re.fullmatch(r'[CDEZcdez]:\\[\x21-\x7E]*', path) or len(path) > 240
            or any(c in path[3:] for c in '*?"<>|:') or "'" in path
            or any(p in ('.', '..') for p in path[3:].split('\\'))):
        raise ValueError('requires an absolute C:/D:/E:/Z: ASCII path, at most 240 characters, without spaces, quotes, wildcards or dot components')
    path = path[:1].upper() + path[1:]
    if not directory and (len(path) == 3 or path.endswith('\\')):
        raise ValueError('requires a file path, not a drive root or trailing directory separator')
    return path


class FileSession:
    def __init__(self, client):
        self.client = client
        self.started = False
        self.synchronized = True

    def command(self, text):
        self.synchronized = False
        row = self.client.request(text, local_frame((text + '\r').encode('ascii')), stream=True)
        frames = row.get('frames', [])
        if (not row.get('stream_completed') or not frames or row.get('remaining_hex')
                or any(f.get('kind') != 'local' for f in frames)
                or any(f.get('status') != 1 for f in frames[:-1])
                or frames[-1].get('status') != 0):
            raise RuntimeError('F950 response incomplete or rejected; see capture')
        self.synchronized = True
        return row

    def ok(self, text):
        row = self.command(text)
        if row['frames'][-1].get('text', '').strip('\r\n') != 'OK':
            raise RuntimeError(text + ' failed: ' + row['frames'][-1].get('text', ''))
        return row

    def __enter__(self):
        if not prepare_session(self.client):
            raise RuntimeError('local command preflight failed')
        self.ok('F950 S')
        self.started = True
        return self

    def cd(self, path):
        self.ok('F950 ' + path[:2])
        target = path[3:].strip('\\')
        if target:
            row = self.command('F950 CD ' + target)
            if row['frames'][-1].get('text', '').upper() != (path[:3] + target + '\\').upper():
                raise RuntimeError('F950 CD did not return the requested directory')

    def __exit__(self, kind, error, traceback):
        if self.started and self.synchronized:
            try:
                self.ok('F950 O')
            except Exception as cleanup_error:
                if error is None:
                    raise
                save_log(self.client.output / 'file-session-cleanup-error.log',{'error': str(cleanup_error)})
        elif self.started:
            save_log(self.client.output / 'file-session-cleanup-error.log', {'error': 'incomplete reply; skipped F950 O'})


def list_directory(client, path):
    path = file_path(path, directory=True)
    with FileSession(client) as session:
        session.cd(path)
        row = session.command('F950 DIR')
        if row['frames'][-1].get('text') != 'OK\r\r':
            raise RuntimeError('F950 DIR failed: ' + row['frames'][-1].get('text', ''))
        listing = parse_listing(row['frames'])
        listing['requested_path'] = path
        (client.output / 'listing.txt').write_text(listing['text'].replace('\r', '\n'), encoding='utf-8')
        save_log(client.output / 'listing.log',listing)
        console(listing['text'].replace('\r', '\n').rstrip('\n'), failed=not listing['count_matches'])
        if not listing['count_matches']:
            raise RuntimeError('DIR entry count mismatch; retain raw listing for inspection')
    return True


def file_operation(client, action, source, destination=None):
    if action not in ('copy', 'delete', 'tree'):
        raise ValueError('unknown file operation')
    source = file_path(source, directory=action == 'tree')
    if action == 'copy':
        destination = file_path(destination or 'E:\\', directory=True)
        basename = source.rsplit('\\', 1)[-1]
        if source.upper() == (destination.rstrip('\\') + '\\' + basename).upper():
            raise ValueError('COPY source and destination file are identical')
    elif action == 'tree':
        destination = file_path(destination)
    elif destination is not None:
        raise ValueError('DELETE takes one file path')
    result = {'action': action, 'source': source, 'destination': destination,
              'operation_attempted': False, 'device_acknowledged': False,
              'complete': False}
    try:
        with FileSession(client) as session:
            if action == 'copy':
                session.cd(destination)
                command = 'F950 COPY ' + source + ' ' + destination[:2]
            elif action == 'delete':
                command = 'F950 DELETE ' + source
            else:
                command = 'F950 TREE ' + source + ' ' + destination
            result['command'] = command
            result['operation_attempted'] = True
            save_log(client.output / 'file-operation.log',result)
            row = session.ok(command)
            result['device_acknowledged'] = True
            result['response_text'] = ''.join(f.get('text', '') for f in row['frames'])
        result['complete'] = True
        paths = source if destination is None else f'{source} -> {destination}'
        console(f'{action.upper()} acknowledged: {paths}')
        return True
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        save_log(client.output / 'file-operation.log',result)
