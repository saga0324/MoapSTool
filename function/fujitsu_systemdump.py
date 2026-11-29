from collections import deque
import errno
import hashlib
import io
import os
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

from common.cli import require_usb_ids
from protocol.makercmd.profiles import PROTOCOLS
from common.io import console, read_metadata, write_metadata, read_record, write_record
from common.textlog import write_report
from protocol.makercmd.errors import FSAccessError, RemoteError, ProtocolError, TransportError

FORMAT = 'MoapSTool.fujitsu-systemdump.v2'
REMOTE_ROOT = 'Z:\\'


def file_digest(path):
    hasher = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while chunk := stream.read(1024*1024):
            size += len(chunk)
            hasher.update(chunk)
    return size, hasher.hexdigest()


def child_path(parent, entry):
    if not isinstance(entry, str) or not entry or '\0' in entry:
        raise ValueError('invalid directory entry')
    text = entry.replace('/', '\\')
    directory = text.endswith('\\')
    text = text.rstrip('\\')
    if text in ('.', '..'):
        return None
    if ':' in text:
        if not text.casefold().startswith(parent.casefold()):
            raise ValueError('directory entry is outside its parent')
        text = text[len(parent):]
    if not text or text in ('.', '..') or any(c in text for c in ('\\', ':')):
        raise ValueError('directory entry is not an immediate child')
    return parent+text, directory


def local_component(name):
    result = ''.join('%%%02X'%ord(c) if c in '%<>:"|?*' or ord(c)<32 else c for c in name)
    while result.endswith(('.', ' ')):
        result = result[:-1]+'%%%02X'%ord(result[-1])
    stem = name.split('.', 1)[0].upper()
    if stem in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]}:
        result = '%%%02X'%ord(result[0])+result[1:]
    if len(result.encode('utf-8')) > 220:
        short = result.encode('utf-8')[:180].decode('utf-8', 'ignore')
        result = short+'~'+hashlib.sha256(name.encode('utf-8')).hexdigest()[:24]
    return result


class SystemDump:
    def __init__(self, output, *, vid, pid, protocol, port=0, resume=False):
        require_usb_ids(SimpleNamespace(vid=vid,pid=pid))
        if protocol not in PROTOCOLS:
            raise ValueError('Fujitsu --protocol is required')
        self.root = Path(output).expanduser().absolute()
        self.identity = dict(vid=vid,pid=pid,protocol=protocol,port=port)
        if self.root.is_symlink():
            raise ValueError('systemdump output must not be a symlink')
        if resume:
            metadata = read_metadata(self.metadata_path('manifest.json'))
            recorded = metadata.get('identity') if isinstance(metadata,dict) else None
            if (not isinstance(metadata,dict) or not isinstance(recorded,dict)
                    or metadata.get('format') != FORMAT
                    or {key:recorded.get(key) for key in self.identity} != self.identity
                    or metadata.get('remote_root') != REMOTE_ROOT):
                raise ValueError('systemdump identity or format does not match; specify the same VID/PID, protocol and port')
        else:
            self.root.mkdir(parents=True,exist_ok=False)
        self.index_path = self.root/'.systemdump/files.index'
        self.index = {}
        self.local_owners = {}
        if resume:
            self._read_index()
        self.state = dict(format=FORMAT,identity=self.identity,remote_root=REMOTE_ROOT,
                          complete=False,phase='pending',entries={})
        self.errors = []
        self.finished = False
        self.since_checkpoint = 0
        self.checkpoint()

    def safe_path(self, relative):
        if relative == '.':
            if self.root.is_symlink():
                raise ValueError('symlink at dump output root')
            return self.root
        parts = PurePosixPath(relative)
        if parts.is_absolute() or not parts.parts or any(p in ('.','..') or '\\' in p or ':' in p for p in parts.parts):
            raise ValueError('unsafe local dump path')
        path = self.root
        for part in parts.parts:
            path = path/part
            if path.is_symlink():
                raise ValueError('symlink in local dump path: '+relative)
        if not path.resolve().is_relative_to(self.root.resolve()):
            raise ValueError('local dump path escapes output')
        return path

    def metadata_path(self, relative):
        return self.safe_path('.systemdump/'+relative)

    def _read_index(self):
        path = self.metadata_path('files.index')
        if not path.exists():
            return
        with path.open('rb') as stream:
            valid_end = 0
            while raw := stream.readline(1024*1024+1):
                if len(raw)>1024*1024:
                    raise ValueError('oversized systemdump index record')
                if not raw.endswith(b'\n'):
                    break
                row = read_record(io.BytesIO(raw))
                if (not isinstance(row.get('remote'),str) or not row['remote'].upper().startswith('Z:\\')
                        or not isinstance(row.get('local'),str) or row['local'] in ('','.')
                        or not PurePosixPath(row['local']).parts
                        or PurePosixPath(row['local']).parts[0].casefold()=='.systemdump'
                        or type(row.get('bytes')) is not int or row['bytes']<0
                        or not isinstance(row.get('sha256'),str) or len(row['sha256'])!=64):
                    raise ValueError('invalid systemdump index record')
                self.safe_path(row['local'])
                self.index[row['remote'].casefold()] = row
                valid_end = stream.tell()
        if path.stat().st_size != valid_end:
            with path.open('r+b') as stream:
                stream.truncate(valid_end)

    def checkpoint(self):
        for relative in ('manifest.json.tmp','errors.log.tmp','result.log.tmp'):
            self.metadata_path(relative)
        write_metadata(self.metadata_path('manifest.json'),self.state)
        write_report(self.metadata_path('errors.log'),{'errors':self.errors})
        write_report(self.metadata_path('result.log'),{k:v for k,v in self.state.items() if k!='entries'})
        self.since_checkpoint = 0

    def record_error(self, remote, operation, error, *, display=True):
        self.errors.append(dict(path=remote,operation=operation,error=f'{type(error).__name__}: {error}'))
        if display:
            console(f'{operation} {remote}: {error}', failed=True, file=sys.stderr, flush=True)

    def entry(self, remote, directory=False):
        key = remote.casefold()
        relative = remote[3:]
        parts = [local_component(p) for p in relative.split('\\')] if relative else []
        if parts and parts[0].casefold()=='.systemdump':
            parts[0]='%2E'+parts[0][1:]
        local = '/'.join(parts) if parts else '.'
        owner = self.local_owners.setdefault(local.casefold(),key)
        if owner != key:
            raise ValueError('local filename collision: '+local)
        if key not in self.state['entries']:
            self.state['entries'][key] = dict(remote=remote,local=local,kind='directory' if directory else 'unknown',status='pending')
        return self.state['entries'][key]

    def list_children(self, client, entry, queue, listing=None):
        remote = entry['remote'].rstrip('\\')+'\\'
        if listing is None:
            listing = client.list_directory(remote)
        self.safe_path(entry['local']).mkdir(parents=True,exist_ok=True)
        entry.update(kind='directory',status='complete')
        for name in listing:
            try:
                child = child_path(remote,name)
                if child is None:
                    continue
                path, directory = child
                key = path.casefold()
                if key not in self.state['entries']:
                    queue.append(self.entry(path,directory))
            except ValueError as error:
                self.record_error(remote+str(name),'path',error)
        self.checkpoint()

    def download(self, client, entry, info):
        remote = entry['remote']
        entry['kind'] = 'file'
        expected_size = info.get('size') if info else None
        target = self.safe_path(entry['local'])
        previous = self.index.get(remote.casefold())
        signature = {name: info.get(name) if info else None for name in ('size','attributes_raw','timestamp_raw')}
        if previous and previous['local']==entry['local'] and target.is_file():
            if all(previous.get('remote_'+k)==v for k,v in signature.items()):
                if file_digest(target)==(previous['bytes'],previous['sha256']):
                    entry.update(status='complete',bytes=previous['bytes'],skipped=True)
                    return
        token = hashlib.sha256(remote.casefold().encode('utf-8')).hexdigest()
        stage = self.metadata_path('partial/'+token+'/payload')
        for suffix in ('','.part','.part.json'):
            self.metadata_path('partial/'+token+'/payload'+suffix)
        if stage.exists():
            stage.unlink()
        if getattr(client, 'verbose', False):
            console(f'Pulling {remote}', file=sys.stderr, flush=True)
        client.pull_progress_desc = f'Pull {remote}'
        client.pull(remote,stage,True,False)
        if not stage.is_file():
            raise OSError('pull returned without a completed local file')
        size, digest = file_digest(stage)
        if expected_size is not None and size != expected_size:
            raise ValueError(f'file size mismatch: received {size}, expected {expected_size}')
        target.parent.mkdir(parents=True,exist_ok=True)
        stage.replace(target)
        row = dict(remote=remote,local=entry['local'],bytes=size,sha256=digest,
                   **{'remote_'+k:v for k,v in signature.items()})
        with self.metadata_path('files.index').open('ab') as index:
            write_record(index,row)
            index.flush()
            os.fsync(index.fileno())
        self.index[remote.casefold()] = row
        entry.update(status='complete',bytes=size,skipped=False)

    def process(self, client, entry, queue):
        if entry['kind']=='directory':
            self.list_children(client,entry,queue)
            return
        info = None
        try:
            info = client.list_file(entry['remote'])
        except (ProtocolError,TransportError):
            raise
        except FSAccessError:
            try:
                listing = client.list_directory(entry['remote'])
            except (ProtocolError,TransportError):
                raise
            except FSAccessError:
                pass
            else:
                self.list_children(client,entry,queue,listing)
                return
        if info and info.get('attributes_raw',0)&0x10:
            self.list_children(client,entry,queue)
            return
        try:
            self.download(client,entry,info)
        except RemoteError as pull_error:
            try:
                listing = client.list_directory(entry['remote'])
            except (ProtocolError,TransportError):
                raise
            except FSAccessError:
                raise pull_error
            self.list_children(client,entry,queue,listing)

    def abort(self, error):
        if self.finished:
            return
        self.state.update(complete=False,phase='interrupted' if isinstance(error,KeyboardInterrupt) else 'failed')
        self.record_error(REMOTE_ROOT,'session',error,display=False)
        self.finish()

    def finish(self):
        entries = self.state['entries'].values()
        self.state['files_saved'] = sum(e['kind']=='file' and e['status']=='complete' and not e.get('skipped') for e in entries)
        self.state['files_skipped'] = sum(e['kind']=='file' and e['status']=='complete' and e.get('skipped',False) for e in entries)
        self.state['directories_saved'] = sum(e['kind']=='directory' and e['status']=='complete' for e in entries)
        self.state['bytes'] = sum(e.get('bytes',0) for e in entries if e['status']=='complete')
        self.state['failures'] = len(self.errors)
        self.checkpoint()
        self.finished=True
        console(f"System dump: {self.state['files_saved']:,} files saved, {self.state['files_skipped']:,} skipped, "
              f"{len(self.errors):,} errors. Output: {self.root}",
                failed=not self.state['complete'],
                file=None if self.state['complete'] else sys.stderr,
                flush=True)

    def run(self, client):
        client.read_path_encoding='cp932'
        client.pull_progress_leave = False
        self.state['phase']='running'
        queue=deque([self.entry(REMOTE_ROOT,True)])
        try:
            while queue:
                entry=queue.popleft()
                try:
                    self.process(client,entry,queue)
                except (ProtocolError,TransportError):
                    entry['status']='error'
                    raise
                except OSError as error:
                    entry['status']='error'
                    if error.errno in (errno.ENOSPC,errno.EIO):
                        raise
                    self.record_error(entry['remote'],'read',error)
                except (FSAccessError,ValueError) as error:
                    entry['status']='error'
                    self.record_error(entry['remote'],'read',error)
                self.since_checkpoint+=1
                if self.since_checkpoint>=50:
                    self.checkpoint()
            self.state.update(complete=not self.errors,phase='complete' if not self.errors else 'partial')
            self.finish()
            return 0 if self.state['complete'] else 1
        except BaseException as error:
            self.abort(error)
            raise
