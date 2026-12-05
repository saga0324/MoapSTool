from common.textlog import append_event, write_report, event_text
from pathlib import Path
import sys
import threading
import time
from common.io import console, logging_enabled, invalidate_metadata, print_result, result_failed
import hashlib

class ToolLog:
    progress = None

    def __init__(self, root=None, *, save_log=False, verbose=False, capture=False):
        save_log = save_log or logging_enabled()
        if save_log and root is None:
            root = Path('logs') / ('session-' + str(time.time_ns()))
        self.root = Path(root) if root is not None else None
        self.save_log, self.verbose = save_log, verbose
        self.path = self.root / 'events.log' if self.root else None
        self.appended = set()
        self.event_lock = threading.Lock()
        if self.root is not None and (save_log or capture):
            self.root.mkdir(parents=True, exist_ok=True)
            if capture:
                for old in self.root.glob('cp-[0-9][0-9][0-9][0-9].*'):
                    if old.is_file() and old.suffix in ('.bin', '.partial'):
                        old.unlink()
                invalidate_metadata(self.root / 'capture.json')
            if save_log:
                self.path.write_text('', encoding='utf-8')

    def append(self, name, raw):
        if not self.save_log:
            return
        mode = 'ab' if name in self.appended else 'wb'
        with (self.root / name).open(mode) as stream:
            stream.write(raw)
        self.appended.add(name)

    def save(self, name, raw):
        if self.root is None:
            return
        (self.root / name).write_bytes(raw)
        self.add('artifact', file=name, length=len(raw), sha256=__import__('hashlib').sha256(raw).hexdigest())

    def result(self, name, result):
        if self.root is not None:
            write_report(self.root / name, result)

    def add(self, event, **fields):
        if self.save_log:
            with self.event_lock:
                append_event(self.path, event, **fields)
        if self.verbose:
            failed = result_failed(fields) or event.endswith(('_error', '_failed', '_rejected'))
            console(event_text(event, fields).rstrip(), failed=failed, file=sys.stderr, flush=True)
        if self.progress is not None:
            self.progress.event(event, fields)


class CaptureLog:
    def __init__(self, directory):
        self.root = Path(directory) if directory is not None else None
        if self.root is not None:
            self.root.mkdir(parents=True, exist_ok=False)
        self.started = time.monotonic()

    def add(self, event, **fields):
        row = {"time": time.time(), "elapsed_ms": round((time.monotonic() - self.started) * 1000, 3),
               "event": event, **fields}
        if self.root is not None and logging_enabled():
            append_event(self.root / "events.log", event, **{k: v for k, v in row.items() if k != 'event'})
        if getattr(self, 'verbose', False):
            print_result(row, file=sys.stderr, flush=True)

    def artifact(self, name, raw):
        if self.root is None:
            return
        (self.root / name).write_bytes(raw)
        self.add("artifact", file=name, length=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    def chunk(self, name, raw):
        if self.root is not None:
            with (self.root / name).open("ab") as out:
                out.write(raw)
