import threading
from tqdm import tqdm

import common.io as io_common
from common.io import format_console

_lock = threading.Lock()
_active = 0


class _ProgressBar(tqdm):
    def __init__(self, *args, **kwargs):
        self._hooked = False
        super().__init__(*args, **kwargs)
        if not self.disable:
            global _active
            with _lock:
                _active += 1
                self._hooked = True
                io_common.set_console_writer(tqdm.write)

    def close(self):
        try:
            super().close()
        finally:
            if self._hooked:
                global _active
                with _lock:
                    if self._hooked:
                        self._hooked = False
                        _active = max(0, _active - 1)
                        if _active == 0:
                            io_common.set_console_writer(None)


def bar(*, desc, **kwargs):
    if kwargs.get('unit') == 'B' and kwargs.get('unit_scale') and 'unit_divisor' not in kwargs:
        kwargs['unit_divisor'] = 1024
    kwargs.setdefault('disable', None)
    kwargs.setdefault('dynamic_ncols', True)
    kwargs.setdefault('mininterval', 0.15)
    return _ProgressBar(desc=format_console(desc), **kwargs)


def track(items, *, desc, total=None, unit='CP'):
    with bar(total=len(items) if total is None else total, desc=desc, unit=unit) as progress:
        for item in items:
            yield item
            progress.update(1)


