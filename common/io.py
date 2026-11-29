from contextvars import ContextVar
import json
import os
from pathlib import Path
import sys
from common.textlog import write_report, append_event

_logging = ContextVar("moap_savelog", default=False)
_console_writer = None


def set_console_writer(writer):
    global _console_writer
    _console_writer = writer


def format_console(value, *, failed=False):
    prefix = '[NG] ' if failed else '[OK] '
    return ''.join(prefix + line if line.strip() else line
                   for line in str(value).splitlines(keepends=True))


def console(value='', *, failed=False, file=None, flush=False, end='\n'):
    text = format_console(value, failed=failed)
    output = sys.stdout if file is None else file
    if _console_writer is not None:
        _console_writer(text, file=output, end=end)
        if flush:
            output.flush()
    else:
        print(text, file=output, flush=flush, end=end)


def _format_usb_part(value):
    if value is None or isinstance(value, bool):
        return '?'
    if isinstance(value, int):
        return f'{value:04X}' if 0 <= value <= 0xFFFF else hex(value).upper()
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return '?'
        try:
            parsed = int(text, 0)
        except ValueError:
            return text
        return f'{parsed:04X}' if 0 <= parsed <= 0xFFFF else hex(parsed).upper()
    return str(value)


def format_usb_id(vid, pid):
    return f'{_format_usb_part(vid)}:{_format_usb_part(pid)}'


def result_failed(value):
    return (bool(value.get('error') or value.get('interrupted') or value.get('exit_code'))
            or any(value.get(key) is False for key in ('complete', 'completed', 'stream_completed')))


def print_hex(data, address=0, *, label=None, file=None, failed=False):
    output = file or sys.stdout
    if label:
        console(label, failed=failed, file=output)
    for pos in range(0, len(data), 16):
        part = data[pos:pos + 16]
        ascii_text = ''.join(chr(value) if 32 <= value < 127 else '.' for value in part)
        console(f'{address + pos:08X}  {part.hex(" ").upper():<47}  |{ascii_text}|',
                failed=failed, file=output)


def configure_logging(enabled=False):
    return _logging.set(bool(enabled))


def logging_enabled():
    return _logging.get()


def metadata_exists(path):
    return Path(path).is_file()


def invalidate_metadata(path):
    Path(path).unlink(missing_ok=True)


def read_metadata(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write_metadata(path, value):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(destination)


def save_log(path, value):
    if logging_enabled():
        write_report(path, value)


def append_log(path, value):
    if logging_enabled():
        fields = dict(value) if isinstance(value, dict) else {'message': value}
        event = fields.pop('event', 'result')
        append_event(path, event, **fields)


def print_result(value, *, flush=False, file=None):
    output = file or sys.stdout
    if isinstance(value, list):
        for item in value:
            print_result(item, flush=flush, file=output)
        return
    if not isinstance(value, dict):
        console(value, file=output, flush=flush)
        return
    if "devices" in value:
        devices = value["devices"]
        console(f"{len(devices)} device(s)", file=output, flush=flush)
        for index, device in enumerate(devices):
            if isinstance(device, dict):
                console(f"  {index}: {format_usb_id(device.get('vid'), device.get('pid'))}", file=output, flush=flush)
        return
    label = value.get("name") or value.get("command") or value.get("action") or value.get("event") or "result"
    details = []
    for key in ("text", "final_text", "model", "reported_model", "version", "bytes", "decoded_bytes", "size", "length", "readonly", "path", "year", "timestamp_raw"):
        item = value.get(key)
        if isinstance(item, (str, int, float)):
            details.append(f"{key}={str(item).strip()[:120]}")
    if isinstance(value.get("attributes"), list):
        details.append(f"attributes={','.join(str(x) for x in value['attributes']) or 'none'}")
    if isinstance(value.get("attributes_raw"), int) and not isinstance(value.get("attributes_raw"), bool):
        details.append(f"attributes_raw=0x{value['attributes_raw']:02X}")
    for frame in value.get("frames", []):
        if frame.get("text"):
            details.append(str(frame["text"]).strip()[:160])
    if value.get("error"):
        details.append(str(value["error"])[:200])
    console(str(label) + ("; " + "; ".join(details) if details else ""),
            failed=result_failed(value), file=output, flush=flush)



def write_record(stream, value):
    from urllib.parse import quote
    fields = []
    for key, item in value.items():
        if item is None:
            kind, content = 'none', ''
        elif type(item) is bool:
            kind, content = 'bool', str(int(item))
        elif type(item) is int:
            kind, content = 'int', str(item)
        elif type(item) is float:
            kind, content = 'float', repr(item)
        elif isinstance(item, str):
            kind, content = 'str', quote(item, safe='-_.:/ ')
        else:
            raise ValueError('index values must be scalar')
        fields.append(f'{quote(str(key), safe="-_ ")}:{kind}={content}')
    raw = ('\t'.join(fields) + '\n').encode('utf-8')
    if len(raw) > 1024*1024:
        raise ValueError('oversized index record')
    if stream.write(raw) != len(raw):
        raise OSError('short index write')


def read_record(stream):
    from urllib.parse import unquote
    raw = stream.readline(1024*1024+1)
    if not raw or len(raw)>1024*1024 or not raw.endswith(b'\n'):
        raise ValueError('truncated or oversized index record')
    result = {}
    for field in raw.decode('utf-8').rstrip('\n').split('\t'):
        name, content = field.split('=', 1)
        key, kind = name.rsplit(':', 1)
        key = unquote(key)
        if key in result:
            raise ValueError('duplicate index key')
        if kind == 'none' and content == '':
            value = None
        elif kind == 'bool' and content in ('0','1'):
            value = content == '1'
        elif kind == 'int':
            value = int(content)
        elif kind == 'float':
            value = float(content)
        elif kind == 'str':
            value = unquote(content)
        else:
            raise ValueError('invalid index type')
        result[key] = value
    return result
