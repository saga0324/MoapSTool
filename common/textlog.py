from datetime import datetime
from pathlib import Path
import os
import re


def log_path(path):
    return Path(path).with_suffix('.log')


def report_text(value, prefix=''):
    if isinstance(value, dict) and value:
        parts = []
        for key, item in value.items():
            key = str(key)
            child = (f'{prefix}.{key}' if prefix else key) if key.isidentifier() else f'{prefix}[{key!r}]'
            parts.append(report_text(item, child))
        return ''.join(parts)
    if isinstance(value, (list, tuple)) and value:
        return ''.join(report_text(item, f'{prefix}[{index}]') for index, item in enumerate(value))
    if isinstance(value, bytes):
        value = value.hex(' ').upper()
    if isinstance(value, Path):
        value = str(value)
    return f'{prefix or "value"} = {value!r}\n'


def write_report(path, value):
    destination = log_path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix('.log.tmp')
    with temporary.open('w', encoding='utf-8', newline='\n') as stream:
        stream.write(report_text(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(destination)


TX_EVENTS = frozenset(('control_request', 'bulk_write', 'bulk_write_start', 'serial_write_start',
                       'mode_switch_request', 'diagnostic_request', 'maker_tx', 'sharp_tx', 'nand_tx'))
RX_EVENTS = frozenset(('control_response', 'endpoint_read', 'serial_read', 'diagnostic_reply',
                       'wire_frame', 'frame', 'notification', 'ack', 'request_ack',
                       'omf_response_frame', 'maker_rx', 'sharp_rx', 'nand_rx'))
HEX_FIELDS = frozenset(('raw', 'response', 'answer', 'setup', 'data', 'hex', 'body'))


def event_text(event, fields):
    direction = 'TX->' if event in TX_EVENTS else 'RX->' if event in RX_EVENTS else 'INFO'
    timestamp = fields.get('time')
    now = datetime.fromtimestamp(timestamp) if isinstance(timestamp, (int, float)) else datetime.now()
    label = now.isoformat(sep=' ', timespec='milliseconds')
    values, payloads = [], []
    for key, value in fields.items():
        if key == 'time':
            continue
        if isinstance(value, bytes):
            payloads.append((key, value))
        elif (key.endswith('_hex') or key in HEX_FIELDS) and isinstance(value, str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}\s*)*', value):
            payloads.append((key, bytes.fromhex(value)))
        elif isinstance(value, (dict, list, tuple)):
            values.append('\n' + report_text(value, key).rstrip())
        else:
            text = str(value).replace('\r', '\\r').replace('\n', '\\n')
            values.append(f'{key}={text}')
    lines = [f'{label} {direction} {event}' + (' ' + ' '.join(values) if values else '')]
    for key, raw in payloads:
        lines.append(f'  {key}: {len(raw)} bytes')
        for offset in range(0, len(raw), 16):
            chunk = raw[offset:offset+16]
            ascii_text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            lines.append(f'  {offset:08X}  {chunk.hex(" ").upper():<47}  |{ascii_text}|')
    return '\n'.join(lines) + '\n'


def append_event(path, event, **fields):
    destination = log_path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open('a', encoding='utf-8', newline='\n') as stream:
        stream.write(event_text(event, fields))
