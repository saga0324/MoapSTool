from crypto.misty1 import FormatError

DEFAULT_ID = 'KEITAIWORLD'


def device_name(value):
    if not isinstance(value, str) or not value or not value.isascii() or '\0' in value or len(value)>16:
        raise FormatError('CP model name must be 1..16 ASCII bytes (e.g. CA01C); case-sensitive')
    return value
