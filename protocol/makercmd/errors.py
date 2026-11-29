from typing import Optional

class FSAccessError(Exception):
    pass


class DeviceConnectionError(FSAccessError):
    pass


class ProtocolError(FSAccessError):
    pass


class TransportError(FSAccessError):
    pass


class ResponseTimeout(TransportError):
    pass


class ChecksumMismatch(ProtocolError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class RemoteError(FSAccessError):
    def __init__(self, message: str, status: Optional[int] = None,
                 os_error: Optional[int] = None):
        super().__init__(message)
        self.status = status
        self.os_error = os_error
