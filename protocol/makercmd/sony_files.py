from __future__ import annotations

import os
from pathlib import Path
import re
import struct
from typing import Optional

from common.progress import bar
from protocol.makercmd.errors import FSAccessError, ProtocolError, RemoteError


FPCOM_TUNNEL_CMD = 0xF0
FPCOM_PROTO_TAG = 0x03
FPCOM_GROUP_INFO_FILE = 0x72
FPCOM_RESP_GROUP_INFO_FILE = FPCOM_GROUP_INFO_FILE | 0x80

SUB_OPEN_READ_LOG = 0x00
SUB_READ_CHUNK = 0x01
SUB_CLOSE_READ = 0x02
SUB_OPEN_WRITE = 0x03
SUB_WRITE_CHUNK = 0x04
SUB_DELETE = 0x06
SUB_READ_ERR_LOG = 0x07
SUB_LIST_OPEN = 0x08
SUB_LIST_CHUNK = 0x09
SUB_LIST_CLOSE = 0x0A
SUB_MKDIR = 0x0C
SUB_MKDIR_ALL = 0x0D
SUB_OPEN_READ_ANY = 0x0F

STATUS_OK = 0x0000
STATUS_NOT_FOUND_OR_CLOSED = 0x8001
STATUS_ERROR = 0x8002

READ_CHUNK_SIZE = 900
UPLOAD_CHUNK_SIZE = 900
MAX_PATH_BYTES = 255
MAX_WRITE_CHUNKS = 0xFFFF


def normalize_sony_remote_path(path: str, *, allow_drive_root: bool = False) -> str:
    normalized = path.replace("/", "\\").strip()
    if allow_drive_root and re.fullmatch(r"[A-Za-z]:\\?", normalized):
        normalized = normalized[0].upper() + ":"
    elif re.match(r"^[A-Za-z]:\\", normalized):
        normalized = normalized[0].upper() + normalized[1:]
        while len(normalized) > 3 and normalized.endswith("\\"):
            normalized = normalized[:-1]
        if allow_drive_root and len(normalized) == 3 and normalized.endswith(":\\"):
            normalized = normalized[:2]
        if not allow_drive_root and len(normalized) <= 3:
            raise FSAccessError(
                f"Sony remote path must include a file or directory name (for example C:\\Data\\file.bin): {path!r}"
            )
    else:
        example = "C: or C:\\Data" if allow_drive_root else "C:\\Data\\file.bin"
        raise FSAccessError(
            f"Sony remote path must be absolute (for example {example}): {path!r}"
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in normalized):
        raise FSAccessError(
            f"Sony FpCom file path contains invalid control characters: {path!r}"
        )
    try:
        encoded = normalized.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FSAccessError(
            f"Sony FpCom file path must be ASCII: {path!r}"
        ) from exc
    if not encoded or len(encoded) > MAX_PATH_BYTES:
        raise FSAccessError(
            f"Sony FpCom file path length must be 1..{MAX_PATH_BYTES} bytes: {path!r}"
        )
    return normalized


def build_fpcom_request(
    group: int,
    subcmd: int,
    payload: bytes = b"",
    *,
    timeout_unit: int = 0,
    fp_len: Optional[int] = None,
) -> bytes:
    if not 0 <= timeout_unit <= 0xFF:
        raise ValueError("timeout_unit must be in 0..255")
    body_len = (3 + len(payload)) if fp_len is None else fp_len
    if not 0 <= body_len <= 0xFFFF:
        raise ProtocolError(f"FpCom payload too large: {body_len}")
    return (
        bytes((FPCOM_TUNNEL_CMD, timeout_unit))
        + struct.pack(">H", body_len)
        + bytes((FPCOM_PROTO_TAG, group & 0xFF, subcmd & 0xFF))
        + payload
    )


def parse_fpcom_reply(
    response: bytes,
    expected_group: int,
    expected_subcmd: int,
) -> tuple[int, bytes]:
    if len(response) < 9:
        raise ProtocolError(f"short Sony FpCom reply ({len(response)} bytes): {response.hex(' ')}")
    if response[0] != FPCOM_TUNNEL_CMD or response[4] != FPCOM_PROTO_TAG:
        raise ProtocolError(f"unexpected Sony FpCom header: {response[:9].hex(' ')}")
    declared = struct.unpack_from(">H", response, 2)[0]
    if declared != len(response) - 4:
        raise ProtocolError(
            f"Sony FpCom length mismatch: declared {declared}, actual {len(response) - 4}"
        )
    resp_group = expected_group | 0x80
    if response[5] != resp_group or response[6] != (expected_subcmd & 0xFF):
        raise ProtocolError(
            f"unexpected Sony FpCom group/subcmd: expected {resp_group:02X}/{expected_subcmd:02X}, "
            f"got {response[5]:02X}/{response[6]:02X}"
        )
    status = struct.unpack_from(">H", response, 7)[0]
    return status, response[9:]


def _status_error(operation: str, status: int) -> RemoteError:
    labels = {
        STATUS_NOT_FOUND_OR_CLOSED: "not found / session not open",
        STATUS_ERROR: "remote file operation failed",
    }
    detail = labels.get(status, "unknown remote status")
    return RemoteError(f"{operation} failed: status 0x{status:04X} ({detail})", status)


class SonyFpComFiles:
    def __init__(self, transport) -> None:
        self.transport = transport

    def _request(
        self,
        subcmd: int,
        payload: bytes = b"",
        *,
        fp_len: Optional[int] = None,
    ) -> tuple[int, bytes]:
        frame = build_fpcom_request(
            FPCOM_GROUP_INFO_FILE, subcmd, payload, fp_len=fp_len
        )
        reply = self.transport.request(frame, require_handset_reply=True)
        return parse_fpcom_reply(reply, FPCOM_GROUP_INFO_FILE, subcmd)

    def _close_read_quiet(self) -> None:
        try:
            self._request(SUB_CLOSE_READ)
        except Exception:
            pass

    def _close_list_quiet(self) -> None:
        try:
            self._request(SUB_LIST_CLOSE)
        except Exception:
            pass

    def list_directory(self, remote_path: str) -> list[str]:
        path = normalize_sony_remote_path(remote_path, allow_drive_root=True)
        status, data = self._request(SUB_LIST_OPEN, path.encode("ascii") + b"\x00")
        if status != STATUS_OK:
            raise _status_error(f"list directory {path}", status)
        if len(data) < 4:
            self._close_list_quiet()
            raise ProtocolError(f"short listdir size reply: {data.hex(' ')}")
        total_bytes = struct.unpack_from(">I", data, 0)[0]
        if total_bytes == 0:
            status, chunk_resp = self._request(SUB_LIST_CHUNK)
            if status != STATUS_OK:
                self._close_list_quiet()
                raise _status_error(f"list directory {path} chunk 1", status)
            return []

        buf = bytearray()
        expected_chunk = 1
        try:
            while True:
                status, chunk_resp = self._request(SUB_LIST_CHUNK)
                if status != STATUS_OK:
                    raise _status_error(f"list directory {path} chunk {expected_chunk}", status)
                if len(chunk_resp) < 4:
                    raise ProtocolError(f"short listdir chunk reply: {chunk_resp.hex(' ')}")
                total_chunks, cur_chunk = struct.unpack_from(">HH", chunk_resp, 0)
                if cur_chunk != expected_chunk:
                    raise ProtocolError(
                        f"unexpected listdir chunk index: expected {expected_chunk}, got {cur_chunk}"
                    )
                buf.extend(chunk_resp[4:])
                if cur_chunk >= total_chunks:
                    break
                expected_chunk += 1
        except BaseException:
            self._close_list_quiet()
            raise

        raw_entries = bytes(buf).split(b"\x00")
        return [item.decode("cp932", errors="replace") for item in raw_entries if item]

    def pull(
        self,
        remote_path: str,
        local_path: Path,
        *,
        overwrite: bool = False,
        restricted_log_only: bool = False,
    ) -> int:
        remote = normalize_sony_remote_path(remote_path, allow_drive_root=False)
        local_path = local_path.expanduser()
        if local_path.exists() and not overwrite:
            raise FSAccessError(
                f"local file already exists: {local_path}; pass --overwrite to replace it"
            )
        local_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = local_path.with_name(local_path.name + ".part")

        open_sub = SUB_OPEN_READ_LOG if restricted_log_only else SUB_OPEN_READ_ANY
        status, data = self._request(open_sub, remote.encode("ascii") + b"\x00")
        if status != STATUS_OK:
            raise _status_error(f"open {remote} for read", status)
        if len(data) < 4:
            self._close_read_quiet()
            raise ProtocolError(f"short open-read size reply: {data.hex(' ')}")
        file_size = struct.unpack_from(">I", data, 0)[0]

        received = 0
        expected_chunk = 1
        try:
            with part_path.open("wb") as handle, bar(
                total=file_size, desc="Pull", unit="B", unit_scale=True
            ) as progress:
                while True:
                    status, chunk_resp = self._request(SUB_READ_CHUNK)
                    if status != STATUS_OK:
                        raise _status_error(f"read {remote} chunk {expected_chunk}", status)
                    if len(chunk_resp) < 4:
                        raise ProtocolError(f"short read chunk reply: {chunk_resp.hex(' ')}")
                    total_chunks, cur_chunk = struct.unpack_from(">HH", chunk_resp, 0)
                    if cur_chunk != expected_chunk:
                        raise ProtocolError(
                            f"unexpected read chunk index: expected {expected_chunk}, got {cur_chunk}"
                        )
                    payload = chunk_resp[4:]
                    if payload:
                        handle.write(payload)
                        received += len(payload)
                        progress.update(len(payload))
                    if cur_chunk >= total_chunks:
                        break
                    expected_chunk += 1
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            self._close_read_quiet()
            try:
                part_path.unlink()
            except OSError:
                pass
            raise

        if received != file_size:
            try:
                part_path.unlink()
            except OSError:
                pass
            raise ProtocolError(
                f"downloaded size mismatch for {remote}: declared {file_size}, received {received}"
            )
        os.replace(part_path, local_path)
        return received

    def push(
        self,
        local_path: Path,
        remote_path: str,
        *,
        chunk_size: int = UPLOAD_CHUNK_SIZE,
    ) -> int:
        local_path = local_path.expanduser()
        if not local_path.is_file():
            raise FSAccessError(f"local file does not exist: {local_path}")
        if not 1 <= chunk_size <= 0xFF00:
            raise ValueError("chunk_size must be positive")
        remote = normalize_sony_remote_path(remote_path, allow_drive_root=False)
        size = local_path.stat().st_size
        if size > 0xFFFFFFFF:
            raise FSAccessError("Sony FpCom upload size is limited to 4 GiB - 1 byte")
        total_chunks = max(1, (size + chunk_size - 1) // chunk_size)
        if total_chunks > MAX_WRITE_CHUNKS:
            raise FSAccessError(
                f"file requires {total_chunks} chunks (max {MAX_WRITE_CHUNKS} at {chunk_size} B/chunk)"
            )

        open_payload = struct.pack(">I", size) + remote.encode("ascii") + b"\x00"
        status, _ = self._request(SUB_OPEN_WRITE, open_payload)
        if status != STATUS_OK:
            raise _status_error(f"open {remote} for write", status)

        sent = 0
        with local_path.open("rb") as handle, bar(
            total=size, desc="Push", unit="B", unit_scale=True
        ) as progress:
            for cur_chunk in range(1, total_chunks + 1):
                chunk = handle.read(chunk_size) if size > 0 else b""
                if size > 0 and not chunk:
                    raise FSAccessError("local file became shorter during upload")
                chunk_payload = struct.pack(">HH", total_chunks, cur_chunk) + chunk
                status, _ = self._request(
                    SUB_WRITE_CHUNK, chunk_payload, fp_len=len(chunk) + 8
                )
                if status != STATUS_OK:
                    raise _status_error(
                        f"write {remote} chunk {cur_chunk}/{total_chunks}", status
                    )
                sent += len(chunk)
                progress.update(len(chunk))
        return sent

    def mkdir(self, remote_path: str, *, parents: bool = True) -> None:
        path = normalize_sony_remote_path(remote_path, allow_drive_root=False)
        subcmd = SUB_MKDIR_ALL if parents else SUB_MKDIR
        status, _ = self._request(subcmd, path.encode("ascii") + b"\x00")
        if status != STATUS_OK:
            raise _status_error(f"mkdir {path}", status)

    def delete_file(self, remote_path: str) -> None:
        path = normalize_sony_remote_path(remote_path, allow_drive_root=False)
        status, _ = self._request(SUB_DELETE, path.encode("ascii") + b"\x00")
        if status != STATUS_OK:
            raise _status_error(f"delete {path}", status)

    def pull_error_logs(self, local_path: Path, *, overwrite: bool = False) -> int:
        local_path = local_path.expanduser()
        if local_path.exists() and not overwrite:
            raise FSAccessError(
                f"local file already exists: {local_path}; pass --overwrite to replace it"
            )
        local_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = local_path.with_name(local_path.name + ".part")
        total = 0
        try:
            with part_path.open("wb") as handle, bar(
                desc="ErrLog", unit="B", unit_scale=True
            ) as progress:
                while True:
                    status, data = self._request(SUB_READ_ERR_LOG)
                    if status != STATUS_OK:
                        raise _status_error("read error logs", status)
                    if not data:
                        break
                    handle.write(data)
                    total += len(data)
                    progress.update(len(data))
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            self._close_read_quiet()
            try:
                part_path.unlink()
            except OSError:
                pass
            raise
        os.replace(part_path, local_path)
        return total
