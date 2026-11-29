from __future__ import annotations
import os
from pathlib import Path
import re
from typing import BinaryIO

from common.io import read_metadata, write_metadata, metadata_exists
from common.progress import bar
from .errors import FSAccessError, ProtocolError, RemoteError, ChecksumMismatch


UPLOAD_CHUNK_SIZE = 1500
STATUS_MORE = 0x90
STATUS_LAST = 0x91
STATUS_INFO = 0x92
STATUS_FILE_ERROR = 0xA1
STATUS_OK = 0x00
STATUS_UPLOAD_MORE = 0x20
STATUS_NO_SPACE = 0x11
STATUS_FS_ERROR = 0x12


def encode_remote_path(path: str, encoding='ascii') -> bytes:
    normalized = path.replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", normalized):
        raise FSAccessError(
            f"remote path must be absolute (for example D:\\Data\\file.bin): {path!r}"
        )
    try:
        return normalized.encode(encoding)
    except UnicodeEncodeError as exc:
        raise FSAccessError(f"MakerCmd path cannot be encoded as {encoding}: {path!r}") from exc


def normalize_remote_path(path: str, encoding='ascii') -> str:
    encoded = encode_remote_path(path,encoding)
    return encoded.decode(encoding)


def signed_be32(data: bytes) -> int:
    return int.from_bytes(data, "big", signed=True)


class MakerFiles:
    @staticmethod
    def _expect_group(response: bytes, group: bytes) -> bytes:
        if len(response) < 3 or response[:2] != group:
            raise ProtocolError(f"unexpected MakerCmd response: {response.hex(' ')}")
        return response

    @staticmethod
    def _remote_error(response: bytes, operation: str) -> RemoteError:
        status = response[2] if len(response) >= 3 else None
        os_error = None
        if len(response) >= 7 and status in (STATUS_FILE_ERROR, STATUS_FS_ERROR):
            os_error = signed_be32(response[3:7])
        suffix = f", Symbian error {os_error}" if os_error is not None else ""
        status_text = f"0x{status:02x}" if status is not None else "missing"
        return RemoteError(
            f"{operation} failed: remote status {status_text}{suffix}", status, os_error
        )

    def check_d_available(self) -> int:
        response = self._expect_group(
            self.request(b"\xC6\x13\x10"), b"\xC6\x13"
        )
        if response[2] != STATUS_INFO or len(response) < 8:
            raise self._remote_error(response, "space query")
        return int.from_bytes(response[4:8], "big")

    def list_partitions(self) -> list[str]:
        response = self.request(b"\xC6\x13\x30")
        if len(response) < 2 or response[:2] != b"\xC6\x13":
            raise ProtocolError(f"unexpected partition response: {response.hex(' ')}")
        partitions = []
        for value in response[2:]:
            char = chr(value)
            if char.isalpha():
                partitions.append(char.upper() + ":")
        return partitions

    def list_directory(self, remote_path: str) -> list[str]:
        encoding = getattr(self,'read_path_encoding','ascii')
        path = normalize_remote_path(remote_path,encoding)
        if not path.endswith("\\"):
            path += "\\"
        response = self.request(b"\xC6\x13\x31" + path.encode(encoding))
        output = bytearray()
        while True:
            self._expect_group(response, b"\xC6\x13")
            status = response[2]
            if status in (STATUS_FILE_ERROR, STATUS_FS_ERROR):
                raise self._remote_error(response, f"list directory {path}")
            if status not in (STATUS_MORE, STATUS_LAST):
                raise ProtocolError(f"unexpected directory status 0x{status:02x}")
            output.extend(response[3:])
            if status == STATUS_LAST:
                text = output.decode("cp932", errors="replace")
                return [entry for entry in text.split(",") if entry]
            response = self.request(b"\xC6\x13\x20")

    def list_file(self, remote_path: str) -> dict:
        encoding = getattr(self,'read_path_encoding','ascii')
        path = normalize_remote_path(remote_path,encoding)
        response = self._expect_group(
            self.request(b"\xC6\x13\x32" + path.encode(encoding)),
            b"\xC6\x13",
        )
        if response[2] in (STATUS_FILE_ERROR, STATUS_FS_ERROR):
            raise self._remote_error(response, f"stat {path}")
        if len(response) < 10:
            raise ProtocolError(f"short file information response: {response.hex(' ')}")

        attr = response[2]
        names = []
        for bit, name in ((0x01, "archive"), (0x02, "hidden"),
                          (0x04, "readonly"), (0x08, "system")):
            if attr & bit:
                names.append(name)
        result = {
            "path": path,
            "size": int.from_bytes(response[3:7], "big"),
            "attributes_raw": attr,
            "attributes": names,
            "year": int.from_bytes(response[7:9], "big"),
            "timestamp_raw": response[7:].hex(),
        }
        return result

    def set_readonly(self, remote_path: str, enabled: bool) -> None:
        path = normalize_remote_path(remote_path)
        flag = b"\x01" if enabled else b"\x00"
        response = self._expect_group(
            self.request(b"\xC6\x13\x33" + flag + path.encode("ascii")),
            b"\xC6\x13",
        )
        if response[2] != STATUS_OK:
            raise self._remote_error(response, f"set readonly on {path}")

    def mkdir(self, remote_path: str) -> None:
        path = normalize_remote_path(remote_path)
        payload = b"\xC6\x14\x83" + b"\x00" * 5 + path.encode("ascii")
        response = self._expect_group(
            self.request(payload), b"\xC6\x14"
        )
        if response[2] != STATUS_OK:
            raise self._remote_error(response, f"mkdir {path}")

    def delete_file(self, remote_path: str) -> None:
        path = normalize_remote_path(remote_path)
        payload = b"\xC6\x14\x81" + b"\x00" * 5 + path.encode("ascii")
        response = self._expect_group(
            self.request(payload), b"\xC6\x14"
        )
        if response[2] != STATUS_OK:
            raise self._remote_error(response, f"delete {path}")

    @staticmethod
    def _validate_download_chunk(response: bytes, operation: str) -> tuple[int, bytes]:
        MakerFiles._expect_group(response, b"\xC6\x13")
        status = response[2]
        if status == STATUS_FILE_ERROR:
            raise MakerFiles._remote_error(response, operation)
        if status not in (STATUS_MORE, STATUS_LAST):
            raise ProtocolError(f"unexpected download status 0x{status:02x}")
        if len(response) < 4:
            raise ProtocolError("download response has no checksum")
        data = response[4:]
        expected = response[3]
        actual = sum(data) & 0xFF
        if expected != actual:
            raise ChecksumMismatch(
                status,
                f"download checksum mismatch: expected 0x{expected:02x}, got 0x{actual:02x}"
            )
        return status, data

    @staticmethod
    def _merge_resumed_chunk(handle: BinaryIO, data: bytes, verified: int,
                             old_size: int) -> int:
        overlap = max(0, min(len(data), old_size - verified))
        if overlap:
            handle.seek(verified)
            old = handle.read(overlap)
            if old != data[:overlap]:
                handle.seek(verified)
                handle.truncate()
                old_size = verified
                overlap = 0
        if overlap < len(data):
            handle.seek(verified + overlap)
            handle.write(data[overlap:])
        return verified + len(data)

    def pull(self, remote_path: str, local_path: Path, resume: bool,
             overwrite: bool) -> int:
        encoding = getattr(self,'read_path_encoding','ascii')
        remote = normalize_remote_path(remote_path,encoding)
        local_path = local_path.expanduser()
        part_path = local_path.with_name(local_path.name + ".part")
        meta_path = local_path.with_name(local_path.name + ".part.json")
        if local_path.exists() and not overwrite:
            raise FSAccessError(
                f"local file already exists: {local_path}; pass --overwrite to replace it"
            )
        local_path.parent.mkdir(parents=True, exist_ok=True)

        if not resume:
            for stale in (part_path, meta_path):
                try:
                    stale.unlink()
                except FileNotFoundError:
                    pass
        elif metadata_exists(meta_path):
            try:
                meta = read_metadata(meta_path)
            except (OSError, ValueError):
                meta = {}
            if meta.get("remote") != remote:
                raise FSAccessError(
                    f"partial file belongs to {meta.get('remote')!r}, not {remote!r}: {part_path}"
                )

        write_metadata(meta_path,{"remote": remote})
        old_size = part_path.stat().st_size if resume and part_path.exists() else 0
        mode = "r+b" if part_path.exists() else "w+b"
        verified = 0
        desc = getattr(self, 'pull_progress_desc', 'Pull')
        leave = getattr(self, 'pull_progress_leave', True)
        with part_path.open(mode) as handle, bar(desc=desc, unit='B', unit_scale=True, leave=leave) as progress:
            response = self.request(b"\xC6\x13\x00" + remote.encode(encoding))
            while True:
                status, data = self._validate_download_chunk(response, f"pull {remote}")
                verified = self._merge_resumed_chunk(handle, data, verified, old_size)
                progress.update(len(data))
                if status == STATUS_LAST:
                    handle.truncate(verified)
                    handle.flush()
                    os.fsync(handle.fileno())
                    break
                response = self.request(b"\xC6\x13\x20")
        os.replace(part_path, local_path)
        try:
            meta_path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
        return verified

    def _begin_push(self, remote: str, size: int) -> None:
        payload = (
            b"\xC6\x14\x80\x00"
            + size.to_bytes(4, "big")
            + remote.encode("ascii")
        )
        response = self._expect_group(self.request(payload), b"\xC6\x14")
        if response[2] == STATUS_NO_SPACE:
            raise RemoteError("push failed: insufficient free space on D:", STATUS_NO_SPACE)
        if response[2] != STATUS_UPLOAD_MORE:
            raise self._remote_error(response, f"open {remote} for upload")

    def _push_chunk(self, data: bytes, final: bool) -> None:
        opcode = 0x91 if final else 0x90
        payload = b"\xC6\x14" + bytes((opcode, sum(data) & 0xFF)) + data
        response = self._expect_group(self.request(payload), b"\xC6\x14")
        expected = STATUS_OK if final else STATUS_UPLOAD_MORE
        if response[2] != expected:
            raise self._remote_error(response, "upload block")

    def push(self, local_path: Path, remote_path: str) -> int:
        local_path = local_path.expanduser()
        if not local_path.is_file():
            raise FSAccessError(f"local file does not exist: {local_path}")
        size = local_path.stat().st_size
        if size > 0xFFFFFFFF:
            raise FSAccessError("MakerCmd upload size is limited to 4 GiB - 1 byte")
        remote = normalize_remote_path(remote_path)

        try:
            existing = self.list_file(remote)
        except RemoteError as exc:
            if exc.os_error != -1:
                raise
        else:
            raise RemoteError(
                f"push refused: remote file already exists ({existing['size']} bytes): {remote}",
                STATUS_FS_ERROR,
                -11,
            )

        sent = 0
        self._begin_push(remote, size)
        with local_path.open("rb") as handle, bar(total=size, desc='Push', unit='B', unit_scale=True) as progress:
            if size == 0:
                self._push_chunk(b"", final=True)
            else:
                while sent < size:
                    data = handle.read(min(UPLOAD_CHUNK_SIZE, size - sent))
                    if not data:
                        raise FSAccessError("local file became shorter during upload")
                    final = sent + len(data) == size
                    self._push_chunk(data, final=final)
                    sent += len(data)
                    progress.update(len(data))
        return sent
