"""What benchmark_scan.sh (automation-service) printed: the OpenSCAP result file, or why there is none.

The host wrote it, so nothing in it is trusted: sizes are bounded before unpacking, and the
checksum only shows that the lines arrived complete."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zlib

MAX_RAW = 64 * 1024 * 1024
MAX_PACKED = 8 * 1024 * 1024
_PREFIX = re.compile(r"\A\[host:[^\]]*\] ")
_BEGIN = re.compile(r"SEYALRUN-SCAN-BEGIN v1 gz ([0-9a-f]{64}) [0-9]{1,9}\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ERROR = re.compile(r"SEYALRUN-SCAN-ERROR [a-z_]{1,30} (.+)\Z")


class ScanResultError(ValueError):
    """Carries the reason an admin reads."""


def _clean(lines: list) -> list[str]:
    return [_PREFIX.sub("", str(x)).rstrip("\r\n") for x in lines]


def error_of(lines: list) -> str | None:
    """The reason the script gave, if it gave one."""
    for x in reversed(_clean(lines)):
        m = _ERROR.match(x)
        if m:
            return _CONTROL.sub(" ", m.group(1))[:600]
    return None


def read(lines: list) -> bytes:
    """The result file. The last complete one counts. automation-service notes a dropped connection
    between the lines, and goes on where it stopped."""
    clean = _clean(lines)
    end = next((i for i in range(len(clean) - 1, -1, -1) if clean[i] == "SEYALRUN-SCAN-END"), None)
    begin = next((i for i in range(end, -1, -1) if _BEGIN.match(clean[i])), None) if end is not None else None
    if begin is None:
        raise ScanResultError("the scan returned no result")
    text = "".join(x for x in clean[begin + 1:end] if not x.startswith("connection lost; "))
    if len(text) > MAX_PACKED * 4 // 3 + 4:
        raise ScanResultError("the scan result is too large")
    try:
        unpack = zlib.decompressobj(31)
        raw = unpack.decompress(base64.b64decode(text, validate=True), MAX_RAW + 1)
    except (binascii.Error, ValueError, zlib.error) as exc:
        raise ScanResultError("the scan result arrived damaged") from exc
    if len(raw) > MAX_RAW:
        raise ScanResultError("the scan result is too large")
    if not unpack.eof or hashlib.sha256(raw).hexdigest() != _BEGIN.match(clean[begin]).group(1):
        raise ScanResultError("the scan result arrived damaged")
    return raw
