"""FFI bridge to the C++20 O(N) wire security engine with exact-parity Python fallback.

Why this exists:
  Scanning multi-megabyte JSON-RPC payloads byte-by-byte in pure Python burns
  CPU and latency on every MCP response. Loading the compiled C++20 shared
  library gives native O(N) throughput while the fallback preserves identical
  detection semantics on environments without a compiler.
"""

from __future__ import annotations

import ctypes
import hashlib
import math
import sys
from dataclasses import dataclass
from pathlib import Path

_TOKEN_BYTES = frozenset(
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-+/="
)


class _CScanResult(ctypes.Structure):
    _fields_ = [
        ("unicode_tags", ctypes.c_uint32),
        ("zero_width", ctypes.c_uint32),
        ("bidi_overrides", ctypes.c_uint32),
        ("high_entropy_tokens", ctypes.c_uint32),
        ("estimated_tokens", ctypes.c_uint32),
        ("max_entropy_x100", ctypes.c_uint32),
    ]


@dataclass(frozen=True, slots=True)
class ScanMetrics:
    """Single-pass payload scan output matching the C++20 ScanResult ABI."""

    unicode_tags: int
    zero_width: int
    bidi_overrides: int
    high_entropy_tokens: int
    estimated_tokens: int
    max_entropy_x100: int
    backend: str

    @property
    def max_entropy(self) -> float:
        return self.max_entropy_x100 / 100.0

    @property
    def has_unicode_poisoning(self) -> bool:
        return (self.unicode_tags + self.zero_width + self.bidi_overrides) > 0


def _load_native_lib() -> ctypes.CDLL | None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    lib_path = Path(__file__).resolve().parent / f"libwire_engine{ext}"
    if not lib_path.exists():
        return None
    try:
        lib = ctypes.CDLL(str(lib_path))
        lib.wp_scan_payload.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(_CScanResult),
        ]
        lib.wp_scan_payload.restype = None
        lib.wp_sha256_hex.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.wp_sha256_hex.restype = None
        return lib
    except OSError:
        return None


_NATIVE_LIB = _load_native_lib()


def engine_backend() -> str:
    """Return active scan engine identifier ('cpp20-native' or 'python-fallback')."""
    return "cpp20-native" if _NATIVE_LIB is not None else "python-fallback"


def _scan_python(data: bytes) -> ScanMetrics:
    unicode_tags = 0
    zero_width = 0
    bidi_overrides = 0
    high_entropy_tokens = 0
    estimated_tokens = 0
    max_entropy_x100 = 0

    freq: dict[int, int] = {}
    tok_len = 0
    in_word = False
    n = len(data)
    log2 = math.log2
    token_bytes = _TOKEN_BYTES

    def finalize() -> None:
        nonlocal high_entropy_tokens, max_entropy_x100
        if tok_len < 20:
            return
        inv = 1.0 / tok_len
        entropy = 0.0
        for count in freq.values():
            p = count * inv
            entropy -= p * log2(p)
        scaled = int(round(entropy * 100.0))
        if scaled > max_entropy_x100:
            max_entropy_x100 = scaled
        if entropy >= 4.3:
            high_entropy_tokens += 1

    for i, b in enumerate(data):
        if b == 0xF3 and i + 3 < n:
            if (
                data[i + 1] == 0xA0
                and data[i + 2] in (0x80, 0x81)
                and 0x80 <= data[i + 3] <= 0xBF
            ):
                unicode_tags += 1
        elif b == 0xE2 and i + 2 < n:
            b1 = data[i + 1]
            b2 = data[i + 2]
            if b1 == 0x80:
                if 0x8B <= b2 <= 0x8F:
                    zero_width += 1
                elif 0xAA <= b2 <= 0xAE:
                    bidi_overrides += 1
            elif b1 == 0x81 and 0xA6 <= b2 <= 0xA9:
                bidi_overrides += 1
        elif b == 0xEF and i + 2 < n:
            if data[i + 1] == 0xBB and data[i + 2] == 0xBF:
                zero_width += 1

        if b < 128 and b in token_bytes:
            freq[b] = freq.get(b, 0) + 1
            tok_len += 1
        elif tok_len > 0:
            finalize()
            freq.clear()
            tok_len = 0

        if b > 0x20 and b != 0x7F:
            if not in_word:
                estimated_tokens += 1
                in_word = True
            elif b < 128 and b not in token_bytes:
                estimated_tokens += 1
        else:
            in_word = False

    if tok_len > 0:
        finalize()

    return ScanMetrics(
        unicode_tags=unicode_tags,
        zero_width=zero_width,
        bidi_overrides=bidi_overrides,
        high_entropy_tokens=high_entropy_tokens,
        estimated_tokens=estimated_tokens,
        max_entropy_x100=max_entropy_x100,
        backend="python-fallback",
    )


def scan_payload(payload: bytes | str, force_python: bool = False) -> ScanMetrics:
    """Scan UTF-8 bytes for hidden Unicode, high-entropy secrets, and token count."""
    data = payload.encode("utf-8", errors="replace") if isinstance(payload, str) else payload
    if force_python or _NATIVE_LIB is None:
        return _scan_python(data)

    res = _CScanResult()
    if data:
        buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
        _NATIVE_LIB.wp_scan_payload(buf, len(data), ctypes.byref(res))
    else:
        _NATIVE_LIB.wp_scan_payload(None, 0, ctypes.byref(res))
    return ScanMetrics(
        unicode_tags=res.unicode_tags,
        zero_width=res.zero_width,
        bidi_overrides=res.bidi_overrides,
        high_entropy_tokens=res.high_entropy_tokens,
        estimated_tokens=res.estimated_tokens,
        max_entropy_x100=res.max_entropy_x100,
        backend="cpp20-native",
    )


def sha256_hex(payload: bytes | str, force_python: bool = False) -> str:
    """Compute lowercase SHA-256 hex digest using C++20 engine or hashlib fallback."""
    data = payload.encode("utf-8", errors="replace") if isinstance(payload, str) else payload
    if force_python or _NATIVE_LIB is None:
        return hashlib.sha256(data).hexdigest()

    out = ctypes.create_string_buffer(65)
    if data:
        buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
        _NATIVE_LIB.wp_sha256_hex(buf, len(data), out)
    else:
        _NATIVE_LIB.wp_sha256_hex(None, 0, out)
    return out.value.decode("ascii")
