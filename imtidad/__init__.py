# SPDX-License-Identifier: Apache-2.0
"""IMTIDAD-0001 1.0.0-rc.1 Python candidate, Unicode 17.0.
Five public operations only. Provisional embedded MIME hints, no registry,
no external I/O, no filesystem operations, no production trust claim.
"""
from ._unicode17 import A_RANGES as _A_RANGES, CCC_RANGES as _CCC_RANGES
from ._unicode17 import NFD as _NFD, COMPOSE as _COMPOSE

__all__ = ["parse", "normalize", "render", "mime_of", "validate"]

# Derived data, fixed independently of the host Python Unicode version.
_A = frozenset(n for lo, hi in _A_RANGES for n in range(lo, hi + 1))
_CCC = {n: k for lo, hi, k in _CCC_RANGES for n in range(lo, hi + 1)}
_FOLLOWERS = _A | frozenset(map(ord, "0123456789٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹_-"))
_BIDI = frozenset((0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F),
                   *range(0x2066, 0x206A)))
_MIME = {
    "نص": "text/plain",
    "مستند": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "صورة": "image/png",
    "جدول": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "عرض": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "صوت": "audio/mpeg",
    "فيديو": "video/mp4",
    "أرشيف": "application/zip",
    "شيفرة": "text/javascript",
    "نمط": "text/css",
    "فقرة": "text/markdown",
    # ترجمة has no confirmed mapping in SPEC.md; intentionally absent.
}


def _unsafe(value: str) -> str | None:
    for c in value:
        n = ord(c)
        if n in _BIDI:
            return "bidi_control"
        if n in (47, 92):
            return "path_separator"
        if n < 32 or 127 <= n <= 159 or 0xD800 <= n <= 0xDFFF or n in (0x2028, 0x2029):
            return "forbidden_scalar"
    return None


def _require_string(value: str) -> None:
    if not isinstance(value, str):
        raise TypeError("expected str")


def _decompose(n: int) -> tuple[int, ...]:
    # Hangul decomposition (§UAX #15): SBase AC00, LBase 1100, VBase 1161, TBase 11A7.
    if 0xAC00 <= n <= 0xD7A3:
        s = n - 0xAC00
        l, v, t = 0x1100 + s // 588, 0x1161 + (s % 588) // 28, s % 28
        return (l, v, 0x11A7 + t) if t else (l, v)
    return _NFD.get(n, (n,))


def _compose(a: int, b: int) -> int | None:
    if 0x1100 <= a < 0x1113 and 0x1161 <= b < 0x1176:
        return 0xAC00 + ((a - 0x1100) * 21 + (b - 0x1161)) * 28
    if 0xAC00 <= a <= 0xD7A3 and (a - 0xAC00) % 28 == 0 and 0x11A7 < b < 0x11C3:
        return a + b - 0x11A7
    return _COMPOSE.get((a, b))


def _nfc(value: str) -> str:
    # Full canonical decomposition; stable sort each nonstarter run (not
    # quadratic swapping). Recompose without crossing a blocking character.
    ordered = []
    run = []
    for c in value:
        for n in _decompose(ord(c)):
            if _CCC.get(n, 0):
                run.append(n)
            else:
                ordered.extend(sorted(run, key=_CCC.__getitem__))
                run.clear()
                ordered.append(n)
    ordered.extend(sorted(run, key=_CCC.__getitem__))
    result = []
    starter = None
    last_class = 0
    for n in ordered:
        cls = _CCC.get(n, 0)
        composed = (_compose(result[starter], n)
                    if starter is not None and (last_class < cls or last_class == 0)
                    else None)
        if composed is not None:
            result[starter] = composed
            continue
        if cls == 0:
            starter = len(result)
        result.append(n)
        last_class = cls
    return "".join(map(chr, result))


def normalize(ext: str) -> str:
    """Return full Unicode 17 NFC, not NFKC. Unsafe input raises ValueError.
    Does not declare Arabic validity, remove marks, or change stored filenames.
    """
    _require_string(ext)
    reason = _unsafe(ext)
    if reason:
        raise ValueError(reason)
    result = _nfc(ext)
    reason = _unsafe(result)
    if reason:
        raise ValueError(reason)
    return result


def _valid_nfc(ext: str) -> tuple[bool, str]:
    if not ext:
        return False, "empty_extension"
    if len(ext) > 32:
        return False, "length_after_nfc"
    if ord(ext[0]) not in _A:
        return False, "first_not_arabic_letter"
    if any(ord(c) not in _FOLLOWERS for c in ext[1:]):
        return False, "disallowed_follower"
    return True, "ok"


def validate(ext: str) -> tuple[bool, str]:
    """Arabic profile validity and a stable reason code; no MIME lookup."""
    if not isinstance(ext, str):
        return False, "not_string"
    reason = _unsafe(ext)
    if reason:
        return False, reason
    return _valid_nfc(normalize(ext))


def parse(filename: str) -> tuple[str, str, bool]:
    """Return raw stem, raw suffix, classification. No extension => (filename,'',False).
    Unsafe logical input raises ValueError, before splitting. Do not reconstruct
    no-extension names with a dot. Canonical suffix is available via normalize.
    """
    _require_string(filename)
    reason = _unsafe(filename)
    if reason:
        raise ValueError(reason)
    i = filename.rfind(".")
    if i <= 0 or i == len(filename) - 1:
        return filename, "", False
    name, ext = filename[:i], filename[i + 1:]
    return name, ext, validate(ext)[0]


def render(name: str, ext: str, context: str = "LTR") -> str:
    """Display-only isolation; never persist the returned string.
    LTR plain-text Arabic extension uses RLM inside an RTL suffix isolate.
    The name and suffix remain in their raw logical order.
    """
    _require_string(name)
    _require_string(ext)
    if context not in ("LTR", "RTL"):
        raise ValueError("context must be LTR or RTL")
    reason = _unsafe(name) or _unsafe(ext)
    if reason:
        raise ValueError(reason)
    if "." in ext or (ext and not name):
        raise ValueError("expected split basename and one raw suffix")
    # Preserve raw input: normalization affects classification, not rendering.
    if not ext:
        return "\u2068" + name + "\u2069"
    arabic = validate(ext)[0]
    suffix_isolate = ("\u2067" if arabic else "\u2068")
    mark = "\u200f" if context == "LTR" and arabic else ""
    return "\u2068" + name + "." + suffix_isolate + mark + ext + "\u2069\u2069"


def mime_of(ext: str) -> str | None:
    """Provisional SPEC §7 MIME hint. Unknown or invalid => None.
    No content-type proof and no registry fallback or network lookup.
    """
    if not validate(ext)[0]:
        return None
    return _MIME.get(normalize(ext))
