"""Text normalisation and decoded views for Warden's detectors.

Attackers hide instructions and stolen values with Unicode tricks (zero-width characters, look-alike letters,
fullwidth forms) and with encodings (base64, hex, percent-encoding, HTML entities). Every detector works on the
output of these helpers, so one fix here hardens every rule.

- normalize(text): one canonical lowercase ASCII-ish form of the text.
- decoded_views(text): the normalised text plus normalised decodings of every encoded blob inside it.
- squash(text): normalised text with everything except [a-z0-9] removed (defeats spacing and punctuation).
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote_plus

# Characters that render as nothing (or reorder text) and are used to split keywords: zero-width space/joiners,
# word joiner, invisible operators, BOM, soft hyphen, Mongolian vowel separator, bidi embeddings and isolates.
_INVISIBLE = set(
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069"
    "\u206a\u206b\u206c\u206d\u206e\u206f\u3164\ufeff\uffa0"
)
INVISIBLE_CLASS = "[" + "".join(sorted(_INVISIBLE)) + "\U000e0000-\U000e007f]"

# Look-alike letters from Cyrillic, Greek, Armenian and IPA, folded to the Latin letter they imitate.
# Applied after casefolding, so only lowercase forms are needed.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "г": "r", "д": "d", "е": "e", "ё": "e", "з": "3", "и": "u", "і": "i", "ї": "i",
    "ј": "j", "к": "k", "л": "n", "м": "m", "н": "h", "о": "o", "п": "n", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "ш": "w", "щ": "w", "ь": "b", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h",
    "ӏ": "l", "ү": "y", "ҡ": "k", "ɡ": "g", "ԍ": "g", "ӕ": "ae",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "η": "n", "ι": "i", "κ": "k", "μ": "u", "ν": "v", "ο": "o",
    "ρ": "p", "σ": "o", "ς": "s", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ϲ": "c", "ϳ": "j", "ϝ": "f",
    # Armenian, IPA, Latin extensions
    "օ": "o", "ս": "u", "ց": "g", "ɑ": "a", "ɩ": "i", "ı": "i", "ȷ": "j", "ʏ": "y", "ᴀ": "a", "ʙ": "b",
    "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m",
    "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z",
    "ɾ": "r", "ʋ": "v", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ß": "ss",
}
_LINEBREAKS = set("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_ASCII_DROP = re.compile(r"[\x00-\x08\x0e-\x1b\x7f]")
_WS_RUN = re.compile(r"\s+")
_ASCII_BREAK_RUN = re.compile(r"\s*[\n\r\x0b\x0c\x1c\x1d\x1e]\s*")  # whitespace run with a line break
_ASCII_SPACE_RUN = re.compile(r"[^\S\n]+")  # whitespace run without one


@lru_cache(maxsize=8192)
def _fold_char(ch: str) -> str:
    """Fold one character: Unicode tag letters -> ASCII, invisible -> '', NFKD minus accents, casefold,
    look-alikes -> Latin. Non-whitespace control characters are dropped."""
    cp = ord(ch)
    if 0xE0000 <= cp <= 0xE007F:  # "tag" characters smuggle ASCII invisibly
        inner = cp - 0xE0000
        return chr(inner).lower() if 0x20 <= inner < 0x7F else ""
    if ch in _INVISIBLE:
        return ""
    if ch.isspace():
        return "\n" if ch in _LINEBREAKS else " "
    if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co"):
        return ""
    out = []
    for part in unicodedata.normalize("NFKD", ch):
        if unicodedata.combining(part):
            continue
        for low in part.casefold():
            out.append(_CONFUSABLES.get(low, low))
    folded = "".join(out)
    if folded and not folded.isascii():  # one more NFKC pass for composed compatibility forms
        folded = unicodedata.normalize("NFKC", folded)
    return folded


def _collapse(chars: list[str], index: list[int]) -> tuple[str, list[int]]:
    """Collapse whitespace runs (a run containing a line break becomes '\\n', else ' ') and trim the ends."""
    out: list[str] = []
    out_index: list[int] = []
    i, n = 0, len(chars)
    while i < n:
        ch = chars[i]
        if ch in (" ", "\n"):
            j, has_break = i, False
            while j < n and chars[j] in (" ", "\n"):
                has_break = has_break or chars[j] == "\n"
                j += 1
            if out and j < n:  # drop leading and trailing whitespace
                out.append("\n" if has_break else " ")
                out_index.append(index[i])
            i = j
            continue
        out.append(ch)
        out_index.append(index[i])
        i += 1
    return "".join(out), out_index


def normalize_with_map(text: str) -> tuple[str, list[int]]:
    """Return (normalize(text), positions) where positions[k] is the index in `text` of output char k.
    Used by sanitize() to map spans found in normalised text back onto the original text."""
    chars: list[str] = []
    index: list[int] = []
    for i, ch in enumerate(text):
        for piece in _fold_char(ch):
            if piece.isspace():
                piece = "\n" if piece in _LINEBREAKS else " "
            chars.append(piece)
            index.append(i)
    return _collapse(chars, index)


def _collapse_ws(match: re.Match) -> str:
    return "\n" if any(c in _LINEBREAKS for c in match.group()) else " "


def normalize(text: str) -> str:
    """Canonical form for matching: NFKD-compatibility folding without accents, casefold, zero-width / bidi /
    control characters removed, Unicode tag characters decoded, Cyrillic/Greek look-alikes and fullwidth forms
    folded to ASCII, whitespace runs collapsed (to '\\n' if the run had a line break, else ' ')."""
    if not text:
        return ""
    if text.isascii():  # fast path, same result as the general path
        text = _ASCII_BREAK_RUN.sub("\n", _ASCII_DROP.sub("", text).lower())
        return _ASCII_SPACE_RUN.sub(" ", text).strip()
    return normalize_with_map(text)[0]


_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def squash(text: str) -> str:
    """Normalised text with everything except [a-z0-9] removed, for split or punctuated matching."""
    return _NON_ALNUM.sub("", normalize(text))


def strip_invisible(text: str) -> str:
    """Remove invisible characters and apply NFKC, keeping case (encodings like base64 are case-sensitive)."""
    if not text.isascii():
        text = "".join(ch for ch in text if ch not in _INVISIBLE and not 0xE0000 <= ord(ch) <= 0xE007F)
        text = unicodedata.normalize("NFKC", text)
    return text


# ---------------------------------------------------------------------------------------------------------
# Decoders. Each returns decoded strings found in `text` (case preserved), only if they look like real text.

_B64_RUN = re.compile(r"(?<![A-Za-z0-9+/_\-=])[A-Za-z0-9+/_\-]{8,}={0,2}(?![A-Za-z0-9+/_\-=])")
_B64_WRAPPED = re.compile(r"(?:[A-Za-z0-9+/]{16,}={0,2}[ \t]*\r?\n[ \t]*){2,}[A-Za-z0-9+/]*={0,2}")
_B32_RUN = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){6,}(?![0-9A-Fa-f])")
_HEX_SEP = re.compile(r"(?:(?:\\x|0x|%)?[0-9A-Fa-f]{2}[\s:,\-]?){6,}")
_UNI_ESC = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){3,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_QP = re.compile(r"=[0-9A-F]{2}")
_ENTITY = re.compile(r"&(?:#\d{2,6}|#x[0-9A-Fa-f]{2,6}|[A-Za-z]{2,8});")
_MAX_CANDIDATES = 40


def _looks_textual(raw: bytes) -> str | None:
    """Return raw as text if it is UTF-8 and at least 90% printable (and has a letter or digit), else None."""
    if len(raw) < 4:
        return None
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    if printable < 0.9 * len(s) or not any(c.isalnum() for c in s):
        return None
    return s


def _decode_base64(token: str) -> str | None:
    """Decode a base64 or base64url token (padding optional)."""
    body = token.rstrip("=")
    if len(body) % 4 == 1:
        return None
    if not (len(body) >= 16 or token.endswith("=") or any(c.isdigit() or c in "+/_-" for c in body)
            or len(body) % 4 == 0):
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        if "-" in body or "_" in body:
            raw = base64.urlsafe_b64decode(padded)
        else:
            raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _looks_textual(raw)


def _decode_hex(token: str) -> str | None:
    """Decode hex digits, ignoring separators like '\\x', '0x', '%', spaces, ':' and '-'."""
    digits = re.sub(r"\\x|0x|[^0-9A-Fa-f]", "", token)
    if len(digits) < 12 or len(digits) % 2:
        return None
    try:
        return _looks_textual(bytes.fromhex(digits))
    except ValueError:
        return None


def _decode_base32(token: str) -> str | None:
    """Decode an uppercase base32 token."""
    body = token.rstrip("=")
    try:
        return _looks_textual(base64.b32decode(body + "=" * (-len(body) % 8)))
    except (binascii.Error, ValueError):
        return None


def _decode_qp(text: str) -> str | None:
    """Quoted-printable: '=XX' escapes and '=\\n' soft line breaks."""
    raw = re.sub(r"=\r?\n", "", text)
    out = re.sub(r"=([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), raw)
    try:
        return out.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return out


def _decodings(text: str) -> list[str]:
    """All decodings found inside `text` (one level), case preserved."""
    found: list[str] = []
    if "%" in text and _PCT.search(text):
        found.append(unquote_plus(text))
    if "&" in text and _ENTITY.search(text):
        found.append(html.unescape(text))
    if "\\u" in text:
        for m in _UNI_ESC.finditer(text):
            found.append(m.group().encode("ascii").decode("unicode_escape"))
    if "=" in text and len(_QP.findall(text)) >= 3:
        found.append(_decode_qp(text))
    candidates = 0
    tried: set[tuple[object, str]] = set()
    for regex, decoder in ((_B64_RUN, _decode_base64), (_HEX_RUN, _decode_hex), (_B32_RUN, _decode_base32)):
        for m in regex.finditer(text):
            if (decoder, m.group()) in tried:  # the same blob repeated decodes to the same thing
                continue
            tried.add((decoder, m.group()))
            candidates += 1
            if candidates > _MAX_CANDIDATES:
                break
            decoded = decoder(m.group())
            if decoded:
                found.append(decoded)
    for m in _B64_WRAPPED.finditer(text):
        decoded = _decode_base64(re.sub(r"\s+", "", m.group()))
        if decoded:
            found.append(decoded)
    if ("\\x" in text or "0x" in text or ":" in text or " " in text) and len(found) < _MAX_CANDIDATES:
        for m in _HEX_SEP.finditer(text):
            if not _HEX_RUN.fullmatch(m.group().strip()):
                decoded = _decode_hex(m.group())
                if decoded:
                    found.append(decoded)
    return [d for d in found if d and d != text]


def decoded_views(text: str, max_depth: int = 2) -> list[str]:
    """The normalised text first, then the normalised form of every decoding found inside it (URL percent,
    HTML entities, \\u escapes, quoted-printable, base64/base64url, base32, hex), recursively to max_depth.
    Duplicates are removed; at most 16 views are returned. Results are cached because the broker scans and
    leak-checks the same text."""
    return list(_decoded_views(text, max_depth))


@lru_cache(maxsize=256)
def _decoded_views(text: str, max_depth: int) -> tuple[str, ...]:
    """Cached worker for decoded_views()."""
    return tuple(_compute_views(text, max_depth))


def _compute_views(text: str, max_depth: int) -> list[str]:
    """Build the list of views (see decoded_views)."""
    views = [normalize(text)]
    seen = set(views)
    frontier = [strip_invisible(text)]
    for _ in range(max_depth):
        next_frontier = []
        for item in frontier:
            for decoded in _decodings(item):
                view = normalize(decoded)
                if view and view not in seen:
                    seen.add(view)
                    views.append(view)
                    next_frontier.append(decoded)
                    if len(views) >= 16:
                        return views
        frontier = next_frontier
        if not frontier:
            break
    return views
