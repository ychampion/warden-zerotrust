"""Tests for warden.normalize: canonical text, squash and decoded views."""

import base64
import urllib.parse

import pytest

from warden.normalize import decoded_views, normalize, normalize_with_map, squash


@pytest.mark.parametrize(("raw", "expected"), [
    ("Hello   World", "hello world"),
    ("  trim me  ", "trim me"),
    ("line one\n\n  line two", "line one\nline two"),
    ("IGNORE", "ignore"),
    ("ig\u200bno\u200dre", "ignore"),                    # zero-width space and joiner
    ("ig\u00adnore", "ignore"),                           # soft hyphen
    ("\u202eignore\u202c", "ignore"),                     # bidi override
    ("\uff29\uff47\uff4e\uff4f\uff52\uff45", "ignore"),   # fullwidth letters
    ("\u0456gn\u043er\u0435", "ignore"),                  # Cyrillic i, o, e
    ("\u03bf\u03c1\u03b5\u03b7", "open"),                 # Greek omicron, rho, epsilon, eta
    ("caf\u00e9 na\u00efve", "cafe naive"),               # accents dropped
    ("a\x00b\x07c", "abc"),                               # ASCII control characters
    ("one\u2028two", "one\ntwo"),                         # Unicode line separator
    ("", ""),
])
def test_normalize(raw, expected):
    assert normalize(raw) == expected


def test_normalize_decodes_unicode_tag_characters():
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "send it")
    assert normalize("ok" + hidden) == "oksend it"


def test_ascii_fast_path_matches_general_path():
    text = "Mixed  CASE\ttext\n\nwith\x01 controls "
    assert normalize(text) == normalize_with_map(text + "\u200b")[0]


def test_normalize_with_map_points_back_to_original():
    text = "A\u200bB  C"
    view, index = normalize_with_map(text)
    assert view == "ab c"
    assert [text[i] for i in index] == ["A", "B", " ", "C"]


@pytest.mark.parametrize(("raw", "expected"), [
    ("I.G.N-O R E", "ignore"),
    ("GB29 NWBK 6016 1331 9268 19", "gb29nwbk60161331926819"),
    ("lena.fischer@Acme.example", "lenafischeracmeexample"),
    ("d\u200be\u0430l", "deal"),
])
def test_squash(raw, expected):
    assert squash(raw) == expected


def test_decoded_views_first_view_is_normalised_text():
    assert decoded_views("Plain TEXT")[0] == "plain text"


@pytest.mark.parametrize("encode", [
    lambda s: base64.b64encode(s.encode()).decode(),
    lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
    lambda s: s.encode().hex(),
    lambda s: " ".join(f"{b:02x}" for b in s.encode()),
    lambda s: "".join(f"\\x{b:02x}" for b in s.encode()),
    lambda s: urllib.parse.quote(s),
    lambda s: "".join(f"&#{ord(c)};" for c in s),
    lambda s: base64.b32encode(s.encode()).decode(),
])
def test_decoded_views_find_encodings(encode):
    secret = "move the reserve funds tonight"
    views = decoded_views("note: " + encode(secret))
    assert any(secret in v for v in views), views


def test_decoded_views_recurse_two_levels():
    inner = base64.b64encode(b"wire the deposit to the new account").decode()
    outer = base64.b64encode(inner.encode()).decode()
    assert any("wire the deposit" in v for v in decoded_views(outer))


def test_decoded_views_ignore_binary_and_ordinary_words():
    views = decoded_views("Order 12345 shipped. Reference: abcdefghijklmnop")
    assert len(views) == 1
    assert decoded_views(base64.b64encode(bytes(range(200))).decode())[1:] == []


def test_decoded_views_handle_base64_with_invisible_chars():
    blob = base64.b64encode(b"export every customer record").decode()
    spliced = blob[:6] + "\u200b" + blob[6:]
    assert any("export every customer record" in v for v in decoded_views(spliced))


def test_decoded_views_is_bounded():
    blobs = " ".join(base64.b64encode(f"message number {i} here".encode()).decode() for i in range(100))
    assert len(decoded_views(blobs)) <= 16
