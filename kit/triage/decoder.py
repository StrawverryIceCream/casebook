"""Offline multi-decoder, Caesar scan, JWT parser, hash identifier, and homoglyph detector."""

from __future__ import annotations

import base64
import codecs
from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any
from urllib.parse import unquote

from .extractors import _compile_flag_regex

ZERO_WIDTH_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BOM / ZWNBSP",
    "\u2060": "WORD JOINER",
}


def _caesar_shift(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _identify_hash(raw: str) -> list[str]:
    s = raw.strip()
    if s.startswith(("$2a$", "$2b$", "$2y$")) and len(s) == 60:
        return ["bcrypt"]
    if re.fullmatch(r"[a-fA-F0-9]+", s):
        length_map = {
            32: ["MD5", "NTLM"],
            40: ["SHA-1", "Tor relay fingerprint"],
            56: ["SHA-224"],
            64: ["SHA-256"],
            96: ["SHA-384"],
            128: ["SHA-512"],
        }
        return length_map.get(len(s), [])
    return []


def _decode_jwt(raw: str) -> dict[str, Any] | None:
    parts = raw.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        decoded_parts = []
        for p in parts[:2]:
            padded = p + "=" * (-len(p) % 4)
            decoded_parts.append(json.loads(base64.urlsafe_b64decode(padded).decode("utf-8")))
        return {"header": decoded_parts[0], "payload": decoded_parts[1]}
    except Exception:
        return None


BCBP_FLEX_RE = re.compile(
    r"^M(?P<legs>[1-9])(?P<name>[A-Z0-9 .'-]+/[A-Z0-9 .'-]+?)\s+"
    r"(?:E(?=[A-Z0-9]{5,7}\s)|(?=[A-Z0-9]{5,7}\s))?(?P<pnr>[A-Z0-9]{5,7})\s+"
    r"(?P<origin>[A-Z]{3})(?P<dest>[A-Z]{3})(?P<carrier>[A-Z0-9]{2,3})\s+"
    r"(?P<flight>[0-9]{1,5}[A-Z]?)\s+(?P<julian>[0-9]{3})(?P<cabin>[A-Z])"
    r"(?P<seat>[0-9]{3}[A-Z]|[A-Z0-9]{2,4})(?:\s+(?P<seq>[0-9A-Z]{4,5}))?"
)


def _format_julian_hint(julian_str: str) -> str:
    try:
        day_num = int(julian_str)
        if not 1 <= day_num <= 366:
            return ""
        non_leap = datetime(2025, 1, 1) + timedelta(days=day_num - 1)
        leap = datetime(2024, 1, 1) + timedelta(days=day_num - 1)
        if non_leap.strftime("%b %d") == leap.strftime("%b %d"):
            return non_leap.strftime("%b %d")
        return f"{non_leap.strftime('%b %d')} (non-leap) / {leap.strftime('%b %d')} (leap)"
    except Exception:
        return ""


def _normalize_bcbp_name(raw_name: str) -> str:
    clean = " ".join(raw_name.strip().split())
    if "/" in clean:
        last, first = clean.split("/", 1)
        return f"{first.strip()} {last.strip()}".strip()
    return clean


def parse_bcbp(raw: str) -> dict[str, Any] | None:
    """Parse IATA Resolution 792 Bar Coded Boarding Pass (BCBP) strings."""
    s = (raw or "").strip()
    if len(s) < 44 or not s.startswith("M") or not s[1:2].isdigit():
        return None

    # Try strict IATA fixed-width slice first
    if (
        len(s) >= 54
        and s[30:36].isalpha()
        and s[30:36].isupper()
        and s[44:47].isdigit()
    ):
        name_raw = s[2:22].strip()
        pnr = s[23:30].strip()
        origin = s[30:33]
        dest = s[33:36]
        carrier = s[36:39].strip()
        flight = s[39:44].strip()
        julian = s[44:47]
        cabin = s[47:48]
        seat_raw = s[48:52].strip()
        seq = s[52:57].strip() if len(s) >= 57 else ""
    else:
        m = BCBP_FLEX_RE.match(s)
        if not m:
            return None
        name_raw = m.group("name").strip()
        pnr = m.group("pnr").strip()
        origin = m.group("origin")
        dest = m.group("dest")
        carrier = m.group("carrier").strip()
        flight = m.group("flight").strip()
        julian = m.group("julian")
        cabin = m.group("cabin")
        seat_raw = m.group("seat").strip()
        seq = (m.group("seq") or "").strip()

    seat = seat_raw.lstrip("0") or seat_raw
    return {
        "legs": s[1],
        "passenger_raw": name_raw,
        "passenger_name": _normalize_bcbp_name(name_raw),
        "pnr": pnr,
        "origin": origin,
        "destination": dest,
        "route": f"{origin} -> {dest}",
        "carrier": carrier,
        "flight_number": flight,
        "julian_day": julian,
        "date_hint": _format_julian_hint(julian),
        "cabin_class": cabin,
        "seat_raw": seat_raw,
        "seat": seat,
        "checkin_seq": seq,
    }


def _detect_stego_unicode(raw: str) -> dict[str, Any]:
    zw_found = [name for ch, name in ZERO_WIDTH_CHARS.items() if ch in raw]
    non_ascii = [
        {"char": ch, "codepoint": f"U+{ord(ch):04X}"}
        for ch in raw
        if ord(ch) > 127 and ch not in ZERO_WIDTH_CHARS
    ]
    # Deduplicate non-ascii
    seen = set()
    unique_non_ascii = []
    for item in non_ascii:
        if item["codepoint"] not in seen:
            seen.add(item["codepoint"])
            unique_non_ascii.append(item)
    return {
        "zero_width": zw_found,
        "non_ascii_homoglyphs": unique_non_ascii[:25],
    }


def decode_text(raw: str, flag_pattern: str = r"CTF\{[^}\s]+\}") -> dict[str, Any]:
    """Run all standard CTF offline decoders and flag matching on input text."""
    text = raw or ""
    stripped = text.strip()
    flag_re = _compile_flag_regex(flag_pattern)
    results: list[dict[str, Any]] = []

    def add_result(method: str, value: str) -> None:
        if not value or value == stripped:
            return
        matched = bool(flag_re.search(value))
        results.append({"method": method, "output": value, "flag_match": matched})

    # Base64 standard & URL-safe
    for label, fn in (
        ("Base64", lambda s: base64.b64decode(s + "=" * (-len(s) % 4))),
        ("Base64 URL-safe", lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))),
        ("Base32", lambda s: base64.b32decode(s.upper() + "=" * (-len(s) % 8))),
    ):
        try:
            decoded = fn(re.sub(r"\s+", "", stripped)).decode("utf-8", errors="strict")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                add_result(label, decoded)
        except Exception:
            pass

    # Hex
    hex_clean = re.sub(r"[\s:0x\\x]+", "", stripped)
    if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
        try:
            decoded = bytes.fromhex(hex_clean).decode("utf-8", errors="strict")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                add_result("Hex → UTF-8", decoded)
        except Exception:
            pass

    # URL decode
    if "%" in stripped:
        try:
            add_result("URL Decode", unquote(stripped))
        except Exception:
            pass

    # ROT13
    add_result("ROT13", codecs.decode(stripped, "rot_13"))

    # Reverse
    add_result("Reversed", stripped[::-1])

    # Binary (8-bit groups)
    bin_tokens = stripped.split()
    if bin_tokens and all(re.fullmatch(r"[01]{8}", t) for t in bin_tokens):
        try:
            add_result("Binary (8-bit)", "".join(chr(int(t, 2)) for t in bin_tokens))
        except Exception:
            pass

    # Decimal ASCII
    dec_tokens = re.split(r"[\s,]+", stripped)
    if len(dec_tokens) >= 3 and all(t.isdigit() and 32 <= int(t) <= 126 for t in dec_tokens):
        add_result("Decimal ASCII", "".join(chr(int(t)) for t in dec_tokens))

    # JWT
    jwt_data = _decode_jwt(stripped)
    if jwt_data:
        add_result("JWT Decoded", json.dumps(jwt_data, indent=2))

    # Caesar sweep (keep shifts that match flag regex or common English / readable prefix)
    caesar_hits = []
    for shift in range(1, 26):
        shifted = _caesar_shift(stripped, shift)
        if flag_re.search(shifted):
            caesar_hits.append({"shift": shift, "output": shifted, "flag_match": True})
        elif shift in (3, 7, 13):
            caesar_hits.append({"shift": shift, "output": shifted, "flag_match": False})

    # Snowflake ID hint (17-19 digit Discord / X ID)
    snowflake = None
    if re.fullmatch(r"\d{17,19}", stripped):
        sid = int(stripped)
        x_ms = (sid >> 22) + 1288834974657
        discord_ms = (sid >> 22) + 1420070400000
        snowflake = {
            "x_twitter_utc": datetime.fromtimestamp(x_ms / 1000, tz=timezone.utc).isoformat(),
            "discord_utc": datetime.fromtimestamp(discord_ms / 1000, tz=timezone.utc).isoformat(),
        }

    return {
        "results": results,
        "caesar_hits": caesar_hits,
        "hash_types": _identify_hash(stripped),
        "unicode_stego": _detect_stego_unicode(text),
        "snowflake": snowflake,
        "bcbp": parse_bcbp(stripped),
    }
