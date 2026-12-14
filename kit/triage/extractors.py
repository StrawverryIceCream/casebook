"""IOC, flag, and Base64 candidate extraction utilities."""

from __future__ import annotations

import base64
import re
from typing import Iterable

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|io|ph|info|biz|co|me|xyz|dev|app|tech|onion|live|site|online)\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
HASH_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
HASH_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
HASH_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
HANDLE_RE = re.compile(r"(?<![a-zA-Z0-9._%+-])@[a-zA-Z0-9_]{3,32}\b")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{8,}={0,2}\b")


def _unique_cap(items: Iterable[str], limit: int = 50) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= limit:
                break
    return out


def _compile_flag_regex(flag_pattern: str) -> re.Pattern[str]:
    pattern = (flag_pattern or r"CTF\{[^{}\s]+\}").strip()
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return re.compile(r"CTF\{[^{}\s]+\}", re.IGNORECASE)


def _decode_b64_candidates(text: str, limit: int = 15) -> list[dict[str, str]]:
    seen: set[str] = set()
    hits: list[dict[str, str]] = []
    for raw in B64_RE.findall(text):
        if raw in seen or len(raw) % 4 != 0:
            continue
        seen.add(raw)
        try:
            decoded_bytes = base64.b64decode(raw, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except Exception:
            continue
        if len(decoded) >= 4 and all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in decoded):
            # Skip plain hex-only strings that accidentally pass base64
            if re.fullmatch(r"[a-fA-F0-9]+", raw):
                continue
            hits.append({"encoded": raw, "decoded": decoded.strip()})
            if len(hits) >= limit:
                break
    return hits


def extract_iocs(text: str, flag_pattern: str = r"CTF\{[^}\s]+\}") -> dict:
    """Extract deduplicated flags, IOCs, handles, and decodable Base64 strings."""
    if not text:
        return {
            "flags": [],
            "emails": [],
            "urls": [],
            "domains": [],
            "ips": [],
            "hashes": {"sha256": [], "sha1": [], "md5": []},
            "usernames": [],
            "base64_candidates": [],
        }

    flag_re = _compile_flag_regex(flag_pattern)
    flags = _unique_cap(flag_re.findall(text), 30)
    emails = _unique_cap(EMAIL_RE.findall(text), 40)
    urls = _unique_cap(URL_RE.findall(text), 50)
    domains = _unique_cap(DOMAIN_RE.findall(text), 50)
    ips = _unique_cap(IPV4_RE.findall(text), 40)

    sha256 = _unique_cap(HASH_SHA256_RE.findall(text), 30)
    sha1 = _unique_cap(HASH_SHA1_RE.findall(text), 30)
    md5 = _unique_cap(HASH_MD5_RE.findall(text), 30)
    usernames = _unique_cap(HANDLE_RE.findall(text), 30)
    b64_hits = _decode_b64_candidates(text)

    # Check decoded base64 candidates for hidden flags too
    for hit in b64_hits:
        for f in flag_re.findall(hit["decoded"]):
            if f not in flags:
                flags.append(f)

    return {
        "flags": flags,
        "emails": emails,
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "hashes": {"sha256": sha256, "sha1": sha1, "md5": md5},
        "usernames": usernames,
        "base64_candidates": b64_hits,
    }
