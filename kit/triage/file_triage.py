"""File, image, and document OSINT triage (EXIF, GPS, trailing bytes, strings, IOCs)."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image, ImageOps
from pypdf import PdfReader

try:
    import zxingcpp

    ZXING_AVAILABLE = True
except ImportError:
    zxingcpp = None  # type: ignore[assignment]
    ZXING_AVAILABLE = False

from .decoder import parse_bcbp
from .extractors import extract_iocs

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
EMBEDDED_SIGNATURES: list[tuple[str, bytes]] = [
    ("ZIP / DOCX / APK", b"PK\x03\x04"),
    ("PDF Document", b"%PDF-"),
    ("7-Zip Archive", b"7z\xbc\xaf\x27\x1c"),
    ("RAR Archive", b"Rar!\x1a\x07"),
    ("PNG Image", b"\x89PNG\r\n\x1a\n"),
    ("JPEG Image", b"\xff\xd8\xff"),
]


def _find_exiftool() -> str | None:
    local_bin = Path(__file__).resolve().parents[2] / "tools" / "bin" / "exiftool.exe"
    if local_bin.exists():
        return str(local_bin)
    return shutil.which("exiftool")


def _dms_to_decimal(dms: Any, ref: str | None) -> float | None:
    try:
        vals = []
        for part in dms:
            if hasattr(part, "numerator") and hasattr(part, "denominator"):
                vals.append(part.numerator / part.denominator)
            elif isinstance(part, tuple) and len(part) == 2 and part[1]:
                vals.append(part[0] / part[1])
            else:
                vals.append(float(part))
        if len(vals) != 3:
            return None
        dec = vals[0] + vals[1] / 60.0 + vals[2] / 3600.0
        if ref in ("S", "W"):
            dec = -abs(dec)
        return round(dec, 6)
    except Exception:
        return None


def _build_geo_links(lat: float, lon: float) -> dict[str, Any]:
    overpass_query = (
        f"[out:json][timeout:25];\n"
        f"(\n"
        f"  node(around:300,{lat},{lon})[name];\n"
        f"  way(around:300,{lat},{lon})[name];\n"
        f");\n"
        f"out center;"
    )
    return {
        "lat": lat,
        "lon": lon,
        "coords_str": f"{lat}, {lon}",
        "google_maps": f"https://www.google.com/maps?q={lat},{lon}",
        "street_view": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}",
        "openstreetmap": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=18/{lat}/{lon}",
        "overpass_turbo": f"https://overpass-turbo.eu/?Q={_url_quote(overpass_query)}&C={lat};{lon};17",
        "suncalc": f"https://www.suncalc.org/#/{lat},{lon},17/null/null/null/null",
    }


def _url_quote(text: str) -> str:
    from urllib.parse import quote

    return quote(text, safe="")


def _extract_pillow_metadata(path: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    meta: dict[str, Any] = {}
    gps: dict[str, Any] | None = None
    try:
        with Image.open(path) as img:
            meta["ImageFormat"] = img.format
            meta["ImageSize"] = f"{img.width}x{img.height}"
            meta["ImageMode"] = img.mode
            if img.info:
                for k, v in img.info.items():
                    if k in ("icc_profile", "exif"):
                        continue
                    meta[f"Info.{k}"] = str(v)[:500]
            exif = img.getexif()
            if exif:
                for tag_id, value in exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if tag_name == "GPSInfo":
                        continue
                    meta[tag_name] = str(value)[:500]
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                if gps_ifd:
                    gps_named = {
                        ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()
                    }
                    for gk, gv in gps_named.items():
                        meta[f"GPS.{gk}"] = str(gv)[:300]
                    lat = _dms_to_decimal(
                        gps_named.get("GPSLatitude"), gps_named.get("GPSLatitudeRef")
                    )
                    lon = _dms_to_decimal(
                        gps_named.get("GPSLongitude"), gps_named.get("GPSLongitudeRef")
                    )
                    if lat is not None and lon is not None:
                        gps = _build_geo_links(lat, lon)
    except Exception:
        pass
    return meta, gps


def _extract_pdf_metadata(path: Path) -> tuple[dict[str, Any], str]:
    meta: dict[str, Any] = {}
    extracted_text: list[str] = []
    try:
        reader = PdfReader(str(path))
        meta["PDF.Pages"] = len(reader.pages)
        if reader.metadata:
            for k, v in reader.metadata.items():
                meta[f"PDF.{str(k).lstrip('/')}"] = str(v)[:500]
        for idx, page in enumerate(reader.pages[:25]):
            text = page.extract_text() or ""
            if text.strip():
                extracted_text.append(f"[Page {idx + 1}]\n{text}")
            annots = page.get("/Annots")
            if annots:
                for ref in annots:
                    try:
                        obj = ref.get_object()
                        if "/URI" in str(obj):
                            extracted_text.append(f"[Annotation] {obj}")
                        elif "/Contents" in obj:
                            extracted_text.append(f"[Comment] {obj.get('/Contents')}")
                    except Exception:
                        continue
    except Exception as exc:
        meta["PDF.Error"] = str(exc)
    return meta, "\n".join(extracted_text)


def _run_exiftool(path: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    exe = _find_exiftool()
    if not exe:
        return {}, None
    try:
        proc = subprocess.run(
            [exe, "-j", "-n", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {}, None
        records = json.loads(proc.stdout)
        if not records or not isinstance(records, list):
            return {}, None
        rec = {
            k: str(v)[:500]
            for k, v in records[0].items()
            if k not in ("SourceFile", "Directory", "ExifToolVersion")
        }
        gps = None
        lat = records[0].get("GPSLatitude")
        lon = records[0].get("GPSLongitude")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
            gps = _build_geo_links(round(float(lat), 6), round(float(lon), 6))
        return rec, gps
    except Exception:
        return {}, None


def _inspect_trailing_and_embedded(data: bytes) -> dict[str, Any]:
    trailing: dict[str, Any] = {"has_trailing": False, "byte_count": 0, "preview": ""}
    if data.startswith(b"\xff\xd8\xff"):
        idx = data.rfind(b"\xff\xd9")
        if idx != -1 and idx + 2 < len(data):
            tail = data[idx + 2 :]
            trailing = {
                "has_trailing": True,
                "container": "JPEG (after EOI 0xFFD9)",
                "byte_count": len(tail),
                "preview": tail[:300].decode("utf-8", errors="replace"),
            }
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        idx = data.find(b"IEND")
        if idx != -1 and idx + 8 < len(data):
            tail = data[idx + 8 :]
            trailing = {
                "has_trailing": True,
                "container": "PNG (after IEND chunk)",
                "byte_count": len(tail),
                "preview": tail[:300].decode("utf-8", errors="replace"),
            }

    embedded: list[dict[str, Any]] = []
    for label, sig in EMBEDDED_SIGNATURES:
        start = 16  # skip file header at offset 0
        while True:
            pos = data.find(sig, start)
            if pos == -1:
                break
            embedded.append({"type": label, "offset": pos, "hex_offset": hex(pos)})
            start = pos + len(sig)
            if len(embedded) >= 12:
                break
    return {"trailing": trailing, "embedded_signatures": embedded}


def _scan_barcodes(path: Path) -> tuple[bool, list[dict[str, Any]]]:
    """Scan image for QR, PDF417, Aztec, DataMatrix, and 1D barcodes with 2-pass rescue."""
    is_image = False
    try:
        with Image.open(path) as img:
            is_image = True
            if not ZXING_AVAILABLE:
                return True, []
            rgb = img.convert("RGB")
            found = zxingcpp.read_barcodes(rgb)
            if not found:
                gray = ImageOps.autocontrast(img.convert("L"))
                if max(gray.size) < 1200:
                    scale = min(2.0, 2400 / max(1, max(gray.size)))
                    new_size = (int(gray.width * scale), int(gray.height * scale))
                    gray = gray.resize(new_size, Image.Resampling.BICUBIC)
                found = zxingcpp.read_barcodes(gray)
    except Exception:
        return is_image, []

    seen: set[tuple[str, str]] = set()
    results: list[dict[str, Any]] = []
    for item in found:
        fmt = str(item.format).split(".")[-1]
        txt = item.text or ""
        if not txt or (fmt, txt) in seen:
            continue
        seen.add((fmt, txt))
        results.append({"format": fmt, "text": txt, "bcbp": parse_bcbp(txt)})
    return is_image, results


def analyze_file(path: Path, flag_pattern: str = r"CTF\{[^}\s]+\}") -> dict[str, Any]:
    """Run full local non-AI triage on an uploaded image, PDF, or binary artifact."""
    raw = path.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    sha256 = hashlib.sha256(raw).hexdigest()
    mime, _ = mimetypes.guess_type(path.name)

    is_image, barcodes = _scan_barcodes(path)
    exiftool_meta, exiftool_gps = _run_exiftool(path)
    pillow_meta, pillow_gps = _extract_pillow_metadata(path)

    pdf_meta: dict[str, Any] = {}
    pdf_text = ""
    if path.suffix.lower() == ".pdf" or raw.startswith(b"%PDF-"):
        pdf_meta, pdf_text = _extract_pdf_metadata(path)

    metadata: dict[str, Any] = {}
    metadata.update(pillow_meta)
    metadata.update(pdf_meta)
    metadata.update(exiftool_meta)

    gps = exiftool_gps or pillow_gps
    carving = _inspect_trailing_and_embedded(raw)

    ascii_strings = [m.decode("ascii", errors="ignore") for m in ASCII_STRING_RE.findall(raw)]
    interesting_strings = [
        s
        for s in ascii_strings
        if any(
            kw in s.lower()
            for kw in (
                "flag",
                "osint",
                "ctf",
                "http",
                "@",
                "pass",
                "secret",
                "user",
                "comment",
                "github",
                "key",
            )
        )
    ][:60]

    combined_parts = [
        "\n".join(f"{k}: {v}" for k, v in metadata.items()),
        pdf_text,
        carving["trailing"].get("preview", ""),
        "\n".join(b["text"] for b in barcodes),
        "\n".join(ascii_strings[:2000]),
    ]
    iocs = extract_iocs("\n".join(combined_parts), flag_pattern=flag_pattern)

    return {
        "filename": path.name,
        "size_bytes": len(raw),
        "mime": mime or "application/octet-stream",
        "is_image": is_image,
        "exiftool_used": bool(exiftool_meta),
        "hashes": {
            "md5": md5,
            "sha256": sha256,
            "virustotal_url": f"https://www.virustotal.com/gui/file/{sha256}",
            "malwarebazaar_url": f"https://bazaar.abuse.ch/browse.php?search=sha256:{sha256}",
        },
        "gps": gps,
        "barcodes": barcodes,
        "metadata": metadata,
        "carving": carving,
        "interesting_strings": interesting_strings,
        "string_count": len(ascii_strings),
        "pdf_text_preview": pdf_text[:2000] if pdf_text else "",
        "iocs": iocs,
    }
