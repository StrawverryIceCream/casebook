"""End-to-end verification suite for Casebook."""

from __future__ import annotations

import base64
import io
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import ExifTags, Image, TiffImagePlugin
import zxingcpp

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kit.app import SESSIONS_DIR, app
from kit.triage.domain_triage import _detect_parking


def _make_test_jpeg() -> bytes:
    img = Image.new("RGB", (64, 64), color=(30, 40, 50))
    exif = Image.Exif()
    exif[ExifTags.Base.ImageDescription] = "analyst@example.org"
    exif[ExifTags.Base.Make] = "TestCam"
    # GPS IFD: 37 deg 46 min 29.64 sec N, 122 deg 25 min 9.84 sec W (37.7749, -122.4194)
    R = TiffImagePlugin.IFDRational
    exif[ExifTags.IFD.GPSInfo] = {
        1: "N",
        2: (R(37, 1), R(46, 1), R(2964, 100)),
        3: "W",
        4: (R(122, 1), R(25, 1), R(984, 100)),
    }
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue() + b"\nCTF{exif_trailing_test}\n"


def _make_test_qr_png() -> bytes:
    barcode = zxingcpp.create_barcode("CTF{qr_scan_ok}", zxingcpp.BarcodeFormat.QRCode)
    zimg = zxingcpp.write_barcode_to_image(barcode, scale=4)
    mv = memoryview(zimg)
    pil = Image.frombytes("L", (mv.shape[1], mv.shape[0]), mv.tobytes())
    buf = io.BytesIO()
    pil.save(buf, format="PNG")
    return buf.getvalue()


def main() -> int:
    client = TestClient(app)

    # 1. Static & status routes
    for path in ("/", "/static/styles.css", "/static/app.js", "/api/playbook"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"
    print("[PASS] Static assets and playbook served (200)")

    r_status = client.get("/api/tools/status")
    assert r_status.status_code == 200
    status_json = r_status.json()
    assert "python_fallbacks" in status_json
    assert "ffmpeg" in status_json
    assert status_json["zxing"] is True
    print(f"[PASS] Tools status: {status_json}")

    # 2. Session CRUD & persistence
    r_create = client.post("/api/sessions", json={"title": "Verify #1", "difficulty": "easy"})
    assert r_create.status_code == 200
    sess = r_create.json()
    sid = sess["id"]
    sess_file = SESSIONS_DIR / f"{sid}.json"
    assert sess_file.exists(), "Session JSON was not persisted"

    r_list = client.get("/api/sessions")
    assert any(x["id"] == sid for x in r_list.json())

    sess["notes"] = "Verified pivot note"
    sess["flag_value"] = "CTF{verify_ok}"
    r_put = client.put(f"/api/sessions/{sid}", json=sess)
    assert r_put.status_code == 200 and r_put.json()["flag_value"] == "CTF{verify_ok}"

    r_exp = client.get(f"/api/sessions/{sid}/export")
    assert r_exp.status_code == 200 and "CTF{verify_ok}" in r_exp.text

    # 3. File triage with EXIF GPS + comment + trailing flag
    jpeg_bytes = _make_test_jpeg()
    r_file = client.post(
        "/api/triage/file",
        data={"session_id": sid, "flag_pattern": r"CTF\{[^}\s]+\}"},
        files={"file": ("evidence.jpg", jpeg_bytes, "image/jpeg")},
    )
    assert r_file.status_code == 200, r_file.text
    fdata = r_file.json()
    assert fdata["gps"] is not None, f"GPS missing: {fdata}"
    assert abs(fdata["gps"]["lat"] - 37.7749) < 0.001
    assert abs(fdata["gps"]["lon"] - (-122.4194)) < 0.001
    assert fdata["carving"]["trailing"]["has_trailing"] is True
    assert "CTF{exif_trailing_test}" in fdata["iocs"]["flags"]
    assert "analyst@example.org" in fdata["iocs"]["emails"]
    print(
        f"[PASS] File triage: GPS={fdata['gps']['coords_str']}, "
        f"flags={fdata['iocs']['flags']}, emails={fdata['iocs']['emails']}"
    )

    # 3b. Demo file endpoint
    r_demo = client.post(
        "/api/triage/file/demo",
        json={"session_id": sid, "flag_pattern": r"CTF\{[^}\s]+\}"},
    )
    assert r_demo.status_code == 200, r_demo.text
    demo_data = r_demo.json()
    assert demo_data["gps"] is not None and abs(demo_data["gps"]["lat"] - 37.7749) < 0.001
    assert abs(demo_data["gps"]["lon"] - (-122.4194)) < 0.001
    assert "CTF{exif_and_trailing_demo}" in demo_data["iocs"]["flags"]
    assert "analyst@example.org" in demo_data["iocs"]["emails"]
    print(f"[PASS] Demo file triage: flags={demo_data['iocs']['flags']}")

    # 3c. QR barcode triage + file serving
    qr_bytes = _make_test_qr_png()
    r_qr = client.post(
        "/api/triage/file",
        data={"session_id": sid, "flag_pattern": r"CTF\{[^}\s]+\}"},
        files={"file": ("qr_clue.png", qr_bytes, "image/png")},
    )
    assert r_qr.status_code == 200, r_qr.text
    qr_data = r_qr.json()
    assert qr_data["is_image"] is True
    assert any(b["text"] == "CTF{qr_scan_ok}" for b in qr_data["barcodes"]), qr_data["barcodes"]
    assert "CTF{qr_scan_ok}" in qr_data["iocs"]["flags"]
    r_served = client.get(qr_data["file_url"])
    assert r_served.status_code == 200
    print(f"[PASS] QR barcode triage and file serving: {qr_data['barcodes']}")

    # Cleanup session
    r_del = client.delete(f"/api/sessions/{sid}")
    assert r_del.status_code == 200 and not sess_file.exists()
    print("[PASS] Session CRUD and cleanup")

    # 4. Decoder verification (Base64, Hex, ROT13, JWT, IATA BCBP)
    b64_flag = base64.b64encode(b"CTF{decoded_ok}").decode()
    r_b64 = client.post("/api/decode", json={"text": b64_flag})
    assert r_b64.status_code == 200
    assert any(x["output"] == "CTF{decoded_ok}" and x["flag_match"] for x in r_b64.json()["results"])

    hex_flag = b"CTF{hex_ok}".hex()
    r_hex = client.post("/api/decode", json={"text": hex_flag})
    assert any(x["output"] == "CTF{hex_ok}" and x["flag_match"] for x in r_hex.json()["results"])

    r_rot = client.post("/api/decode", json={"text": "PGS{ebg13_bx}"})
    assert any(x["output"] == "CTF{rot13_ok}" and x["flag_match"] for x in r_rot.json()["results"])

    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"flag":"CTF{jwt_ok}"}').decode().rstrip("=")
    r_jwt = client.post("/api/decode", json={"text": f"{jwt_hdr}.{jwt_pay}.sig"})
    assert any("CTF{jwt_ok}" in x["output"] and x["flag_match"] for x in r_jwt.json()["results"])

    r_bcbp = client.post(
        "/api/decode",
        json={"text": "M1CHEN/MICHAEL    EONKMIF LAXPVGAA 0183 160F003D 0120"},
    )
    assert r_bcbp.status_code == 200
    bcbp = r_bcbp.json()["bcbp"]
    assert bcbp is not None
    assert bcbp["passenger_name"] == "MICHAEL CHEN"
    assert bcbp["origin"] == "LAX"
    assert bcbp["destination"] == "PVG"
    assert bcbp["seat"] == "3D"
    print("[PASS] Decoder (Base64, Hex, ROT13, JWT, IATA BCBP)")

    # 5. Domain triage & parking detector verification
    assert _detect_parking({"NS": ["NS1.SEDOPARKING.COM"]}, {}) == "Sedo Parking"
    assert _detect_parking({"NS": ["ns1.example.com"]}, {}) is None
    r_dom = client.post("/api/triage/domain", json={"target": "example.com", "fetch_http": False})
    assert r_dom.status_code == 200, r_dom.text
    ddata = r_dom.json()
    assert "A" in ddata["dns"] or "NS" in ddata["dns"], f"Unexpected DNS output: {ddata['dns']}"
    print(f"[PASS] Domain triage (example.com) and parking detector: DNS keys={list(ddata['dns'].keys())}")

    print("\nALL VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
