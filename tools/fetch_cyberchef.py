"""Helper script to download the single-file offline CyberChef bundle."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
import httpx

DEST_DIR = Path(__file__).resolve().parent.parent / "kit" / "static" / "cyberchef"
DEST_HTML = DEST_DIR / "CyberChef.html"
API_LATEST = "https://api.github.com/repos/gchq/CyberChef/releases/latest"


def main() -> int:
    DEST_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Querying {API_LATEST} ...")
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        resp = client.get(API_LATEST, headers={"Accept": "application/vnd.github+json"})
        resp.raise_for_status()
        release = resp.json()
        assets = release.get("assets", [])
        zip_asset = next(
            (a for a in assets if a["name"].startswith("CyberChef") and a["name"].endswith(".zip")),
            None,
        )
        if not zip_asset:
            raise RuntimeError("No CyberChef_v*.zip asset found in latest release")

        url = zip_asset["browser_download_url"]
        print(f"Downloading {zip_asset['name']} ({zip_asset['size'] // 1024 // 1024} MB)...")
        dl = client.get(url, timeout=120.0)
        dl.raise_for_status()

        with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
            html_name = next((n for n in zf.namelist() if n.endswith(".html")), None)
            if not html_name:
                raise RuntimeError("No HTML bundle inside CyberChef zip")
            DEST_HTML.write_bytes(zf.read(html_name))

    print(f"Saved offline CyberChef to {DEST_HTML}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
