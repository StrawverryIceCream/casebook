# Casebook

A local, non-AI, session-based OSINT workbench built for Capture the Flag (CTF) competitions and passive investigations. Each challenge gets an isolated, auto-persisted tab with a timer, target inputs, pinned leads queue, and integrated triage tools.

---

## Features

- **Multi-Session Case Management**
  - Isolated tabs (`Flag #1`, `Flag #2`, …) persisted locally under `kit/sessions/`.
  - Per-session **15-minute timebox timer**, flag prefix presets (`CTF`, `OSINT`, `picoCTF`, `HTB`, `flag`, or custom regex), live flag validator, and 1-click **Markdown writeup export** (`Export .md`).
  - **Pinned Leads Queue** (`new` → `checked` → `dead`) with 1-click **dispatch (`->`)** straight into the relevant triage tab.

- **File & Media Triage (`File & media`)**
  - Automatic offline **QR, PDF417, Aztec, DataMatrix, and 1D barcode scanner** (`zxing-cpp`) with a 2-pass contrast/upscale rescue.
  - **EXIF & PDF metadata extraction** (`ExifTool` when present, pure-Python `Pillow` + `pypdf` fallback), decimal **GPS → Google Maps / Street View / Overpass Turbo / SunCalc** links, **trailing-byte detection** (JPEG `0xFFD9` / PNG `IEND`), embedded archive/file signatures, and ASCII string/IOC extraction.
  - In-app HTML5 `<canvas>` **Visual Inspector**: `Flip H`, `Rotate 90°`, `Invert`, `Contrast`, `Brightness`, drag-to-crop, **`Download crop (.png)`**, and **`Re-scan crop`**.
  - Reverse-image & forensics pivots (Yandex Images, Google Lens, Bing Visual Search, TinEye, Forensically, ZXing Online, VirusTotal, MalwareBazaar).

- **Domain & IOC Triage (`Domain & IOC`)**
  - Async DNS records (`A`, `AAAA`, `TXT`, `MX`, `NS`, `CNAME`, `SOA`, `_dmarc`), Certificate Transparency (`crt.sh`) subdomains, Wayback Machine CDX snapshots, RDAP registration data, IP geolocation, and optional passive HTTP headers/comments/`robots.txt`/`security.txt`.

- **Identity & GitHub (`Identity & GitHub`)**
  - GitHub profile/repo/gist inspection plus **commit author email harvesting** (`.patch` equivalent via public API).
  - Fast concurrent **Top-20 CTF platform check** and **Gravatar** lookup.
  - Non-blocking background CLI runners for **`sherlock`** and **`holehe`** when deeper sweeps are needed.

- **Dorks & Sites (`Dorks & sites`)**
  - Dynamically populated Google, GitHub, Pastebin, BlueSky, GEOINT, Threat Intel, and **Reverse WHOIS** (`ViewDNS`, `Whoxy`) links driven by the session's left-rail target inputs.

- **Decoder & Flag Formatter (`Decoder`)**
  - Offline transforms: Base64 (standard + URL-safe), Base32, Hex, URL decode, ROT13, Caesar shift sweep, 8-bit Binary, Decimal ASCII, Reverse, JWT header/payload decode, Hash ID, Twitter/Discord **Snowflake ID timestamps**, zero-width/homoglyph Unicode stego detector, and **IATA Boarding Pass (BCBP)** parser.
  - Live **Flag & Text Formatter** with prefix wrappers, case transforms, space modes (`_`, `-`, no spaces), common substitutions (`@ → _AT_`, `. → _DOT_`, `/ → _`, punctuation strip), custom `Find / Replace`, and `Copy input` / `Copy output` / `Use as Flag`.

---

## Quick Start

### 1. Create a virtual environment & install dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Optional offline extras

- **Offline CyberChef (recommended for air-gapped / flaky Wi-Fi):**
  ```bash
  python tools/fetch_cyberchef.py
  ```
  Saves the single-file bundle to `kit/static/cyberchef/CyberChef.html` (gitignored) and enables the **Open offline CyberChef** button in `Dorks & sites`.
- **ExifTool (optional):** If `exiftool` is on your `PATH` (or placed at `tools/bin/exiftool.exe`), Casebook uses it automatically alongside its built-in `Pillow` + `pypdf` extractors.

### 3. Run Casebook

**Windows:**
```powershell
.\start_casebook.ps1
```

**macOS / Linux:**
```bash
uvicorn kit.app:app --host 127.0.0.1 --port 8444
```
Then open `http://127.0.0.1:8444` in your browser.

---

## Running Tests

```bash
python kit/verify_kit.py
```

---

## Project Structure

```text
casebook/
├── kit/
│   ├── app.py                  # FastAPI server & session/triage API
│   ├── verify_kit.py           # End-to-end verification test suite
│   ├── static/                 # Frontend (index.html, styles.css, app.js)
│   └── triage/                 # Modular OSINT engines (file, domain, identity, decoder, extractors)
├── notes/
│   └── osint-playbook.md       # Offline OSINT field playbook (embedded in UI drawer)
├── practice/
│   └── benchmark-log.md        # Practice challenge tracker
├── tools/
│   └── fetch_cyberchef.py      # Offline CyberChef downloader
├── requirements.txt
└── start_casebook.ps1
```

---

## Contributing

1. Fork or clone the repository and create a feature branch.
2. Add or update triage modules in `kit/triage/` or UI enhancements in `kit/static/`.
3. Add test coverage in `kit/verify_kit.py` and confirm `python kit/verify_kit.py` passes before opening a pull request.
