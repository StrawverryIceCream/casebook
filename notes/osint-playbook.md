# Casebook — Offline OSINT Field Playbook

> **Scope & Operational Discipline:**
> - **Passive OSINT only** unless explicitly authorized in challenge rules. Never probe or scan unrelated third-party systems.
> - **Offline-ready:** Keep local copies of your scripts, notes, and offline CyberChef in case competition Wi-Fi drops.

---

## 1. Pre-Flight Checklist

- [ ] Launch Casebook locally (`.\start_casebook.ps1` on Windows or `uvicorn kit.app:app --host 127.0.0.1 --port 8444`) and confirm tool indicators (`ExifTool`, `ZXing`, `Sherlock`, `Holehe`, `Chef`).
- [ ] Install **RevEye** browser extension for 1-click reverse image search (Google Lens, Yandex, Bing, TinEye).
- [ ] Clear quick/easy OSINT challenges first for fast momentum, then tackle multi-hop Moderate/Hard pivots.
- [ ] Enforce a **15-minute timebox** per lead (Casebook's timer turns amber at `15:00`). Pivot or switch challenges rather than tunneling.

---

## 2. The 5-Pass Flag-Hunting Protocol

Run these passes in order on every OSINT challenge so nothing slips past:

1. **Pass 1 — Format & Prompt Parse**
   - Select the flag prefix preset (`CTF`, `OSINT`, `picoCTF`, `HTB`, `flag`) or custom regex in Casebook's header, plus required casing or coordinate/date formatting.
   - Strip the story down to **Inputs → Filters → Output** and enter raw clues (handles, emails, domains, filenames, coordinates) into **Target inputs** on the left rail.
2. **Pass 2 — File & Artifact Triage (`File & media` tab)**
   - Drop any provided image, PDF, or binary immediately.
   - Check in order: **Extracted IOCs** → **Barcodes / QR / PDF417** → **GPS links** → **Trailing bytes after EOI/IEND** → **Metadata comments/author** → **Interesting ASCII strings**.
   - **DEPIX Red-Herring Rule:** Never burn 20 minutes trying to brute-force de-pixelate a photo or ticket just because the title hints at it. Check unredacted clues (dates, logos, templates), read surviving barcodes/PDF417s, or use **Visual inspector** (`Flip H`, contrast, drag-crop + **Re-scan crop**) or reverse-search the unredacted original on Yandex/Google Lens.
3. **Pass 3 — Identifier Pivot (`Domain & IOC` / `Identity & GitHub` tabs)**
   - **Domain/IP:** Check `TXT` / `DMARC` / `MX` records first, then `crt.sh` subdomains, Wayback CDX snapshots, and RDAP. Toggle HTTP fetch only when checking HTML `<!-- comments -->`, `robots.txt`, or `security.txt`.
   - **Email / Reverse WHOIS:** Check **ViewDNS Reverse WHOIS** and **Whoxy** in **Dorks & sites** to list domains registered by a target email, then verify exact creation dates and parking nameservers passively via **RDAP**.
   - **Username/GitHub:** Run GitHub scan to dump commit `.patch` author emails, gists, and commit diffs. Run Top-20 CTF sites before falling back to Sherlock/Holehe.
   - Pin every new clue to **Pinned leads** and click the dispatch arrow (`->`) to chain pivots cleanly without losing state.
4. **Pass 4 — Visual & GEOINT (`File & media` Inspector + `Dorks & sites` tab)**
   - **Crop & enhance in-app:** Use Casebook's **Visual inspector** (`Flip H`, `Rotate 90°`, `Invert`, `Contrast`, drag-to-crop) → click **`Download crop (.png)`** before uploading a storefront, sign, or building to Yandex/Google Lens, or click **`Re-scan crop`** to re-run the local QR/barcode scanner on a zoomed region.
   - **Overpass Turbo starter query** (intersect nearby features in OpenStreetMap):
     ```overpass
     [out:json][timeout:25];
     node["amenity"="place_of_worship"](around:500,37.7749,-122.4194);
     out body;
     ```
   - **GEOINT quick cues:** Road sign styles, driving side, utility poles, shop phone prefixes, transit boards, architectural clues, and shadow angles (`SunCalc`).
5. **Pass 5 — Decode, Format & Verify (`Decoder` tab)**
   - Paste suspicious strings, hashes, JWTs, IATA boarding pass (`M1...`) strings, or 18-digit Snowflake IDs (Twitter/Discord creation timestamps).
   - Check for **zero-width Unicode steganography** or homoglyphs if social media text looks normal but suspicious.
   - Use **Flag and text formatter** (`ALL CAPS`, `Spaces to _`, `No spaces`, `@ to _AT_`, `. to _DOT_`, custom `Find/Replace`, and prefix presets) → click **`Use as Flag`** and verify `Format ok`.

---

## 3. Copy-Paste Dork & CLI Cheat Sheet

### Google Dorks
```text
"exact_handle_or_phrase"
site:github.com "target_handle"
site:pastebin.com "target_handle"
site:docs.google.com "keyword"
site:example.org filetype:pdf
intitle:"index of" "keyword"
```

### Google Docs / Sheets Quick Pivots
- Replace `/edit` with `/export?format=csv`, `/pub`, `/gviz/tq?tqx=out:csv`, or `/htmlview`.

### GitHub `.patch` Email Trick
- Append `.patch` to any commit URL: `https://github.com/<user>/<repo>/commit/<sha>.patch` (Casebook's GitHub scanner extracts these automatically).

### Twitter / X Persistent Numeric ID
- `https://x.com/i/user/<numeric_id>` survives handle renames.
- Paste numeric ID into **Decoder** to extract exact UTC creation timestamp.

### BlueSky Public Search (No Auth)
- `https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=QUERY`

### IP Geolocation & DNS CLI
```powershell
Resolve-DnsName -Name example.com -Type TXT
Resolve-DnsName -Name example.com -Type MX
curl.exe "http://ip-api.com/json/1.2.3.4"
```

---

## 4. How to Use Casebook Efficiently

1. **One Tab Per Flag:** Click `+ New session` for each challenge (`Flag #1`, `Flag #2`) so leads, uploads, and notes never mix.
2. **Drive Everything from Target Inputs:** Typing a username, email, domain, or coordinates in the left rail auto-populates **Dorks & sites** links and syncs the triage tabs.
3. **Click IOC Chips to Pin:** Any extracted email, domain, IP, hash, or Base64 hit in results is clickable—click it to add it to **Pinned leads**, then click `->` on that lead to send it straight to the next tool.
4. **Rate-Limit Safety:** Always run **Top-20 CTF sites** first. Only run **Sherlock CLI** or **Holehe CLI** when Top-20 comes up dry—spamming 300+ sites risks IP throttling/CAPTCHAs.
5. **Export Writeups:** Click `Export .md` at the end of a challenge to save your pivot trail for team review or CTF writeups.
