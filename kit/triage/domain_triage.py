"""Domain, IP, DNS, crt.sh, Wayback Machine, RDAP, and passive HTTP triage."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import dns.asyncresolver
import httpx

from .extractors import extract_iocs

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
HTML_META_RE = re.compile(r"<meta\s+([^>]+)>", re.IGNORECASE)
RECORD_TYPES = ["A", "AAAA", "TXT", "MX", "NS", "CNAME", "SOA"]


def sanitize_target(raw: str) -> str:
    val = (raw or "").strip()
    if "://" in val:
        parsed = urlparse(val)
        val = parsed.hostname or val
    val = val.split("/")[0].split(":")[0].strip().rstrip(".")
    return val


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


async def _query_dns_records(domain: str) -> dict[str, list[str]]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 4.0

    async def lookup(name: str, rtype: str) -> tuple[str, list[str]]:
        try:
            ans = await resolver.resolve(name, rtype)
            return rtype, [r.to_text().strip('"') for r in ans]
        except Exception:
            return rtype, []

    tasks = [lookup(domain, rt) for rt in RECORD_TYPES]
    tasks.append(lookup(f"_dmarc.{domain}", "TXT"))
    results = await asyncio.gather(*tasks)

    records: dict[str, list[str]] = {}
    for idx, (rtype, vals) in enumerate(results):
        key = "DMARC" if idx == len(results) - 1 else rtype
        if vals:
            records[key] = vals
    return records


async def _query_crtsh(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    try:
        resp = await client.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=8.0)
        if resp.status_code != 200:
            return {"subdomains": [], "total": 0, "error": f"HTTP {resp.status_code}"}
        rows = resp.json()
        subs: set[str] = set()
        for row in rows:
            for line in str(row.get("name_value", "")).splitlines():
                clean = line.strip().lower().lstrip("*.")
                if clean and clean.endswith(domain.lower()):
                    subs.add(clean)
        sorted_subs = sorted(subs)
        return {"subdomains": sorted_subs[:100], "total": len(sorted_subs), "error": None}
    except Exception as exc:
        return {"subdomains": [], "total": 0, "error": str(exc)}


async def _query_wayback(client: httpx.AsyncClient, target: str) -> dict[str, Any]:
    try:
        url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url={target}/*&output=json&collapse=urlkey&limit=40"
        )
        resp = await client.get(url, timeout=8.0)
        if resp.status_code != 200:
            return {"snapshots": [], "error": f"HTTP {resp.status_code}"}
        rows = resp.json()
        if not rows or len(rows) <= 1:
            return {"snapshots": [], "error": None}
        headers = rows[0]
        idx_ts = headers.index("timestamp") if "timestamp" in headers else 1
        idx_orig = headers.index("original") if "original" in headers else 2
        idx_status = headers.index("statuscode") if "statuscode" in headers else 4
        snaps = []
        for row in rows[1:]:
            ts = row[idx_ts]
            orig = row[idx_orig]
            snaps.append(
                {
                    "timestamp": ts,
                    "original": orig,
                    "status": row[idx_status] if len(row) > idx_status else "",
                    "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
                }
            )
        return {"snapshots": snaps, "error": None}
    except Exception as exc:
        return {"snapshots": [], "error": str(exc)}


async def _query_rdap(client: httpx.AsyncClient, target: str, is_ip: bool) -> dict[str, Any]:
    endpoint = f"https://rdap.org/ip/{target}" if is_ip else f"https://rdap.org/domain/{target}"
    try:
        resp = await client.get(endpoint, timeout=6.0)
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}
        data = resp.json()
        events = [
            {"action": e.get("eventAction"), "date": e.get("eventDate")}
            for e in data.get("events", [])
        ]
        nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]
        entities = []
        for ent in data.get("entities", [])[:5]:
            roles = ", ".join(ent.get("roles", []))
            handle = ent.get("handle", "")
            entities.append(f"{roles}: {handle}".strip(": "))
        return {
            "name": data.get("ldhName") or data.get("name"),
            "status": data.get("status", []),
            "events": events,
            "nameservers": nameservers,
            "entities": entities,
            "error": None,
        }
    except Exception as exc:
        return {"error": str(exc)}


async def _query_ip_geo(client: httpx.AsyncClient, ip: str) -> dict[str, Any]:
    try:
        resp = await client.get(f"http://ip-api.com/json/{ip}", timeout=5.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return {}


async def _fetch_passive_http(client: httpx.AsyncClient, target: str) -> dict[str, Any]:
    for scheme in ("https", "http"):
        base = f"{scheme}://{target}"
        try:
            resp = await client.get(base, timeout=6.0)
            body = resp.text[:120_000]
            title_m = HTML_TITLE_RE.search(body)
            comments = [c.strip() for c in HTML_COMMENT_RE.findall(body) if c.strip()][:25]
            metas = [m.strip() for m in HTML_META_RE.findall(body)][:20]

            robots = ""
            sectxt = ""
            try:
                r_rob = await client.get(f"{base}/robots.txt", timeout=4.0)
                if r_rob.status_code == 200 and "<html" not in r_rob.text[:200].lower():
                    robots = r_rob.text[:2000]
            except Exception:
                pass
            try:
                r_sec = await client.get(f"{base}/.well-known/security.txt", timeout=4.0)
                if r_sec.status_code == 200 and "<html" not in r_sec.text[:200].lower():
                    sectxt = r_sec.text[:2000]
            except Exception:
                pass

            return {
                "url": str(resp.url),
                "status_code": resp.status_code,
                "title": title_m.group(1).strip() if title_m else "",
                "headers": dict(list(resp.headers.items())[:25]),
                "comments": comments,
                "meta_tags": metas,
                "robots_txt": robots,
                "security_txt": sectxt,
                "raw_snippet": body[:4000],
                "error": None,
            }
        except Exception as exc:
            last_err = str(exc)
            continue
    return {"error": last_err if "last_err" in locals() else "Connection failed"}


PARKING_PROVIDERS: list[tuple[str, str]] = [
    ("sedoparking", "Sedo Parking"),
    ("bodis.com", "Bodis Parking"),
    ("parkingcrew", "ParkingCrew"),
    ("afternic", "Afternic / GoDaddy Parking"),
    ("dan.com", "Dan.com Parking"),
    ("cashparking", "GoDaddy CashParking"),
    ("domaincontrol", "GoDaddy Default/Parked"),
    ("hugedomains", "HugeDomains"),
    ("undeveloped", "Dan/Undeveloped"),
    ("above.com", "Above.com Parking"),
]


def _detect_parking(dns_records: dict[str, Any], rdap_data: dict[str, Any]) -> str | None:
    ns_list: list[str] = []
    ns_list.extend(dns_records.get("NS") or [])
    ns_list.extend(rdap_data.get("nameservers") or [])
    joined = " ".join(str(n).lower() for n in ns_list)
    for token, label in PARKING_PROVIDERS:
        if token in joined:
            return label
    return None


async def analyze_domain(
    raw_target: str,
    flag_pattern: str = r"CTF\{[^}\s]+\}",
    fetch_http: bool = False,
) -> dict[str, Any]:
    """Run passive DNS, crt.sh, Wayback, RDAP, and optional HTTP header/comment triage."""
    target = sanitize_target(raw_target)
    if not target:
        return {"error": "Empty domain or IP target"}

    is_ip = _is_ip(target)
    async with httpx.AsyncClient(
        follow_redirects=True,
        headers={"User-Agent": "Casebook-OSINT/1.0"},
    ) as client:
        dns_task = asyncio.sleep(0, result={}) if is_ip else _query_dns_records(target)
        crt_task = asyncio.sleep(0, result={"subdomains": [], "total": 0}) if is_ip else _query_crtsh(client, target)
        wb_task = _query_wayback(client, target)
        rdap_task = _query_rdap(client, target, is_ip)
        ip_geo_task = _query_ip_geo(client, target) if is_ip else asyncio.sleep(0, result={})
        http_task = _fetch_passive_http(client, target) if fetch_http else asyncio.sleep(0, result=None)

        dns_res, crt_res, wb_res, rdap_res, ip_geo_res, http_res = await asyncio.gather(
            dns_task, crt_task, wb_task, rdap_task, ip_geo_task, http_task
        )

    # Aggregate text for IOC/flag hunting
    text_chunks = [
        "\n".join(f"{k}: {' '.join(v)}" for k, v in dns_res.items()),
        "\n".join(crt_res.get("subdomains", [])),
        "\n".join(s.get("original", "") for s in wb_res.get("snapshots", [])),
        str(rdap_res),
    ]
    if http_res:
        text_chunks.extend(
            [
                str(http_res.get("headers", "")),
                "\n".join(http_res.get("comments", [])),
                http_res.get("robots_txt", ""),
                http_res.get("security_txt", ""),
                http_res.get("raw_snippet", ""),
            ]
        )
    iocs = extract_iocs("\n".join(text_chunks), flag_pattern=flag_pattern)

    return {
        "target": target,
        "is_ip": is_ip,
        "dns": dns_res,
        "crtsh": crt_res,
        "wayback": wb_res,
        "rdap": rdap_res,
        "parking_provider": _detect_parking(dns_res, rdap_res),
        "ip_geo": ip_geo_res,
        "http": http_res,
        "iocs": iocs,
    }
