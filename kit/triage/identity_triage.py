"""Identity, GitHub (.patch email & commits), Top-20 CTF sites, and CLI background jobs."""

from __future__ import annotations

import asyncio
import hashlib
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from .extractors import extract_iocs

SAFE_HANDLE_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
SAFE_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

# Curated high-signal CTF platforms with reliable HTTP response signatures.
# Avoids hammering 500 sites on venue Wi-Fi and minimizes false-positive 200s.
TOP_CTF_SITES: list[dict[str, Any]] = [
    {"name": "GitHub", "url": "https://github.com/{u}", "mode": "status"},
    {"name": "GitLab", "url": "https://gitlab.com/{u}", "mode": "status"},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{u}/about.json", "mode": "json_not_error"},
    {"name": "Pastebin", "url": "https://pastebin.com/u/{u}", "mode": "status"},
    {"name": "Keybase", "url": "https://keybase.io/{u}", "mode": "status"},
    {"name": "Dev.to", "url": "https://dev.to/{u}", "mode": "status"},
    {"name": "Medium", "url": "https://medium.com/@{u}", "mode": "status"},
    {"name": "HackerNews", "url": "https://hacker-news.firebaseio.com/v0/user/{u}.json", "mode": "non_null_json"},
    {"name": "Mastodon.social", "url": "https://mastodon.social/@{u}", "mode": "status"},
    {"name": "BlueSky", "url": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", "mode": "status"},
    {"name": "Bitbucket", "url": "https://bitbucket.org/{u}/", "mode": "status"},
    {"name": "CodePen", "url": "https://codepen.io/{u}", "mode": "status"},
    {"name": "Replit", "url": "https://replit.com/@{u}", "mode": "status"},
    {"name": "DockerHub", "url": "https://hub.docker.com/v2/users/{u}/", "mode": "status"},
    {"name": "PyPI", "url": "https://pypi.org/user/{u}/", "mode": "status"},
    {"name": "npm", "url": "https://www.npmjs.com/~{u}", "mode": "status"},
    {"name": "Steam", "url": "https://steamcommunity.com/id/{u}", "mode": "body_absence", "absent_text": "The specified profile could not be found"},
    {"name": "TryHackMe", "url": "https://tryhackme.com/p/{u}", "mode": "status"},
    {"name": "Scratch", "url": "https://api.scratch.mit.edu/users/{u}", "mode": "status"},
    {"name": "Linktree", "url": "https://linktr.ee/{u}", "mode": "status"},
]


async def analyze_github(raw_input: str, flag_pattern: str = r"CTF\{[^}\s]+\}") -> dict[str, Any]:
    """Inspect GitHub user profile, public repos, gists, and commit author emails."""
    clean = (raw_input or "").strip().lstrip("@")
    clean = clean.replace("https://github.com/", "").replace("http://github.com/", "").strip("/")
    parts = [p for p in clean.split("/") if p]
    if not parts:
        return {"error": "Provide a GitHub username or owner/repo"}

    user = parts[0]
    specific_repo = f"{parts[0]}/{parts[1]}" if len(parts) >= 2 else None
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Casebook-OSINT/1.0",
    }

    async with httpx.AsyncClient(headers=headers, timeout=8.0) as client:
        profile_resp = await client.get(f"https://api.github.com/users/{user}")
        if profile_resp.status_code == 404:
            return {"error": f"GitHub user '{user}' not found"}
        if profile_resp.status_code == 403:
            return {"error": "GitHub API rate limit hit (60 req/hr unauthenticated). Try direct .patch URL in browser."}
        if profile_resp.status_code != 200:
            return {"error": f"GitHub API HTTP {profile_resp.status_code}"}

        p = profile_resp.json()
        profile = {
            "login": p.get("login"),
            "name": p.get("name"),
            "bio": p.get("bio"),
            "company": p.get("company"),
            "blog": p.get("blog"),
            "location": p.get("location"),
            "email": p.get("email"),
            "twitter_username": p.get("twitter_username"),
            "public_repos": p.get("public_repos"),
            "public_gists": p.get("public_gists"),
            "html_url": p.get("html_url"),
        }

        repos_resp = await client.get(f"https://api.github.com/users/{user}/repos?sort=updated&per_page=10")
        repos_raw = repos_resp.json() if repos_resp.status_code == 200 else []
        gists_resp = await client.get(f"https://api.github.com/users/{user}/gists?per_page=10")
        gists_raw = gists_resp.json() if gists_resp.status_code == 200 else []

        repos = [
            {
                "full_name": r.get("full_name"),
                "description": r.get("description"),
                "html_url": r.get("html_url"),
                "updated_at": r.get("updated_at"),
            }
            for r in repos_raw
            if isinstance(r, dict)
        ]
        gists = [
            {
                "id": g.get("id"),
                "description": g.get("description"),
                "html_url": g.get("html_url"),
                "files": list((g.get("files") or {}).keys()),
            }
            for g in gists_raw
            if isinstance(g, dict)
        ]

        # Harvest commit emails & messages (mirrors the .patch trick via API)
        target_repos = [specific_repo] if specific_repo else [r["full_name"] for r in repos[:4]]
        commit_emails: dict[str, set[str]] = {}
        commits_summary: list[dict[str, str]] = []

        async def fetch_commits(repo_name: str) -> None:
            try:
                cr = await client.get(f"https://api.github.com/repos/{repo_name}/commits?per_page=10")
                if cr.status_code != 200:
                    return
                for item in cr.json():
                    commit_obj = item.get("commit") or {}
                    for role in ("author", "committer"):
                        info = commit_obj.get(role) or {}
                        em = (info.get("email") or "").strip()
                        nm = (info.get("name") or "").strip()
                        if em:
                            commit_emails.setdefault(em, set()).add(nm)
                    commits_summary.append(
                        {
                            "repo": repo_name,
                            "sha": (item.get("sha") or "")[:7],
                            "message": (commit_obj.get("message") or "").splitlines()[0][:140],
                            "patch_url": f"https://github.com/{repo_name}/commit/{item.get('sha')}.patch",
                        }
                    )
            except Exception:
                return

        await asyncio.gather(*(fetch_commits(r) for r in target_repos if r))

    emails_list = [
        {"email": em, "names": sorted(n for n in names if n)}
        for em, names in sorted(commit_emails.items())
    ]

    combined_text = "\n".join(
        [
            str(profile),
            "\n".join(str(r) for r in repos),
            "\n".join(str(g) for g in gists),
            "\n".join(str(c) for c in commits_summary),
            "\n".join(e["email"] for e in emails_list),
        ]
    )
    iocs = extract_iocs(combined_text, flag_pattern=flag_pattern)

    return {
        "profile": profile,
        "repos": repos,
        "gists": gists,
        "commit_emails": emails_list,
        "recent_commits": commits_summary[:25],
        "iocs": iocs,
        "error": None,
    }


async def check_gravatar(email: str) -> dict[str, Any]:
    clean = (email or "").strip().lower()
    if not clean or "@" not in clean:
        return {}
    md5 = hashlib.md5(clean.encode("utf-8")).hexdigest()
    profile_url = f"https://en.gravatar.com/{md5}.json"
    avatar_url = f"https://www.gravatar.com/avatar/{md5}?s=256"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(profile_url)
            if resp.status_code == 200:
                entry = (resp.json().get("entry") or [{}])[0]
                return {
                    "found": True,
                    "md5": md5,
                    "avatar_url": avatar_url,
                    "preferred_username": entry.get("preferredUsername"),
                    "display_name": entry.get("displayName"),
                    "about_me": entry.get("aboutMe"),
                    "profile_url": entry.get("profileUrl"),
                }
    except Exception:
        pass
    return {"found": False, "md5": md5, "avatar_url": avatar_url}


async def check_top_ctf_sites(username: str) -> list[dict[str, Any]]:
    clean = (username or "").strip().lstrip("@")
    if not clean or not SAFE_HANDLE_RE.match(clean):
        return []

    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=5.0,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Casebook-OSINT/1.0"},
    ) as client:

        async def check_one(site: dict[str, Any]) -> dict[str, Any]:
            url = site["url"].format(u=clean)
            try:
                resp = await client.get(url)
                mode = site["mode"]
                status = "not_found"
                if mode == "status":
                    if resp.status_code == 200:
                        status = "found"
                    elif resp.status_code in (403, 429):
                        status = "uncertain"
                elif mode == "non_null_json":
                    if resp.status_code == 200 and resp.text.strip() not in ("null", "{}", ""):
                        status = "found"
                elif mode == "json_not_error":
                    if resp.status_code == 200 and '"error"' not in resp.text[:120]:
                        status = "found"
                elif mode == "body_absence":
                    if resp.status_code == 200 and site["absent_text"] not in resp.text:
                        status = "found"
                return {
                    "site": site["name"],
                    "url": url.replace("/about.json", "").replace("https://hacker-news.firebaseio.com/v0/user/", "https://news.ycombinator.com/user?id=").replace(".json", ""),
                    "status": status,
                    "http_code": resp.status_code,
                }
            except Exception:
                return {"site": site["name"], "url": url, "status": "uncertain", "http_code": 0}

        return await asyncio.gather(*(check_one(s) for s in TOP_CTF_SITES))


class JobManager:
    """Manages non-blocking background CLI scans (sherlock, holehe)."""

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}

    def _find_cli(self, tool: str) -> list[str] | None:
        venv_dir = Path(sys.executable).parent
        exe_candidate = venv_dir / f"{tool}.exe"
        if exe_candidate.exists():
            return [str(exe_candidate)]
        found = shutil.which(tool)
        if found:
            return [found]
        return None

    def tool_available(self, tool: str) -> bool:
        return self._find_cli(tool) is not None

    def start_cli_job(self, tool: str, target: str) -> dict[str, Any]:
        clean = (target or "").strip()
        if tool == "sherlock":
            if not SAFE_HANDLE_RE.match(clean):
                raise ValueError("Invalid username characters for sherlock")
            base_cmd = self._find_cli("sherlock")
            if not base_cmd:
                raise RuntimeError("sherlock is not installed in .venv")
            cmd = base_cmd + [clean, "--timeout", "4", "--print-found", "--no-color"]
        elif tool == "holehe":
            if not SAFE_EMAIL_RE.match(clean):
                raise ValueError("Invalid email format for holehe")
            base_cmd = self._find_cli("holehe")
            if not base_cmd:
                raise RuntimeError("holehe is not installed in .venv")
            cmd = base_cmd + [clean, "--only-used", "--no-color"]
        else:
            raise ValueError("Unsupported CLI tool")

        job_id = uuid.uuid4().hex[:10]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )
        self._jobs[job_id] = {
            "id": job_id,
            "tool": tool,
            "target": clean,
            "proc": proc,
            "started_at": time.time(),
            "status": "running",
            "output": "",
            "returncode": None,
        }
        return {"job_id": job_id, "tool": tool, "target": clean, "status": "running"}

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        job = self._jobs.get(job_id)
        if not job:
            return None
        proc: subprocess.Popen[str] = job["proc"]
        if job["status"] == "running":
            ret = proc.poll()
            if ret is not None:
                out, _ = proc.communicate()
                job["output"] = out or ""
                job["returncode"] = ret
                job["status"] = "done" if ret == 0 else "error"
            elif time.time() - job["started_at"] > 90:
                proc.kill()
                out, _ = proc.communicate()
                job["output"] = (out or "") + "\n[Timed out after 90s]"
                job["status"] = "timeout"
        return {
            "id": job["id"],
            "tool": job["tool"],
            "target": job["target"],
            "status": job["status"],
            "elapsed_sec": round(time.time() - job["started_at"], 1),
            "output": job["output"],
            "returncode": job["returncode"],
        }


job_manager = JobManager()
