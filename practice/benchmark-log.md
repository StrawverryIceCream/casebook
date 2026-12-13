# OSINT Kit Practice & Optimization Benchmark Log

Use this log to test **Casebook** against real CTF OSINT challenges, measure bottlenecks, and tune the toolkit.

## Recommended Practice Targets

1. **Sofia Santos OSINT Exercises** (`https://gralhix.com/list-of-osint-exercises/`) — Real GEOINT, IMINT, SOCMINT, verification.
2. **PicoCTF** (`https://play.picoctf.org/`) — Filter by `Forensics` + `General Skills` + `OSINT` for fast flag-format drills.
3. **TryHackMe** — *OhSINT*, *Searchlight - IMINT*, *Sakura Room* (full multi-hop pivot chains).
4. **Bellingcat Online Investigation Challenges** (`https://challenge.bellingcat.com/`) — Open-source verification, chronolocation, archive hunting.
5. **CyberDefenders** (`https://cyberdefenders.org/`) — Threat Intel / OSINT labs and IOC triage.

---

## Benchmark Run Table

| # | Source / Challenge | Difficulty | Time to 1st Pivot | Total Solve Time | Module That Found Flag | Bottleneck / What Slowed Me Down | Kit Optimization Applied |
|---|---|---|---|---|---|---|---|
| 1 | | | | | | | |
| 2 | | | | | | | |
| 3 | | | | | | | |
| 4 | | | | | | | |
| 5 | | | | | | | |

---

## Optimization Checklist (After 5 Runs)

- [ ] Which external site links in **Dorks & sites** were never clicked? Prune or reorder top ones first.
- [ ] Did **Top-20 CTF sites** miss any platform that showed up repeatedly? Add it to `TOP_CTF_SITES` in `kit/triage/identity_triage.py`.
- [ ] Did any file metadata or encoding require leaving Casebook? Add that transform/tag to `file_triage.py` or `decoder.py`.
- [ ] Verify `notes/osint-playbook.md` reflects any new shortcuts learned.
