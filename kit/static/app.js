/* Casebook — Frontend Controller */
(() => {
  "use strict";

  const HINTS = {
    file: "Drop a challenge file or run the sample JPEG first. Check GPS links, EXIF comments, trailing bytes after EOI/IEND, and Base64 hits before opening an image editor.",
    domain: "Start without HTTP fetch for fast DNS TXT, crt.sh subdomains, Wayback snapshots, and RDAP. Enable HTTP fetch when checking HTML comments or robots.txt.",
    identity: "Run GitHub scan first to uncover commit .patch emails and gists. Use Top-20 CTF sites for fast signal; save Sherlock/Holehe CLI for deeper sweeps.",
    dorks: "Fill Target inputs above to populate Google, GitHub, GEOINT, and CTI links. Changes sync with Domain & Identity tabs. Crop distinct signs before running Yandex or Google Lens.",
    decoder: "Chain transforms (Reverse, ROT13, Base64, Replace) with Undo/Redo and per-session history, or run Decode and inspect for hashes, JWTs, Snowflake IDs, and Unicode stego.",
    formatter: "Assemble and validate flags before submission. Wrap with your session prefix, normalize spaces or case, substitute characters, and catch stray braces."
  };

  const SAMPLE_JWT =
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiZmllbGRfc2NvdXQiLCJmbGFnIjoiQ1RGe3NhbXBsZV9qd3RfZGVjb2RlfSJ9.sig";
  const SAMPLE_BCBP = "M1CHEN/MICHAEL    EONKMIF LAXPVGAA 0183 160F003D 0120";

  const PREFIX_PRESETS = {
    CTF: "CTF\\{[^{}\\s]+\\}",
    OSINT: "OSINT\\{[^{}\\s]+\\}",
    picoCTF: "picoCTF\\{[^{}\\s]+\\}",
    HTB: "HTB\\{[^{}\\s]+\\}",
    flag: "flag\\{[^{}\\s]+\\}"
  };

  const LEGACY_PREFIX_PRESETS = {
    CTF: "CTF\\{[^}\\s]+\\}",
    OSINT: "OSINT\\{[^}\\s]+\\}",
    picoCTF: "picoCTF\\{[^}\\s]+\\}",
    HTB: "HTB\\{[^}\\s]+\\}",
    flag: "flag\\{[^}\\s]+\\}"
  };

  const DEFAULT_FLAG_PATTERN = "CTF\\{[^{}\\s]+\\}";

  const state = {
    sessions: [],
    activeId: null,
    activeTab: "file",
    hintsVisible: true,
    timerRunning: true,
    selectedFile: null,
    saveTimer: null,
    jobPollers: {},
    tools: {},
    inspector: null,
    decoderStack: {
      entries: [{ text: "", label: "Original" }],
      index: 0,
      caesarShift: 0
    }
  };

  const $ = (id) => document.getElementById(id);

  function activeSession() {
    return state.sessions.find((s) => s.id === state.activeId) || null;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatSec(total) {
    const s = Math.max(0, Number(total) || 0);
    const mm = String(Math.floor(s / 60)).padStart(2, "0");
    const ss = String(s % 60).padStart(2, "0");
    return `${mm}:${ss}`;
  }

  function skeletonHtml(label) {
    return `<div class="skeleton-stack" aria-busy="true" aria-label="${escapeHtml(label)}">
      <div class="muted-label">${escapeHtml(label)}</div>
      <div class="skeleton-bar med"></div>
      <div class="skeleton-bar"></div>
      <div class="skeleton-bar short"></div>
    </div>`;
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, opts);
    if (!res.ok) {
      const detail = await res.text();
      throw new Error(detail || `HTTP ${res.status}`);
    }
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }

  function scheduleSave() {
    const s = activeSession();
    if (!s) return;
    clearTimeout(state.saveTimer);
    state.saveTimer = setTimeout(() => persistSession(s), 350);
  }

  async function persistSession(s) {
    try {
      await api(`/api/sessions/${encodeURIComponent(s.id)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(s)
      });
    } catch (err) {
      console.error("Save failed:", err);
    }
  }

  /* ---------------- Session Lifecycle ---------------- */
  async function init() {
    bindEvents();
    await loadToolsStatus();
    const list = await api("/api/sessions");
    if (list.length === 0) {
      const created = await api("/api/sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Flag #1", difficulty: "easy" })
      });
      state.sessions = [created];
    } else {
      state.sessions = list;
    }
    selectSession(state.sessions[0].id);
    startClock();
    updateHintText();
  }

  async function loadToolsStatus() {
    try {
      const t = await api("/api/tools/status");
      state.tools = t;
      const parts = [
        `ExifTool:${t.exiftool ? "ok" : "py"}`,
        `FFmpeg:${t.ffmpeg ? "ok" : "off"}`,
        `ZXing:${t.zxing ? "ok" : "off"}`,
        `Sherlock:${t.sherlock ? "ok" : "off"}`,
        `Holehe:${t.holehe ? "ok" : "off"}`,
        `Chef:${t.cyberchef_offline ? "ok" : "off"}`
      ];
      $("tool-readiness").textContent = parts.join("  ");
      if (t.cyberchef_offline && t.cyberchef_url) {
        const link = $("cyberchef-link");
        link.href = t.cyberchef_url;
        link.hidden = false;
      }
      $("btn-run-sherlock").disabled = !t.sherlock;
      $("btn-run-holehe").disabled = !t.holehe;
      if (!t.sherlock) $("btn-run-sherlock").title = "sherlock not installed in .venv";
      if (!t.holehe) $("btn-run-holehe").title = "holehe not installed in .venv";
    } catch {
      $("tool-readiness").textContent = "Tools status unavailable";
    }
  }

  function renderSessionTabs() {
    const nav = $("session-tabs");
    nav.innerHTML = state.sessions
      .map((s) => {
        const isActive = s.id === state.activeId;
        const dotClass =
          s.status === "solved"
            ? "solved"
            : (s.elapsed_sec || 0) >= 900
            ? "overtime"
            : "";
        const timeSpan = isActive ? "" : `<span class="tab-time">${formatSec(s.elapsed_sec)}</span>`;
        return `<button type="button" class="session-tab ${isActive ? "active" : ""}" data-sid="${escapeHtml(s.id)}">
          <span class="status-dot ${dotClass}"></span>
          <span>${escapeHtml(s.title || "Untitled")}</span>
          ${timeSpan}
        </button>`;
      })
      .join("");
  }

  function selectSession(sid) {
    state.activeId = sid;
    const s = activeSession();
    if (!s) return;
    state.timerRunning = s.status !== "solved";

    s.results = s.results || {};
    s.targets = s.targets || {};

    $("case-title").value = s.title || "";
    $("case-difficulty").value = s.difficulty || "easy";
    $("case-flag-pattern").value = s.flag_pattern || DEFAULT_FLAG_PATTERN;
    syncPrefixPresetFromPattern();
    $("case-flag-value").value = s.flag_value || "";
    $("case-notes").value = s.notes || "";

    const tgt = s.targets || {};
    $("target-username").value = tgt.username || "";
    $("target-email").value = tgt.email || "";
    $("target-domain").value = tgt.domain || "";
    $("target-coords").value = tgt.coords || "";
    $("target-keyword").value = tgt.keyword || "";

    $("domain-input").value = tgt.domain || "";
    $("identity-user-input").value = tgt.username || "";
    $("identity-email-input").value = tgt.email || "";

    resetDecoderStack(s.results?.decoder?.input || "");

    const solvedBtn = $("btn-mark-solved");
    solvedBtn.textContent = s.status === "solved" ? "Solved (Reopen)" : "Mark solved";
    solvedBtn.classList.toggle("btn-solved", s.status === "solved");

    updateTimerDisplay();
    validateFlagInput();
    renderLeads();
    renderSessionTabs();
    renderAllStoredResults();
    renderDorks();
    updateFormatter();
  }

  function detectSessionPrefix(pattern) {
    const p = pattern || "";
    for (const [k, rx] of Object.entries(PREFIX_PRESETS)) {
      if (p === rx) return k;
    }
    const m = /^([A-Za-z0-9_-]+)\\\{/.exec(p);
    return m ? m[1] : null;
  }

  function syncPrefixPresetFromPattern() {
    const pat = $("case-flag-pattern").value;
    const matchKey =
      Object.keys(PREFIX_PRESETS).find((k) => PREFIX_PRESETS[k] === pat) ||
      Object.keys(LEGACY_PREFIX_PRESETS).find((k) => LEGACY_PREFIX_PRESETS[k] === pat);
    if (matchKey && LEGACY_PREFIX_PRESETS[matchKey] === pat) {
      $("case-flag-pattern").value = PREFIX_PRESETS[matchKey];
      const s = activeSession();
      if (s) s.flag_pattern = PREFIX_PRESETS[matchKey];
    }
    $("case-prefix-preset").value = matchKey || "custom";
    $("case-flag-pattern").hidden = Boolean(matchKey);
    const prefix = detectSessionPrefix($("case-flag-pattern").value) || "CTF";
    $("case-flag-value").placeholder = `${prefix}{...}`;
  }

  async function createNewSession() {
    const nextNum = state.sessions.length + 1;
    const created = await api("/api/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: `Flag #${nextNum}`, difficulty: "easy" })
    });
    state.sessions.push(created);
    selectSession(created.id);
  }

  async function deleteActiveSession() {
    const s = activeSession();
    if (!s) return;
    if (state.sessions.length === 1) {
      await api(`/api/sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" });
      const fresh = await api("/api/sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Flag #1", difficulty: "easy" })
      });
      state.sessions = [fresh];
      selectSession(fresh.id);
      return;
    }
    await api(`/api/sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" });
    state.sessions = state.sessions.filter((x) => x.id !== s.id);
    selectSession(state.sessions[0].id);
  }

  /* ---------------- Timer & Flag Validator ---------------- */
  function startClock() {
    setInterval(() => {
      const s = activeSession();
      if (!s || !state.timerRunning || s.status === "solved") return;
      s.elapsed_sec = (s.elapsed_sec || 0) + 1;
      updateTimerDisplay();
      if (s.elapsed_sec % 10 === 0) persistSession(s);
    }, 1000);
  }

  function updateTimerDisplay() {
    const s = activeSession();
    if (!s) return;
    const btn = $("case-timer-btn");
    const sec = s.elapsed_sec || 0;
    btn.textContent = state.timerRunning ? formatSec(sec) : `${formatSec(sec)} paused`;
    btn.classList.toggle("overtime", sec >= 900 && s.status !== "solved");
  }

  function validateFlagInput() {
    const s = activeSession();
    if (!s) return;
    const val = $("case-flag-value").value;
    const el = $("flag-check-status");
    el.className = "flag-status-dot";

    const setStatus = (cls, msg) => {
      if (cls) el.classList.add(cls);
      el.title = msg;
      el.setAttribute("aria-label", msg);
    };

    if (!val) {
      setStatus("", "Unchecked");
      return;
    }
    if (val !== val.trim()) {
      setStatus("warn", "Trim leading or trailing spaces");
      return;
    }
    try {
      const re = new RegExp(`^${s.flag_pattern || DEFAULT_FLAG_PATTERN}$`);
      if (re.test(val)) {
        setStatus("valid", "Format ok");
      } else {
        setStatus("warn", "Check flag format");
      }
    } catch {
      setStatus("warn", "Invalid regex pattern");
    }
  }

  /* ---------------- Leads Queue ---------------- */
  function pinLead(type, value) {
    const s = activeSession();
    const clean = (value || "").trim();
    if (!s || !clean) return false;
    if (s.leads.some((l) => l.type === type && l.value === clean)) return false;
    s.leads.push({ id: Math.random().toString(36).slice(2, 8), type, value: clean, status: "new" });
    renderLeads();
    scheduleSave();
    return true;
  }

  function renderLeads() {
    const s = activeSession();
    const ul = $("leads-list");
    if (!s) return;
    $("leads-count").textContent = String(s.leads.length);
    if (s.leads.length === 0) {
      ul.innerHTML = `<li class="muted-label">No pinned leads yet</li>`;
      return;
    }
    ul.innerHTML = s.leads
      .map(
        (l) => `<li class="lead-item" data-lid="${escapeHtml(l.id)}">
          <div class="lead-main">
            <button type="button" class="lead-state-btn ${escapeHtml(l.status)}" data-action="cycle" title="Click to cycle status">${escapeHtml(l.status)}</button>
            <span class="lead-value" title="${escapeHtml(l.type)}: ${escapeHtml(l.value)}">${escapeHtml(l.value)}</span>
          </div>
          <div class="lead-actions">
            <button type="button" class="icon-btn" data-action="dispatch" title="Send to triage module" aria-label="Send lead to triage module">
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M3 8h10M9 4l4 4-4 4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </button>
            <button type="button" class="icon-btn" data-action="remove" title="Remove lead" aria-label="Remove lead">
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
            </button>
          </div>
        </li>`
      )
      .join("");
  }

  function dispatchValue(type, value) {
    const s = activeSession();
    if (!s) return;
    const v = value.trim();
    if (type === "domain" || type === "ip") {
      s.targets.domain = v;
      $("target-domain").value = v;
      $("domain-input").value = v;
      switchTab("domain");
    } else if (type === "username") {
      s.targets.username = v.replace(/^@/, "");
      $("target-username").value = s.targets.username;
      $("identity-user-input").value = s.targets.username;
      switchTab("identity");
    } else if (type === "email") {
      s.targets.email = v;
      $("target-email").value = v;
      $("identity-email-input").value = v;
      switchTab("identity");
    } else if (type === "flag") {
      s.flag_value = v;
      $("case-flag-value").value = v;
      validateFlagInput();
    } else if (type === "base64" || type === "hash" || type === "note") {
      setDecoderInputAndReset(v);
      switchTab("decoder");
    } else if (type === "url") {
      try {
        const host = new URL(v).hostname;
        s.targets.domain = host;
        $("target-domain").value = host;
        $("domain-input").value = host;
      } catch {}
      switchTab("domain");
    }
    renderDorks();
    scheduleSave();
  }

  /* ---------------- Tabs & Hints ---------------- */
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".mode-tab").forEach((b) => {
      const on = b.dataset.tab === tabName;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `panel-${tabName}`);
    });
    updateHintText();
  }

  function updateHintText() {
    $("hint-text").textContent = HINTS[state.activeTab] || "";
    $("hint-strip").hidden = !state.hintsVisible;
  }

  /* ---------------- Safe Markdown Renderer (Playbook) ---------------- */
  function renderMarkdown(mdText) {
    const lines = String(mdText || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let inCode = false;
    let codeLines = [];
    let inList = false;

    const inlineFmt = (raw) => {
      let s = escapeHtml(raw);
      s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
      s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      return s;
    };

    const closeList = () => {
      if (inList) {
        out.push("</ul>");
        inList = false;
      }
    };

    for (const line of lines) {
      if (line.trim().startsWith("```")) {
        closeList();
        if (!inCode) {
          inCode = true;
          codeLines = [];
        } else {
          const codeBody = escapeHtml(codeLines.join("\n"));
          out.push(
            `<div class="md-code-wrap"><pre><code>${codeBody}</code></pre><button type="button" class="md-copy-btn" data-copy-code="1">Copy</button></div>`
          );
          inCode = false;
        }
        continue;
      }
      if (inCode) {
        codeLines.push(line);
        continue;
      }
      const trimmed = line.trim();
      if (!trimmed) {
        closeList();
        continue;
      }
      if (trimmed === "---") {
        closeList();
        continue;
      }
      if (trimmed.startsWith("### ")) {
        closeList();
        out.push(`<h3>${inlineFmt(trimmed.slice(4))}</h3>`);
      } else if (trimmed.startsWith("## ")) {
        closeList();
        out.push(`<h2>${inlineFmt(trimmed.slice(3))}</h2>`);
      } else if (trimmed.startsWith("# ")) {
        closeList();
        out.push(`<h1>${inlineFmt(trimmed.slice(2))}</h1>`);
      } else if (trimmed.startsWith("> ")) {
        closeList();
        out.push(`<blockquote>${inlineFmt(trimmed.slice(2))}</blockquote>`);
      } else if (/^[-*]\s+/.test(trimmed) || /^\d+\.\s+/.test(trimmed)) {
        if (!inList) {
          out.push("<ul>");
          inList = true;
        }
        const item = trimmed.replace(/^([-*]|\d+\.)\s+/, "");
        out.push(`<li>${inlineFmt(item)}</li>`);
      } else {
        closeList();
        out.push(`<p>${inlineFmt(trimmed)}</p>`);
      }
    }
    closeList();
    return out.join("");
  }

  /* ---------------- Render Helpers ---------------- */
  function renderIocChips(iocs) {
    if (!iocs) return "";
    const chips = [];
    (iocs.flags || []).forEach((v) => chips.push({ kind: "flag", value: v, flag: true }));
    (iocs.emails || []).forEach((v) => chips.push({ kind: "email", value: v }));
    (iocs.domains || []).forEach((v) => chips.push({ kind: "domain", value: v }));
    (iocs.ips || []).forEach((v) => chips.push({ kind: "ip", value: v }));
    (iocs.urls || []).forEach((v) => chips.push({ kind: "url", value: v }));
    (iocs.usernames || []).forEach((v) => chips.push({ kind: "username", value: v }));
    (iocs.hashes?.sha256 || []).forEach((v) => chips.push({ kind: "hash", value: v }));
    (iocs.hashes?.sha1 || []).forEach((v) => chips.push({ kind: "hash", value: v }));
    (iocs.hashes?.md5 || []).forEach((v) => chips.push({ kind: "hash", value: v }));
    (iocs.base64_candidates || []).forEach((b) =>
      chips.push({ kind: "base64", value: b.decoded, sub: b.encoded })
    );

    if (chips.length === 0) return "";
    return `<div class="evidence-section">
      <div class="evidence-header">
        <span>Extracted IOCs and flags</span>
        <span class="evidence-meta">Click any token to pin to leads</span>
      </div>
      <div class="evidence-body">
        <div class="token-row">
          ${chips
            .map(
              (c) => `<button type="button" class="ioc-token ${c.flag ? "flag-hit" : ""}" data-pin-kind="${escapeHtml(c.kind)}" data-pin-val="${escapeHtml(c.value)}">
                <span class="ioc-kind">${escapeHtml(c.kind)}</span>
                <span>${escapeHtml(c.value)}</span>
              </button>`
            )
            .join("")}
        </div>
      </div>
    </div>`;
  }

  function renderKvTable(rows, opts = {}) {
    const valid = rows.filter(([, v]) => v !== undefined && v !== null && String(v).trim() !== "");
    if (valid.length === 0) return `<div class="muted-label">No entries</div>`;
    return `<table class="kv-table">
      ${valid
        .map(([k, v]) => {
          const textVal = typeof v === "object" ? JSON.stringify(v) : String(v);
          const actions = opts.withCopy
            ? `<div class="inline-actions">
                <button type="button" class="btn-ghost btn-compact" data-copy-text="${escapeHtml(textVal)}">Copy</button>
                <button type="button" class="btn-ghost btn-compact" data-send-fmt="${escapeHtml(textVal)}">Format</button>
              </div>`
            : "";
          return `<tr><th>${escapeHtml(k)}</th><td><div class="kv-val-wrap"><span class="kv-val-text">${escapeHtml(textVal)}</span>${actions}</div></td></tr>`;
        })
        .join("")}
    </table>`;
  }

  function renderAllStoredResults() {
    const s = activeSession();
    if (!s) return;
    renderFileResults(s.results?.file);
    renderDomainResults(s.results?.domain);
    renderIdentityResults(s.results?.identity, s.results?.github);
    renderDecoderHistory();
    renderDecoderResults(s.results?.decoder);
  }

  /* ---------------- Module: File & Media ---------------- */
  async function runFileTriage() {
    const s = activeSession();
    if (!s || !state.selectedFile) return;
    const pane = $("results-file");
    pane.innerHTML = skeletonHtml(`Analyzing ${state.selectedFile.name}`);
    const form = new FormData();
    form.append("file", state.selectedFile);
    form.append("session_id", s.id);
    form.append("flag_pattern", s.flag_pattern || DEFAULT_FLAG_PATTERN);
    try {
      const data = await api("/api/triage/file", { method: "POST", body: form });
      applyFileResult(s, data);
    } catch (err) {
      pane.innerHTML = `<div class="empty-state">File analysis failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runDemoFileTriage() {
    const s = activeSession();
    if (!s) return;
    const pane = $("results-file");
    pane.innerHTML = skeletonHtml("Generating and analyzing sample_evidence.jpg");
    try {
      const data = await api("/api/triage/file/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: s.id,
          flag_pattern: s.flag_pattern || DEFAULT_FLAG_PATTERN
        })
      });
      $("dropzone-label").textContent = `${data.filename} (${data.size_bytes} bytes — local demo)`;
      applyFileResult(s, data);
    } catch (err) {
      pane.innerHTML = `<div class="empty-state">Demo file analysis failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  function applyFileResult(s, data) {
    s.results.file = data;
    if (data.gps && !s.targets.coords) {
      s.targets.coords = data.gps.coords_str;
      $("target-coords").value = data.gps.coords_str;
      renderDorks();
    }
    renderFileResults(data);
    scheduleSave();
  }

  function renderFileResults(data) {
    const pane = $("results-file");
    if (!data) {
      pane.innerHTML = `<div class="empty-guide">
        <div class="empty-guide-title">Inspect an image, PDF, or binary artifact</div>
        <p class="empty-guide-desc">Scans QR/PDF417/Aztec barcodes, extracts EXIF tags and GPS coordinates, inspects images with flip/contrast/crop, detects trailing bytes after JPEG EOI or PNG IEND, and extracts flags and IOCs.</p>
        <div class="sample-row">
          <button type="button" class="btn-secondary btn-compact" data-demo-file="1">Run sample EXIF JPEG</button>
          <span class="muted-label">Generates a synthetic JPEG with GPS, email comment, and trailing flag</span>
        </div>
      </div>`;
      return;
    }

    const parts = [renderIocChips(data.iocs)];
    const videoFrames = data.video_frames || [];
    const inspectorUrl = data.is_image && data.file_url ? data.file_url : videoFrames[0]?.url || null;
    const inspectorName = data.is_image ? (data.filename || "artifact.png") : (videoFrames[0]?.filename || "frame_001.jpg");

    if (videoFrames.length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>Video keyframes</span>
          <span class="evidence-meta">${videoFrames.length} frames · Click a frame to inspect or crop</span>
        </div>
        <div class="evidence-body">
          <div class="frame-grid">
            ${videoFrames
              .map(
                (fr, idx) => `<button type="button" class="frame-thumb-btn ${idx === 0 ? "active" : ""}" data-frame-url="${escapeHtml(fr.url)}" data-frame-name="${escapeHtml(fr.filename)}">
                  <img class="frame-thumb-img" src="${escapeHtml(fr.url)}" alt="${escapeHtml(fr.filename)}">
                  <span class="frame-thumb-cap">${escapeHtml(fr.filename)}</span>
                </button>`
              )
              .join("")}
          </div>
        </div>
      </div>`);
    }

    if (inspectorUrl) {
      parts.push(`<div class="evidence-section" id="visual-inspector-card">
        <div class="evidence-header">
          <span>Visual inspector</span>
          <span class="evidence-meta" id="inspector-crop-meta">Drag on image to crop</span>
        </div>
        <div class="evidence-body">
          <div class="inspector-toolbar">
            <button type="button" class="btn-secondary btn-compact" id="vis-flip-h">Flip H</button>
            <button type="button" class="btn-secondary btn-compact" id="vis-rotate">Rotate 90°</button>
            <button type="button" class="btn-secondary btn-compact" id="vis-invert">Invert</button>
            <label class="range-field"><span>Contrast</span><input type="range" id="vis-contrast" min="50" max="250" value="100"></label>
            <label class="range-field"><span>Bright</span><input type="range" id="vis-brightness" min="50" max="200" value="100"></label>
            <button type="button" class="btn-ghost btn-compact" id="vis-reset">Reset</button>
            <button type="button" class="btn-secondary btn-compact" id="vis-download-crop">Download crop (.png)</button>
            <button type="button" class="btn-primary btn-compact" id="vis-rescan-crop">Re-scan crop</button>
          </div>
          <div class="canvas-stage">
            <canvas id="visual-canvas" class="visual-canvas"></canvas>
          </div>
        </div>
      </div>`);
    }

    if ((data.barcodes || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>Barcodes and QR codes</span>
          <span class="evidence-meta">${data.barcodes.length} decoded</span>
        </div>
        <div class="evidence-body">
          ${data.barcodes
            .map((b) => {
              const bcbpHtml = b.bcbp
                ? renderKvTable([
                    ["Passenger", b.bcbp.passenger_name],
                    ["PNR", b.bcbp.pnr],
                    ["Route", b.bcbp.route],
                    ["Flight", `${b.bcbp.carrier} ${b.bcbp.flight_number}`.trim()],
                    ["Date hint", `${b.bcbp.date_hint} (Julian ${b.bcbp.julian_day})`],
                    ["Seat", b.bcbp.seat],
                    ["Cabin", b.bcbp.cabin_class]
                  ])
                : "";
              const fmtPrefill = b.bcbp
                ? `${b.bcbp.passenger_name} ${b.bcbp.seat} ${b.bcbp.destination}`.trim()
                : b.text;
              return `<div class="barcode-card">
                <div class="barcode-top">
                  <span class="evidence-meta">${escapeHtml(b.format)}</span>
                  <div class="inline-actions">
                    <button type="button" class="btn-ghost btn-compact" data-copy-text="${escapeHtml(b.text)}">Copy</button>
                    <button type="button" class="btn-ghost btn-compact" data-send-decoder="${escapeHtml(b.text)}">Send to Decoder</button>
                    <button type="button" class="btn-secondary btn-compact" data-send-fmt="${escapeHtml(fmtPrefill)}">To Formatter</button>
                  </div>
                </div>
                <pre class="mono-pre">${escapeHtml(b.text)}</pre>
                ${bcbpHtml}
              </div>`;
            })
            .join("")}
        </div>
      </div>`);
    }

    parts.push(`<div class="evidence-section">
      <div class="evidence-header">
        <span>${escapeHtml(data.filename)}</span>
        <span class="evidence-meta">${data.size_bytes} bytes · ${escapeHtml(data.mime)} · ${data.exiftool_used ? "ExifTool" : "Python Pillow/pypdf"}</span>
      </div>
      <div class="evidence-body">
        ${renderKvTable([
          ["MD5", data.hashes?.md5],
          ["SHA-256", data.hashes?.sha256]
        ])}
        <div class="link-grid">
          <a class="ext-link" href="${escapeHtml(data.hashes?.virustotal_url)}" target="_blank" rel="noopener"><span>VirusTotal hash lookup</span><span class="ext-link-sub">CTI</span></a>
          <a class="ext-link" href="${escapeHtml(data.hashes?.malwarebazaar_url)}" target="_blank" rel="noopener"><span>MalwareBazaar lookup</span><span class="ext-link-sub">CTI</span></a>
          <a class="ext-link" href="https://yandex.com/images/" target="_blank" rel="noopener"><span>Yandex Images</span><span class="ext-link-sub">Reverse</span></a>
          <a class="ext-link" href="https://images.google.com/" target="_blank" rel="noopener"><span>Google Lens / Images</span><span class="ext-link-sub">Reverse</span></a>
          <a class="ext-link" href="https://www.bing.com/visualsearch" target="_blank" rel="noopener"><span>Bing Visual Search</span><span class="ext-link-sub">Reverse</span></a>
          <a class="ext-link" href="https://tineye.com/" target="_blank" rel="noopener"><span>TinEye</span><span class="ext-link-sub">Reverse</span></a>
          <a class="ext-link" href="https://29a.ch/photo-forensics/" target="_blank" rel="noopener"><span>Forensically (ELA)</span><span class="ext-link-sub">Forensics</span></a>
          <a class="ext-link" href="https://zxing.org/w/decode.jspx" target="_blank" rel="noopener"><span>ZXing Online Decoder</span><span class="ext-link-sub">Barcode</span></a>
        </div>
      </div>
    </div>`);

    if (data.gps) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>GPS coordinates detected</span>
          <span class="evidence-meta">${escapeHtml(data.gps.coords_str)}</span>
        </div>
        <div class="evidence-body">
          <div class="link-grid">
            <a class="ext-link" href="${escapeHtml(data.gps.google_maps)}" target="_blank" rel="noopener"><span>Google Maps</span><span class="ext-link-sub">Pin</span></a>
            <a class="ext-link" href="${escapeHtml(data.gps.street_view)}" target="_blank" rel="noopener"><span>Google Street View</span><span class="ext-link-sub">Pano</span></a>
            <a class="ext-link" href="${escapeHtml(data.gps.overpass_turbo)}" target="_blank" rel="noopener"><span>Overpass Turbo (300m)</span><span class="ext-link-sub">OSM</span></a>
            <a class="ext-link" href="${escapeHtml(data.gps.suncalc)}" target="_blank" rel="noopener"><span>SunCalc shadow check</span><span class="ext-link-sub">Time</span></a>
          </div>
        </div>
      </div>`);
    }

    const carving = data.carving || {};
    if (carving.trailing?.has_trailing || (carving.embedded_signatures || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>Trailing bytes and embedded headers</span>
          <span class="evidence-meta">Carving check</span>
        </div>
        <div class="evidence-body">
          ${carving.trailing?.has_trailing ? renderKvTable([
            ["Container", carving.trailing.container],
            ["Trailing bytes", carving.trailing.byte_count],
            ["Preview", carving.trailing.preview]
          ]) : ""}
          ${(carving.embedded_signatures || []).length > 0 ? renderKvTable(
            carving.embedded_signatures.map((e) => [e.type, `offset ${e.offset} (${e.hex_offset})`])
          ) : ""}
        </div>
      </div>`);
    }

    const metaRows = Object.entries(data.metadata || {});
    parts.push(`<div class="evidence-section">
      <div class="evidence-header">
        <span>Metadata fields</span>
        <span class="evidence-meta">${metaRows.length} tags</span>
      </div>
      <div class="evidence-body">${renderKvTable(metaRows)}</div>
    </div>`);

    if (data.pdf_text_preview) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>PDF extracted text and annotations</span></div>
        <div class="evidence-body"><pre class="mono-pre">${escapeHtml(data.pdf_text_preview)}</pre></div>
      </div>`);
    }
    if ((data.interesting_strings || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>Interesting ASCII strings</span>
          <span class="evidence-meta">${data.string_count} total strings</span>
        </div>
        <div class="evidence-body"><pre class="mono-pre">${escapeHtml(data.interesting_strings.join("\n"))}</pre></div>
      </div>`);
    }

    pane.innerHTML = parts.join("");
    if (inspectorUrl) {
      initVisualInspector(inspectorUrl, inspectorName);
    }
  }

  /* ---------------- Visual Inspector Canvas ---------------- */
  function initVisualInspector(fileUrl, filename) {
    const canvas = $("visual-canvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const img = new Image();
    const vis = {
      img,
      filename,
      flipH: false,
      rot: 0,
      invert: false,
      contrast: 100,
      brightness: 100,
      crop: null,
      dragging: false,
      startX: 0,
      startY: 0
    };
    state.inspector = vis;

    function buildTransformedOffscreen() {
      const w = img.naturalWidth;
      const h = img.naturalHeight;
      const swapped = vis.rot % 180 !== 0;
      const off = document.createElement("canvas");
      off.width = swapped ? h : w;
      off.height = swapped ? w : h;
      const octx = off.getContext("2d");
      octx.filter = `contrast(${vis.contrast}%) brightness(${vis.brightness}%) invert(${vis.invert ? 100 : 0}%)`;
      octx.translate(off.width / 2, off.height / 2);
      octx.rotate((vis.rot * Math.PI) / 180);
      octx.scale(vis.flipH ? -1 : 1, 1);
      octx.drawImage(img, -w / 2, -h / 2);
      return off;
    }

    function draw() {
      if (!img.naturalWidth) return;
      const off = buildTransformedOffscreen();
      canvas.width = off.width;
      canvas.height = off.height;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(off, 0, 0);

      if (vis.crop && vis.crop.w > 4 && vis.crop.h > 4) {
        ctx.save();
        ctx.fillStyle = "rgba(224, 145, 50, 0.2)";
        ctx.fillRect(vis.crop.x, vis.crop.y, vis.crop.w, vis.crop.h);
        ctx.strokeStyle = "#e09132";
        ctx.lineWidth = Math.max(2, Math.round(canvas.width / 350));
        ctx.strokeRect(vis.crop.x, vis.crop.y, vis.crop.w, vis.crop.h);
        ctx.restore();
        $("inspector-crop-meta").textContent = `Crop ${Math.round(vis.crop.w)}×${Math.round(vis.crop.h)} px`;
      } else {
        $("inspector-crop-meta").textContent = `${canvas.width}×${canvas.height} px · Drag to crop`;
      }
    }

    function exportCroppedCanvas() {
      const off = buildTransformedOffscreen();
      const c = vis.crop && vis.crop.w > 4 && vis.crop.h > 4 ? vis.crop : { x: 0, y: 0, w: off.width, h: off.height };
      const sx = Math.max(0, Math.round(c.x));
      const sy = Math.max(0, Math.round(c.y));
      const sw = Math.min(off.width - sx, Math.max(1, Math.round(c.w)));
      const sh = Math.min(off.height - sy, Math.max(1, Math.round(c.h)));
      const out = document.createElement("canvas");
      out.width = sw;
      out.height = sh;
      out.getContext("2d").drawImage(off, sx, sy, sw, sh, 0, 0, sw, sh);
      return out;
    }

    function toCanvasPoint(e) {
      const rect = canvas.getBoundingClientRect();
      return {
        x: ((e.clientX - rect.left) / Math.max(1, rect.width)) * canvas.width,
        y: ((e.clientY - rect.top) / Math.max(1, rect.height)) * canvas.height
      };
    }

    img.onload = draw;
    img.src = fileUrl;

    $("vis-flip-h").onclick = () => { vis.flipH = !vis.flipH; draw(); };
    $("vis-rotate").onclick = () => { vis.rot = (vis.rot + 90) % 360; vis.crop = null; draw(); };
    $("vis-invert").onclick = () => { vis.invert = !vis.invert; draw(); };
    $("vis-contrast").oninput = (e) => { vis.contrast = Number(e.target.value); draw(); };
    $("vis-brightness").oninput = (e) => { vis.brightness = Number(e.target.value); draw(); };
    $("vis-reset").onclick = () => {
      vis.flipH = false;
      vis.rot = 0;
      vis.invert = false;
      vis.contrast = 100;
      vis.brightness = 100;
      vis.crop = null;
      $("vis-contrast").value = "100";
      $("vis-brightness").value = "100";
      draw();
    };

    canvas.onmousedown = (e) => {
      const pt = toCanvasPoint(e);
      vis.dragging = true;
      vis.startX = pt.x;
      vis.startY = pt.y;
      vis.crop = null;
    };
    canvas.onmousemove = (e) => {
      if (!vis.dragging) return;
      const pt = toCanvasPoint(e);
      vis.crop = {
        x: Math.min(vis.startX, pt.x),
        y: Math.min(vis.startY, pt.y),
        w: Math.abs(pt.x - vis.startX),
        h: Math.abs(pt.y - vis.startY)
      };
      draw();
    };
    window.addEventListener("mouseup", () => {
      if (vis.dragging) {
        vis.dragging = false;
        if (vis.crop && (vis.crop.w < 5 || vis.crop.h < 5)) {
          vis.crop = null;
          draw();
        }
      }
    });

    $("vis-download-crop").onclick = () => {
      const out = exportCroppedCanvas();
      const a = document.createElement("a");
      a.href = out.toDataURL("image/png");
      const base = filename.replace(/\.[^.]+$/, "");
      a.download = `${base}_crop.png`;
      a.click();
    };

    $("vis-rescan-crop").onclick = () => {
      const s = activeSession();
      if (!s) return;
      const out = exportCroppedCanvas();
      out.toBlob(async (blob) => {
        if (!blob) return;
        const base = filename.replace(/\.[^.]+$/, "");
        const cropName = `${base}_crop.png`;
        const form = new FormData();
        form.append("file", blob, cropName);
        form.append("session_id", s.id);
        form.append("flag_pattern", s.flag_pattern || DEFAULT_FLAG_PATTERN);
        $("results-file").innerHTML = skeletonHtml(`Re-scanning ${cropName}`);
        try {
          const resData = await api("/api/triage/file", { method: "POST", body: form });
          applyFileResult(s, resData);
        } catch (err) {
          $("results-file").innerHTML = `<div class="empty-state">Re-scan failed: ${escapeHtml(err.message)}</div>`;
        }
      }, "image/png");
    };
  }

  /* ---------------- Module: Domain & IOC ---------------- */
  async function runDomainTriage() {
    const s = activeSession();
    const target = $("domain-input").value.trim();
    if (!s || !target) return;
    s.targets.domain = target;
    $("target-domain").value = target;
    renderDorks();

    const pane = $("results-domain");
    pane.innerHTML = skeletonHtml(`Querying DNS, crt.sh, Wayback, and RDAP for ${target}`);
    try {
      const data = await api("/api/triage/domain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          flag_pattern: s.flag_pattern || DEFAULT_FLAG_PATTERN,
          fetch_http: $("domain-fetch-http").checked,
          session_id: s.id
        })
      });
      s.results.domain = data;
      renderDomainResults(data);
      scheduleSave();
    } catch (err) {
      pane.innerHTML = `<div class="empty-state">Domain lookup failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderDomainResults(data) {
    const pane = $("results-domain");
    if (!data) {
      pane.innerHTML = `<div class="empty-guide">
        <div class="empty-guide-title">Query DNS records, certificates, archives, and RDAP</div>
        <p class="empty-guide-desc">Checks A, AAAA, TXT, MX, NS, CNAME, SOA, and DMARC records, pulls subdomains from crt.sh, lists Wayback snapshots, and optionally inspects HTML comments and robots.txt.</p>
        <div class="sample-row">
          <span class="muted-label">Try sample:</span>
          <button type="button" class="ioc-token" data-sample-domain="example.com">example.com</button>
          <button type="button" class="ioc-token" data-sample-domain="1.1.1.1">1.1.1.1</button>
        </div>
      </div>`;
      return;
    }
    if (data.error) {
      pane.innerHTML = `<div class="empty-state">${escapeHtml(data.error)}</div>`;
      return;
    }

    const parts = [renderIocChips(data.iocs)];

    if (!data.is_ip) {
      const dnsRows = Object.entries(data.dns || {}).map(([rt, vals]) => [rt, vals.join("\n")]);
      const parkBadge = data.parking_provider
        ? ` · <span class="badge-warn">Parked: ${escapeHtml(data.parking_provider)}</span>`
        : "";
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>DNS records</span><span class="evidence-meta">${escapeHtml(data.target)}${parkBadge}</span></div>
        <div class="evidence-body">${renderKvTable(dnsRows)}</div>
      </div>`);

      const subs = data.crtsh?.subdomains || [];
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Certificate transparency (crt.sh)</span><span class="evidence-meta">${data.crtsh?.total || 0} subdomains</span></div>
        <div class="evidence-body">
          ${data.crtsh?.error ? `<div class="muted-label">${escapeHtml(data.crtsh.error)}</div>` : ""}
          ${subs.length ? `<pre class="mono-pre">${escapeHtml(subs.join("\n"))}</pre>` : `<div class="muted-label">No subdomains returned</div>`}
        </div>
      </div>`);
    } else if (data.ip_geo && Object.keys(data.ip_geo).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>IP geolocation and ASN</span><span class="evidence-meta">${escapeHtml(data.target)}</span></div>
        <div class="evidence-body">${renderKvTable(Object.entries(data.ip_geo))}</div>
      </div>`);
    }

    const snaps = data.wayback?.snapshots || [];
    parts.push(`<div class="evidence-section">
      <div class="evidence-header"><span>Wayback Machine snapshots</span><span class="evidence-meta">${snaps.length} URLs</span></div>
      <div class="evidence-body">
        ${snaps.length ? `<div class="link-grid">${snaps.slice(0, 24).map((sn) => `<a class="ext-link" href="${escapeHtml(sn.archive_url)}" target="_blank" rel="noopener"><span>${escapeHtml(sn.original.slice(0, 42))}</span><span class="ext-link-sub">${escapeHtml(sn.timestamp.slice(0, 8))}</span></a>`).join("")}</div>` : `<div class="muted-label">No archived snapshots found</div>`}
      </div>
    </div>`);

    const rdap = data.rdap || {};
    parts.push(`<div class="evidence-section">
      <div class="evidence-header"><span>RDAP registration</span></div>
      <div class="evidence-body">${rdap.error ? `<div class="muted-label">${escapeHtml(rdap.error)}</div>` : renderKvTable([
        ["Parking detected", data.parking_provider],
        ["Name", rdap.name],
        ["Status", (rdap.status || []).join(", ")],
        ["Nameservers", (rdap.nameservers || []).join(", ")],
        ["Entities", (rdap.entities || []).join(" | ")],
        ["Events", (rdap.events || []).map((e) => `${e.action}: ${e.date}`).join("\n")]
      ])}</div>
    </div>`);

    if (data.http) {
      const h = data.http;
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Passive HTTP inspection</span><span class="evidence-meta">${h.status_code || h.error || ""}</span></div>
        <div class="evidence-body">
          ${h.error ? `<div class="muted-label">${escapeHtml(h.error)}</div>` : renderKvTable([
            ["Final URL", h.url],
            ["Title", h.title],
            ["HTML comments", (h.comments || []).join("\n")],
            ["robots.txt", h.robots_txt],
            ["security.txt", h.security_txt],
            ["Headers", h.headers]
          ])}
        </div>
      </div>`);
    }

    pane.innerHTML = parts.join("");
  }

  /* ---------------- Module: Identity & GitHub ---------------- */
  async function runGithubScan() {
    const s = activeSession();
    const target = $("identity-user-input").value.trim();
    if (!s || !target) return;
    s.targets.username = target.replace(/^@/, "");
    $("target-username").value = s.targets.username;
    renderDorks();

    const pane = $("results-identity");
    pane.innerHTML = skeletonHtml(`Scanning GitHub repos, gists, and commit .patch emails for ${target}`);
    try {
      const data = await api("/api/triage/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, flag_pattern: s.flag_pattern || DEFAULT_FLAG_PATTERN, session_id: s.id })
      });
      s.results.github = data;
      renderIdentityResults(s.results.identity, data);
      scheduleSave();
    } catch (err) {
      pane.innerHTML = `<div class="empty-state">GitHub scan failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runIdentityChecks(includeSites, includeGrav) {
    const s = activeSession();
    if (!s) return;
    const username = includeSites ? $("identity-user-input").value.trim() : "";
    const email = includeGrav ? $("identity-email-input").value.trim() : "";
    if (!username && !email) return;

    if (username) {
      s.targets.username = username.replace(/^@/, "");
      $("target-username").value = s.targets.username;
    }
    if (email) {
      s.targets.email = email;
      $("target-email").value = email;
    }
    renderDorks();

    const pane = $("results-identity");
    pane.innerHTML = skeletonHtml(`Checking ${username ? "Top-20 CTF sites" : "Gravatar"}`);
    try {
      const data = await api("/api/triage/identity", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, email, session_id: s.id })
      });
      s.results.identity = {
        username: username || s.results.identity?.username || "",
        sites: includeSites ? data.sites : s.results.identity?.sites || [],
        gravatar: includeGrav ? data.gravatar : s.results.identity?.gravatar || {}
      };
      renderIdentityResults(s.results.identity, s.results.github);
      scheduleSave();
    } catch (err) {
      pane.innerHTML = `<div class="empty-state">Identity lookup failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runCliJob(tool) {
    const target = tool === "sherlock" ? $("identity-user-input").value.trim() : $("identity-email-input").value.trim();
    if (!target) return;
    const pane = $("results-identity");
    try {
      const job = await api("/api/jobs/cli", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tool, target })
      });
      const containerId = `job-${job.job_id}`;
      const existing = activeSession()?.results;
      renderIdentityResults(existing?.identity, existing?.github);
      const box = document.createElement("div");
      box.className = "evidence-section";
      box.id = containerId;
      box.innerHTML = `<div class="evidence-header"><span>CLI job: ${escapeHtml(tool)} (${escapeHtml(target)})</span><span class="evidence-meta">running</span></div><div class="evidence-body"><pre class="mono-pre">Running background scan...</pre></div>`;
      pane.prepend(box);
      pollJob(job.job_id, containerId);
    } catch (err) {
      alert(`CLI scan error: ${err.message}`);
    }
  }

  function pollJob(jobId, containerId) {
    clearInterval(state.jobPollers[jobId]);
    state.jobPollers[jobId] = setInterval(async () => {
      try {
        const j = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
        const el = $(containerId);
        if (!el) {
          clearInterval(state.jobPollers[jobId]);
          return;
        }
        el.querySelector(".evidence-meta").textContent = `${j.status} (${j.elapsed_sec}s)`;
        if (j.status !== "running") {
          el.querySelector(".mono-pre").textContent = j.output || "(no output)";
          clearInterval(state.jobPollers[jobId]);
        }
      } catch {
        clearInterval(state.jobPollers[jobId]);
      }
    }, 1500);
  }

  function renderIdentityResults(identityData, ghData) {
    const pane = $("results-identity");
    if (!identityData && !ghData) {
      pane.innerHTML = `<div class="empty-guide">
        <div class="empty-guide-title">Pivot across GitHub commits, Top-20 CTF sites, and Gravatar</div>
        <p class="empty-guide-desc">Enter a handle or owner/repo above to dump commit author emails (.patch trick) and gists, or enter an email for Gravatar and Holehe checks. Sherlock and Holehe run asynchronously so you can keep working.</p>
        <div class="sample-row">
          <span class="muted-label">Try sample GitHub user:</span>
          <button type="button" class="ioc-token" data-sample-github="octocat">octocat</button>
        </div>
      </div>`;
      return;
    }

    const parts = [];
    if (ghData) {
      if (ghData.error) {
        parts.push(`<div class="evidence-section"><div class="evidence-body"><div class="muted-label">${escapeHtml(ghData.error)}</div></div></div>`);
      } else {
        parts.push(renderIocChips(ghData.iocs));
        const p = ghData.profile || {};
        parts.push(`<div class="evidence-section">
          <div class="evidence-header"><span>GitHub profile: ${escapeHtml(p.login)}</span><span class="evidence-meta">${p.public_repos || 0} repos · ${p.public_gists || 0} gists</span></div>
          <div class="evidence-body">${renderKvTable([
            ["Name", p.name],
            ["Bio", p.bio],
            ["Email", p.email],
            ["Location", p.location],
            ["Blog", p.blog],
            ["Twitter", p.twitter_username],
            ["Commit emails (.patch)", (ghData.commit_emails || []).map((e) => `${e.email} (${e.names.join(", ")})`).join("\n")],
            ["Recent commits", (ghData.recent_commits || []).map((c) => `[${c.repo}] ${c.sha}: ${c.message}`).join("\n")],
            ["Gists", (ghData.gists || []).map((g) => `${g.html_url} — ${g.description || g.files.join(", ")}`).join("\n")]
          ])}</div>
        </div>`);
      }
    }

    if (identityData?.gravatar && Object.keys(identityData.gravatar).length > 0) {
      const g = identityData.gravatar;
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Gravatar lookup</span><span class="evidence-meta">MD5 ${escapeHtml(g.md5 || "")}</span></div>
        <div class="evidence-body">${g.found ? renderKvTable([
          ["Display name", g.display_name],
          ["Username", g.preferred_username],
          ["About", g.about_me],
          ["Profile URL", g.profile_url]
        ]) : `<div class="muted-label">No public Gravatar profile</div>`}</div>
      </div>`);
    }

    if ((identityData?.sites || []).length > 0) {
      const foundCount = identityData.sites.filter((x) => x.status === "found").length;
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Top-20 CTF platform check (${escapeHtml(identityData.username)})</span><span class="evidence-meta">${foundCount} found</span></div>
        <div>${identityData.sites.map((st) => `<div class="site-row">
          <a class="btn-link" href="${escapeHtml(st.url)}" target="_blank" rel="noopener">${escapeHtml(st.site)}</a>
          <span class="${st.status === "found" ? "site-found" : st.status === "uncertain" ? "site-uncertain" : "site-missing"}">${escapeHtml(st.status)} (${st.http_code})</span>
        </div>`).join("")}</div>
      </div>`);
    }

    pane.innerHTML = parts.join("");
  }

  /* ---------------- Module: Dorks & Sites ---------------- */
  function renderDorks() {
    const s = activeSession();
    if (!s) return;
    const t = s.targets || {};
    const q = (str) => encodeURIComponent(str);
    const handle = (t.username || "").trim() || "TARGET_USER";
    const email = (t.email || "").trim() || "TARGET_EMAIL";
    const domain = (t.domain || "").trim() || "example.com";
    const kw = (t.keyword || "").trim() || handle;
    const coords = (t.coords || "").trim();

    const groups = [
      {
        title: "Search and Google Dorks",
        links: [
          ["Google exact keyword", `"${kw}"`, `https://www.google.com/search?q=${q(`"${kw}"`)}`],
          ["Email × keyword", `"${email}" "${kw}"`, `https://www.google.com/search?q=${q(`"${email}" "${kw}"`)}`],
          ["Domain × keyword", `"${domain}" "${kw}"`, `https://www.google.com/search?q=${q(`"${domain}" "${kw}"`)}`],
          ["Event gala / dinner", `"${kw}" gala OR dinner OR reception`, `https://www.google.com/search?q=${q(`"${kw}" gala OR dinner OR conference OR reception`)}`],
          ["Google News search", kw, `https://www.google.com/search?q=${q(`"${kw}"`)}&tbm=nws`],
          ["Google GitHub dork", `site:github.com "${kw}"`, `https://www.google.com/search?q=${q(`site:github.com "${kw}"`)}`],
          ["Google Pastebin dork", `site:pastebin.com "${kw}"`, `https://www.google.com/search?q=${q(`site:pastebin.com "${kw}"`)}`],
          ["Google PDF / doc dork", `site:${domain} filetype:pdf`, `https://www.google.com/search?q=${q(`site:${domain} filetype:pdf`)}`],
          ["GitHub code search", `"${kw}"`, `https://github.com/search?q=${q(`"${kw}"`)}&type=code`],
          ["GitHub commit search", `"${email !== "TARGET_EMAIL" ? email : kw}"`, `https://github.com/search?q=${q(`"${email !== "TARGET_EMAIL" ? email : kw}"`)}&type=commits`],
          ["BlueSky post search", kw, `https://bsky.app/search?q=${q(kw)}`]
        ]
      },
      {
        title: "GEOINT and Visual Verification",
        links: [
          ["Yandex Images", "Best for architecture/places", "https://yandex.com/images/"],
          ["Google Lens / Images", "Crop signs before upload", "https://images.google.com/"],
          ["TinEye", "Exact image matches", "https://tineye.com/"],
          ["Bing Visual Search", "Alternate reverse index", "https://www.bing.com/visualsearch"],
          ["Uniform / vehicle lookup", `${kw} uniform/ambulance`, `https://www.google.com/search?tbm=isch&q=${q(`"${kw}" police uniform OR ambulance`)}`],
          ["Google Maps / Street View", coords || kw, coords ? `https://www.google.com/maps?q=${q(coords)}` : `https://www.google.com/maps/search/${q(kw)}`],
          ["Overpass Turbo", "OSM spatial query", coords ? `https://overpass-turbo.eu/?C=${q(coords.replace(/\s+/g, "").replace(",", ";") + ";16")}` : "https://overpass-turbo.eu/"],
          ["SunCalc", "Shadow angle / time", coords ? `https://www.suncalc.org/#/${coords.replace(/\s+/g, "")},16` : "https://www.suncalc.org/"]
        ]
      },
      {
        title: "Threat Intel, CTI, and Archive Pivots",
        links: [
          ["crt.sh Cert Logs", domain, `https://crt.sh/?q=${q(`%.${domain}`)}`],
          ["Wayback Machine", domain, `https://web.archive.org/web/*/${domain}`],
          ["Archive.today", domain, `https://archive.ph/${domain}`],
          ["ViewDNS.info", domain, `https://viewdns.info/dnsrecord/?domain=${q(domain)}`],
          ["ViewDNS Reverse WHOIS", email !== "TARGET_EMAIL" ? email : domain, `https://viewdns.info/reversewhois/?q=${q(email !== "TARGET_EMAIL" ? email : domain)}`],
          ["Whoxy Reverse WHOIS", email !== "TARGET_EMAIL" ? email : "Search by email/name", "https://www.whoxy.com/"],
          ["Shodan", domain, `https://www.shodan.io/search?query=${q(domain)}`],
          ["Censys Search", domain, `https://search.censys.io/search?resource=hosts&q=${q(domain)}`],
          ["VirusTotal", domain, `https://www.virustotal.com/gui/search/${q(domain)}`],
          ["URLScan.io", domain, `https://urlscan.io/search/#${q(domain)}`],
          ["WhatsMyName", handle, `https://whatsmyname.app/?q=${q(handle)}`],
          ["Tor Metrics", "Relay fingerprint", "https://metrics.torproject.org/rs.html"]
        ]
      }
    ];

    $("results-dorks").innerHTML = groups
      .map(
        (g) => `<div class="evidence-section">
          <div class="evidence-header"><span>${escapeHtml(g.title)}</span></div>
          <div class="evidence-body">
            <div class="link-grid">
              ${g.links
                .map(
                  ([label, sub, url]) => `<a class="ext-link" href="${escapeHtml(url)}" target="_blank" rel="noopener">
                    <span>${escapeHtml(label)}</span>
                    <span class="ext-link-sub">${escapeHtml(sub.slice(0, 26))}</span>
                  </a>`
                )
                .join("")}
            </div>
          </div>
        </div>`
      )
      .join("");
  }

  function updateDateNormalizer() {
    const raw = ($("date-norm-input")?.value || "").trim();
    const out = $("date-norm-chips");
    if (!out) return;
    if (!raw) {
      out.innerHTML = `<span class="muted-label">Enter a date to generate ISO, WHOIS, and flag chips</span>`;
      return;
    }
    const parsed = new Date(raw);
    if (Number.isNaN(parsed.getTime())) {
      out.innerHTML = `<span class="muted-label">Could not parse date</span>`;
      return;
    }
    const yyyy = parsed.getFullYear();
    const mm = String(parsed.getMonth() + 1).padStart(2, "0");
    const dd = String(parsed.getDate()).padStart(2, "0");
    const monthsShort = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const monthsFull = [
      "JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
      "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER"
    ];
    const iso = `${yyyy}-${mm}-${dd}`;
    const whois = `${dd}-${monthsShort[parsed.getMonth()]}-${yyyy}`;
    const flagDate = `${dd}_${monthsFull[parsed.getMonth()]}_${yyyy}`;
    out.innerHTML = [
      ["ISO", iso],
      ["WHOIS", whois],
      ["Flag", flagDate]
    ]
      .map(
        ([k, v]) => `<button type="button" class="ioc-token" data-date-chip="${escapeHtml(v)}" title="Click to copy and set Keyword">
          <span class="ioc-kind">${k}</span><span>${escapeHtml(v)}</span>
        </button>`
      )
      .join("");
  }

  /* ---------------- Module: Decoder ---------------- */
  const MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", ".----.": "'", "-.-.--": "!",
    "-..-.": "/", "-.--.": "(", "-.--.-": ")", ".-...": "&", "---...": ":",
    "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-", "..--.-": "_",
    ".-..-.": '"', ".--.-.": "@"
  };

  function shiftCaesar(text, delta) {
    const k = ((delta % 26) + 26) % 26;
    return text.replace(/[A-Za-z]/g, (ch) => {
      const base = ch <= "Z" ? 65 : 97;
      return String.fromCharCode(((ch.charCodeAt(0) - base + k) % 26) + base);
    });
  }

  function applyAtbash(text) {
    return text.replace(/[A-Za-z]/g, (ch) => {
      const base = ch <= "Z" ? 65 : 97;
      return String.fromCharCode(base + (25 - (ch.charCodeAt(0) - base)));
    });
  }

  function transformTextClient(op, text) {
    if (op === "reverse") return { text: [...text].reverse().join(""), label: "Reverse" };
    if (op === "rot13") return { text: shiftCaesar(text, 13), label: "ROT13" };
    if (op === "atbash") return { text: applyAtbash(text), label: "Atbash" };
    if (op === "caesar-plus") return { text: shiftCaesar(text, 1), label: "Caesar +1", shiftDelta: 1 };
    if (op === "caesar-minus") return { text: shiftCaesar(text, -1), label: "Caesar -1", shiftDelta: -1 };
    if (op === "upper") return { text: text.toUpperCase(), label: "UPPER" };
    if (op === "lower") return { text: text.toLowerCase(), label: "lower" };

    if (op === "b64-dec") {
      let clean = text.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
      if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) throw new Error("Invalid Base64 characters");
      while (clean.length % 4 !== 0) clean += "=";
      let bin;
      try {
        bin = atob(clean);
      } catch {
        throw new Error("Invalid Base64 string");
      }
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), label: "Base64 Dec" };
    }

    if (op === "b64-enc") {
      const bytes = new TextEncoder().encode(text);
      let bin = "";
      bytes.forEach((b) => { bin += String.fromCharCode(b); });
      return { text: btoa(bin), label: "Base64 Enc" };
    }

    if (op === "b32-dec") {
      const clean = text.replace(/[\s=]+/g, "").toUpperCase();
      if (!clean || !/^[A-Z2-7]+$/.test(clean)) throw new Error("Invalid Base32 characters");
      const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      let bits = 0;
      let val = 0;
      const out = [];
      for (const ch of clean) {
        val = (val << 5) | alpha.indexOf(ch);
        bits += 5;
        if (bits >= 8) {
          out.push((val >>> (bits - 8)) & 0xff);
          bits -= 8;
        }
      }
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(out)), label: "Base32 Dec" };
    }

    if (op === "hex-dec") {
      const clean = text.replace(/0x/gi, "").replace(/[\s:-]+/g, "");
      if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
        throw new Error("Invalid Hex (need even hex digits)");
      }
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < clean.length; i += 2) {
        bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
      }
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), label: "Hex Dec" };
    }

    if (op === "hex-enc") {
      const bytes = new TextEncoder().encode(text);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      return { text: hex, label: "Hex Enc" };
    }

    if (op === "url-dec") {
      try {
        return { text: decodeURIComponent(text.replace(/\+/g, " ")), label: "URL Dec" };
      } catch {
        throw new Error("Invalid URL encoding");
      }
    }

    if (op === "bin-dec") {
      const trimmed = text.trim();
      let tokens = trimmed.split(/[\s,]+/).filter(Boolean);
      if (tokens.length === 1 && /^[01]+$/.test(tokens[0]) && tokens[0].length > 8 && tokens[0].length % 8 === 0) {
        tokens = tokens[0].match(/.{8}/g) || [];
      }
      if (!tokens.length || !tokens.every((t) => /^[01]{1,8}$/.test(t))) {
        throw new Error("Invalid binary (expect 8-bit groups)");
      }
      const bytes = new Uint8Array(tokens.map((t) => parseInt(t, 2)));
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), label: "Binary Dec" };
    }

    if (op === "dec-ascii") {
      const tokens = text.trim().split(/[\s,]+/).filter(Boolean);
      if (!tokens.length || !tokens.every((t) => /^\d{1,3}$/.test(t) && Number(t) <= 255)) {
        throw new Error("Invalid decimal ASCII (expect 0-255 values)");
      }
      const bytes = new Uint8Array(tokens.map((t) => Number(t)));
      return { text: new TextDecoder("utf-8", { fatal: false }).decode(bytes), label: "Decimal Dec" };
    }

    if (op === "morse-dec") {
      const words = text.trim().split(/\s*[/|]\s*|\s{2,}/);
      let matched = 0;
      const decodedWords = words.map((w) =>
        w
          .trim()
          .split(/\s+/)
          .filter(Boolean)
          .map((sym) => {
            if (MORSE_MAP[sym]) {
              matched += 1;
              return MORSE_MAP[sym];
            }
            return sym;
          })
          .join("")
      );
      if (matched === 0) throw new Error("No Morse tokens matched");
      return { text: decodedWords.join(" "), label: "Morse Dec" };
    }

    throw new Error("Unsupported transform");
  }

  function setDecoderFeedback(msg, isWarn = false) {
    const el = $("dec-op-feedback");
    if (!el) return;
    el.textContent = msg || "";
    el.classList.toggle("warn", Boolean(isWarn));
  }

  function updateDecoderToolbarUI() {
    const st = state.decoderStack;
    const trailEl = $("dec-step-trail");
    const undoBtn = $("btn-dec-undo");
    const redoBtn = $("btn-dec-redo");
    const resetBtn = $("btn-dec-reset");
    const caesarEl = $("dec-caesar-badge");

    if (trailEl) {
      const activeLabels = st.entries.slice(0, st.index + 1).map((e) => e.label);
      const shown = activeLabels.length > 4 ? ["…", ...activeLabels.slice(-4)] : activeLabels;
      trailEl.textContent = shown.join(" → ");
    }
    if (undoBtn) undoBtn.disabled = st.index <= 0;
    if (redoBtn) redoBtn.disabled = st.index >= st.entries.length - 1;
    if (resetBtn) resetBtn.disabled = st.entries.length <= 1 && st.index === 0;
    if (caesarEl) {
      const norm = ((st.caesarShift % 26) + 26) % 26;
      caesarEl.textContent = `Shift ${norm}`;
    }
  }

  function resetDecoderStack(text = "") {
    state.decoderStack = {
      entries: [{ text, label: "Original" }],
      index: 0,
      caesarShift: 0
    };
    const inputEl = $("decoder-input");
    if (inputEl) inputEl.value = text;
    setDecoderFeedback("");
    updateDecoderToolbarUI();
  }

  function setDecoderInputAndReset(text) {
    resetDecoderStack(text || "");
  }

  function syncDecoderStackFromInput() {
    const st = state.decoderStack;
    const currentText = $("decoder-input")?.value || "";
    const activeEntry = st.entries[st.index];
    if (activeEntry && currentText === activeEntry.text) return;
    if (st.entries.length === 1 && !st.entries[0].text) {
      st.entries[0] = { text: currentText, label: "Original" };
    } else {
      st.entries = st.entries.slice(0, st.index + 1);
      st.entries.push({ text: currentText, label: "Edit" });
      st.index = st.entries.length - 1;
    }
    updateDecoderToolbarUI();
  }

  function pushDecoderStep(nextText, label, shiftDelta = 0) {
    const st = state.decoderStack;
    st.entries = st.entries.slice(0, st.index + 1);
    st.entries.push({ text: nextText, label });
    st.index = st.entries.length - 1;
    if (shiftDelta) st.caesarShift += shiftDelta;
    $("decoder-input").value = nextText;
    setDecoderFeedback("");
    updateDecoderToolbarUI();
  }

  function applyDecoderTransform(op) {
    syncDecoderStackFromInput();
    const text = $("decoder-input").value;
    if (!text) {
      setDecoderFeedback("Enter text first", true);
      return;
    }
    try {
      const res = transformTextClient(op, text);
      pushDecoderStep(res.text, res.label, res.shiftDelta || 0);
    } catch (err) {
      setDecoderFeedback(err.message, true);
    }
  }

  function stepDecoderHistory(delta) {
    const st = state.decoderStack;
    const nextIdx = st.index + delta;
    if (nextIdx < 0 || nextIdx >= st.entries.length) return;
    st.index = nextIdx;
    $("decoder-input").value = st.entries[nextIdx].text;
    setDecoderFeedback("");
    updateDecoderToolbarUI();
  }

  function resetDecoderToOriginal() {
    const st = state.decoderStack;
    if (!st.entries.length) return;
    const origText = st.entries[0].text;
    resetDecoderStack(origText);
  }

  function applyDecoderReplace() {
    syncDecoderStackFromInput();
    const text = $("decoder-input").value;
    const find = $("dec-find").value;
    const rep = $("dec-replace").value;
    const matchCase = $("dec-replace-case").checked;
    if (!text) {
      setDecoderFeedback("Enter text first", true);
      return;
    }
    if (!find) {
      setDecoderFeedback("Enter text to find", true);
      return;
    }
    const esc = find.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(esc, matchCase ? "g" : "gi");
    const next = text.replace(re, () => rep);
    if (next === text) {
      setDecoderFeedback(`"${find}" not found`, true);
      return;
    }
    pushDecoderStep(next, `Replace "${find.slice(0, 12)}"`);
  }

  function applyDecoderSwap() {
    syncDecoderStackFromInput();
    const text = $("decoder-input").value;
    const a = $("dec-find").value;
    const b = $("dec-replace").value;
    const matchCase = $("dec-replace-case").checked;
    if (!text || !a || !b) {
      setDecoderFeedback("Enter text and both Find and Replace values to swap", true);
      return;
    }
    const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(${esc(a)}|${esc(b)})`, matchCase ? "g" : "gi");
    const aLow = a.toLowerCase();
    const next = text.replace(re, (m) => {
      const isA = matchCase ? m === a : m.toLowerCase() === aLow;
      return isA ? b : a;
    });
    if (next === text) {
      setDecoderFeedback("Neither term found", true);
      return;
    }
    pushDecoderStep(next, `Swap ${a.slice(0, 8)}↔${b.slice(0, 8)}`);
  }

  function recordDecoderHistory(text, note = "") {
    const s = activeSession();
    const clean = (text || "").trim();
    if (!s || !clean) return;
    s.results = s.results || {};
    const list = Array.isArray(s.results.decoder_history) ? s.results.decoder_history : [];
    const filtered = list.filter((item) => item.text !== clean);
    filtered.unshift({
      id: Math.random().toString(36).slice(2, 9),
      text: clean,
      note: note || "",
      ts: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    });
    s.results.decoder_history = filtered.slice(0, 25);
    renderDecoderHistory();
    scheduleSave();
  }

  function renderDecoderHistory() {
    const pane = $("decoder-history-pane");
    const s = activeSession();
    if (!pane) return;
    const list = s?.results?.decoder_history || [];
    if (list.length === 0) {
      pane.innerHTML = "";
      return;
    }
    pane.innerHTML = `<div class="evidence-section">
      <div class="evidence-header">
        <span>Decoder history</span>
        <div class="inline-actions">
          <span class="evidence-meta">${list.length} saved</span>
          <button type="button" class="btn-ghost btn-compact" data-dec-hist-clear="1">Clear history</button>
        </div>
      </div>
      <div class="evidence-body">
        <div class="decoder-history-list">
          ${list
            .map(
              (item) => `<div class="decoder-history-item" data-hid="${escapeHtml(item.id)}">
                <span class="decoder-history-text" title="${escapeHtml(item.text)}">${escapeHtml(item.text)}</span>
                <span class="evidence-meta">${escapeHtml(item.note || item.ts || "")}</span>
                <div class="inline-actions">
                  <button type="button" class="btn-secondary btn-compact" data-dec-hist-load="${escapeHtml(item.id)}">Load</button>
                  <button type="button" class="btn-ghost btn-compact" data-copy-text="${escapeHtml(item.text)}">Copy</button>
                  <button type="button" class="btn-ghost btn-compact" data-send-fmt="${escapeHtml(item.text)}">Format</button>
                  <button type="button" class="icon-btn" data-dec-hist-del="${escapeHtml(item.id)}" title="Remove from history" aria-label="Remove from history">
                    <svg width="14" height="14" viewBox="0 0 16 16" fill="none"><path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
                  </button>
                </div>
              </div>`
            )
            .join("")}
        </div>
      </div>
    </div>`;
  }

  async function runDecoder() {
    const s = activeSession();
    const text = $("decoder-input").value;
    if (!s || !text.trim()) return;
    syncDecoderStackFromInput();
    recordDecoderHistory(text, "inspected");
    try {
      const data = await api("/api/decode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, flag_pattern: s.flag_pattern || DEFAULT_FLAG_PATTERN })
      });
      s.results = s.results || {};
      s.results.decoder = data;
      renderDecoderResults(data);
      scheduleSave();
    } catch (err) {
      $("results-decoder").innerHTML = `<div class="empty-state">Decode error: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderDecoderResults(data) {
    const pane = $("results-decoder");
    if (!data) {
      pane.innerHTML = `<div class="empty-guide">
        <div class="empty-guide-title">Offline multi-decoder, hash ID, and stego inspector</div>
        <p class="empty-guide-desc">Automatically tests Base64, Base32, Hex, URL, ROT13, Caesar shifts, Binary, Decimal, JWT payloads, Snowflake timestamps, IATA Boarding Passes (BCBP), and zero-width Unicode homoglyphs.</p>
        <div class="sample-row">
          <span class="muted-label">Try sample:</span>
          <button type="button" class="ioc-token" data-sample-decode="Q1RGe2RlY29kZV90ZXN0fQ==">Base64 flag</button>
          <button type="button" class="ioc-token" data-sample-decode="${escapeHtml(SAMPLE_JWT)}">JWT token</button>
          <button type="button" class="ioc-token" data-sample-decode="175928847299117063">Snowflake ID</button>
          <button type="button" class="ioc-token" data-sample-decode="${escapeHtml(SAMPLE_BCBP)}">IATA Boarding Pass</button>
        </div>
      </div>`;
      return;
    }

    const parts = [];
    if (data.bcbp) {
      const b = data.bcbp;
      const fmtPrefill = `${b.passenger_name} ${b.seat} ${b.destination}`.trim();
      parts.push(`<div class="evidence-section">
        <div class="evidence-header">
          <span>IATA Boarding Pass (BCBP)</span>
          <button type="button" class="btn-secondary btn-compact" data-send-fmt="${escapeHtml(fmtPrefill)}">Send to Formatter</button>
        </div>
        <div class="evidence-body">${renderKvTable([
          ["Passenger", b.passenger_name],
          ["PNR", b.pnr],
          ["Route", b.route],
          ["Flight", `${b.carrier} ${b.flight_number}`.trim()],
          ["Date hint", `${b.date_hint} (Julian ${b.julian_day})`],
          ["Seat", b.seat],
          ["Cabin", b.cabin_class]
        ], { withCopy: true })}</div>
      </div>`);
    }

    if ((data.hash_types || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Hash identification</span></div>
        <div class="evidence-body"><div class="token-row">${data.hash_types.map((h) => `<span class="ioc-token">${escapeHtml(h)}</span>`).join("")}</div></div>
      </div>`);
    }

    if (data.snowflake) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Snowflake ID timestamps</span></div>
        <div class="evidence-body">${renderKvTable([
          ["Twitter / X UTC", data.snowflake.x_twitter_utc],
          ["Discord UTC", data.snowflake.discord_utc]
        ], { withCopy: true })}</div>
      </div>`);
    }

    const stego = data.unicode_stego || {};
    if ((stego.zero_width || []).length > 0 || (stego.non_ascii_homoglyphs || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Unicode / zero-width anomalies detected</span></div>
        <div class="evidence-body">${renderKvTable([
          ["Zero-width chars", (stego.zero_width || []).join(", ")],
          ["Non-ASCII chars", (stego.non_ascii_homoglyphs || []).map((x) => `${x.char} (${x.codepoint})`).join("  ")]
        ])}</div>
      </div>`);
    }

    if ((data.results || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Decoded outputs</span></div>
        <div class="evidence-body">${renderKvTable(
          data.results.map((r) => [r.flag_match ? `${r.method} [FLAG]` : r.method, r.output]),
          { withCopy: true }
        )}</div>
      </div>`);
    }

    if ((data.caesar_hits || []).length > 0) {
      parts.push(`<div class="evidence-section">
        <div class="evidence-header"><span>Caesar shift candidates</span></div>
        <div class="evidence-body">${renderKvTable(
          data.caesar_hits.map((c) => [`Shift -${c.shift}${c.flag_match ? " [FLAG]" : ""}`, c.output]),
          { withCopy: true }
        )}</div>
      </div>`);
    }

    if (parts.length === 0) {
      parts.push(`<div class="empty-state">No standard encoding matched. Try opening offline CyberChef for multi-stage recipes.</div>`);
    }
    pane.innerHTML = parts.join("");
  }

  /* ---------------- Flag & Text Formatter ---------------- */
  function updateFormatter() {
    const s = activeSession();
    let val = $("fmt-input").value || "";
    const outEl = $("fmt-output");
    const statusEl = $("fmt-check-status");

    outEl.classList.remove("valid", "warn");
    statusEl.classList.remove("valid", "warn");

    if (!val) {
      outEl.textContent = "";
      statusEl.textContent = "Ready";
      return "";
    }

    if ($("fmt-trim").checked) val = val.trim();

    const findStr = $("fmt-find").value;
    const repStr = $("fmt-replace").value;
    if (findStr) {
      val = val.split(findStr).join(repStr);
    }

    if ($("fmt-sub-at").checked) val = val.replace(/@/g, "_AT_");
    if ($("fmt-sub-dot").checked) val = val.replace(/\./g, "_DOT_");
    if ($("fmt-sub-slash").checked) val = val.replace(/\//g, "_");
    if ($("fmt-strip-punct").checked) val = val.replace(/[,;:!?'"()\[\]]/g, "");
    if ($("fmt-strip-braces").checked) val = val.replace(/[{}]/g, "");

    const spaceMode = $("fmt-spaces").value;
    if (spaceMode === "underscore") val = val.replace(/\s+/g, "_");
    else if (spaceMode === "dash") val = val.replace(/\s+/g, "-");
    else if (spaceMode === "strip") val = val.replace(/\s+/g, "");

    const caseMode = $("fmt-case").value;
    if (caseMode === "upper") val = val.toUpperCase();
    else if (caseMode === "lower") val = val.toLowerCase();
    else if (caseMode === "title") {
      val = val.replace(/\b([a-zA-Z])([a-zA-Z]*)/g, (_, a, b) => a.toUpperCase() + b.toLowerCase());
    }

    const wrapMode = $("fmt-wrap").value;
    let prefix = "";
    if (wrapMode === "session") {
      prefix = detectSessionPrefix(s?.flag_pattern) || "CTF";
    } else if (wrapMode !== "none") {
      prefix = wrapMode;
    }

    let innerBracesDetected = false;
    if (prefix) {
      const outerMatch = /^[A-Za-z0-9_-]+\{([^{}]*)\}$/.exec(val);
      const inner = outerMatch ? outerMatch[1] : val;
      if (/[{}]/.test(inner)) {
        innerBracesDetected = true;
      }
      val = `${prefix}{${inner}}`;
    }

    outEl.textContent = val;
    if (innerBracesDetected) {
      outEl.classList.add("warn");
      statusEl.classList.add("warn");
      statusEl.textContent = "Inner braces detected (decode or strip braces)";
      return val;
    }

    try {
      const re = new RegExp(`^${s?.flag_pattern || DEFAULT_FLAG_PATTERN}$`);
      if (re.test(val)) {
        outEl.classList.add("valid");
        statusEl.classList.add("valid");
        statusEl.textContent = "Matches session pattern";
      } else {
        outEl.classList.add("warn");
        statusEl.classList.add("warn");
        statusEl.textContent = "Does not match session pattern";
      }
    } catch {
      statusEl.textContent = "Preview";
    }
    return val;
  }

  function openFormatterWith(text) {
    let clean = (text || "").trim();
    const wrapped = /^[A-Za-z0-9_-]+\{([^{}]*)\}$/.exec(clean);
    if (wrapped) clean = wrapped[1];
    $("fmt-input").value = clean;
    switchTab("formatter");
    updateFormatter();
    $("fmt-input").focus();
  }

  /* ---------------- Playbook Drawer Helpers ---------------- */
  async function setPlaybookOpen(open) {
    const drawer = $("playbook-drawer");
    const backdrop = $("playbook-backdrop");
    drawer.hidden = !open;
    backdrop.hidden = !open;
    if (open && !$("playbook-content").innerHTML) {
      try {
        const md = await api("/api/playbook");
        $("playbook-content").innerHTML = renderMarkdown(md);
      } catch {
        $("playbook-content").innerHTML = "<p>Playbook file not created yet.</p>";
      }
    }
  }

  /* ---------------- Event Wiring ---------------- */
  function bindEvents() {
    $("btn-new-session").addEventListener("click", createNewSession);
    $("btn-delete-session").addEventListener("click", deleteActiveSession);

    $("session-tabs").addEventListener("click", (e) => {
      const btn = e.target.closest(".session-tab");
      if (btn) selectSession(btn.dataset.sid);
    });

    document.querySelectorAll(".mode-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btn-toggle-hints").addEventListener("click", () => {
      state.hintsVisible = !state.hintsVisible;
      $("btn-toggle-hints").setAttribute("aria-pressed", String(state.hintsVisible));
      $("btn-toggle-hints").textContent = state.hintsVisible ? "Hints on" : "Hints off";
      updateHintText();
    });

    $("btn-toggle-playbook").addEventListener("click", () => {
      setPlaybookOpen($("playbook-drawer").hidden);
    });
    $("btn-close-playbook").addEventListener("click", () => setPlaybookOpen(false));
    $("playbook-backdrop").addEventListener("click", () => setPlaybookOpen(false));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("playbook-drawer").hidden) {
        setPlaybookOpen(false);
      }
    });

    $("playbook-content").addEventListener("click", async (e) => {
      const copyBtn = e.target.closest("[data-copy-code]");
      if (!copyBtn) return;
      const codeEl = copyBtn.parentElement.querySelector("code");
      if (!codeEl) return;
      await navigator.clipboard.writeText(codeEl.textContent);
      copyBtn.textContent = "Copied";
      setTimeout(() => (copyBtn.textContent = "Copy"), 1200);
    });

    // Header fields
    $("case-title").addEventListener("input", (e) => {
      const s = activeSession();
      if (!s) return;
      s.title = e.target.value;
      renderSessionTabs();
      scheduleSave();
    });
    $("case-difficulty").addEventListener("change", (e) => {
      const s = activeSession();
      if (s) { s.difficulty = e.target.value; scheduleSave(); }
    });
    $("case-prefix-preset").addEventListener("change", (e) => {
      const s = activeSession();
      const key = e.target.value;
      if (key === "custom") {
        $("case-flag-pattern").hidden = false;
        $("case-flag-pattern").focus();
        return;
      }
      $("case-flag-pattern").hidden = true;
      if (PREFIX_PRESETS[key]) {
        $("case-flag-pattern").value = PREFIX_PRESETS[key];
        $("case-flag-value").placeholder = `${key}{...}`;
        if (s) {
          s.flag_pattern = PREFIX_PRESETS[key];
          validateFlagInput();
          updateFormatter();
          scheduleSave();
        }
      }
    });
    $("case-flag-pattern").addEventListener("input", (e) => {
      const s = activeSession();
      syncPrefixPresetFromPattern();
      if (s) {
        s.flag_pattern = e.target.value;
        validateFlagInput();
        updateFormatter();
        scheduleSave();
      }
    });
    $("btn-open-formatter").addEventListener("click", () => {
      openFormatterWith($("case-flag-value").value);
    });
    $("case-flag-value").addEventListener("input", (e) => {
      const s = activeSession();
      if (s) { s.flag_value = e.target.value; validateFlagInput(); scheduleSave(); }
    });
    $("case-timer-btn").addEventListener("click", () => {
      state.timerRunning = !state.timerRunning;
      updateTimerDisplay();
    });
    $("btn-copy-flag").addEventListener("click", async () => {
      const val = $("case-flag-value").value.trim();
      if (!val) return;
      await navigator.clipboard.writeText(val);
      $("btn-copy-flag").textContent = "Copied";
      setTimeout(() => ($("btn-copy-flag").textContent = "Copy"), 1200);
    });
    $("btn-mark-solved").addEventListener("click", () => {
      const s = activeSession();
      if (!s) return;
      s.status = s.status === "solved" ? "open" : "solved";
      state.timerRunning = s.status !== "solved";
      const solvedBtn = $("btn-mark-solved");
      solvedBtn.textContent = s.status === "solved" ? "Solved (Reopen)" : "Mark solved";
      solvedBtn.classList.toggle("btn-solved", s.status === "solved");
      updateTimerDisplay();
      renderSessionTabs();
      persistSession(s);
    });

    // Rail targets
    const bindTarget = (id, key, syncId) => {
      $(id).addEventListener("input", (e) => {
        const s = activeSession();
        if (!s) return;
        s.targets[key] = e.target.value;
        if (syncId) $(syncId).value = e.target.value;
        renderDorks();
        scheduleSave();
      });
    };
    bindTarget("target-username", "username", "identity-user-input");
    bindTarget("target-email", "email", "identity-email-input");
    bindTarget("target-domain", "domain", "domain-input");
    bindTarget("target-coords", "coords", null);
    bindTarget("target-keyword", "keyword", null);

    $("case-notes").addEventListener("input", (e) => {
      const s = activeSession();
      if (s) { s.notes = e.target.value; scheduleSave(); }
    });

    $("btn-export-md").addEventListener("click", () => {
      const s = activeSession();
      if (s) window.open(`/api/sessions/${encodeURIComponent(s.id)}/export`, "_blank");
    });

    // Leads
    $("add-lead-form").addEventListener("submit", (e) => {
      e.preventDefault();
      pinLead($("new-lead-type").value, $("new-lead-value").value);
      $("new-lead-value").value = "";
    });

    $("leads-list").addEventListener("click", (e) => {
      const btn = e.target.closest("button");
      const li = e.target.closest(".lead-item");
      const s = activeSession();
      if (!btn || !li || !s) return;
      const lead = s.leads.find((x) => x.id === li.dataset.lid);
      if (!lead) return;
      const action = btn.dataset.action;
      if (action === "cycle") {
        const order = ["new", "checked", "dead"];
        lead.status = order[(order.indexOf(lead.status) + 1) % order.length];
        renderLeads();
        scheduleSave();
      } else if (action === "dispatch") {
        dispatchValue(lead.type, lead.value);
      } else if (action === "remove") {
        s.leads = s.leads.filter((x) => x.id !== lead.id);
        renderLeads();
        scheduleSave();
      }
    });

    // Workbench delegated clicks: IOC pinning + 1-click empty-state samples
    document.querySelector(".workbench").addEventListener("click", (e) => {
      const demoFileBtn = e.target.closest("[data-demo-file]");
      if (demoFileBtn) {
        runDemoFileTriage();
        return;
      }
      const domSample = e.target.closest("[data-sample-domain]");
      if (domSample) {
        $("domain-input").value = domSample.dataset.sampleDomain;
        runDomainTriage();
        return;
      }
      const ghSample = e.target.closest("[data-sample-github]");
      if (ghSample) {
        $("identity-user-input").value = ghSample.dataset.sampleGithub;
        runGithubScan();
        return;
      }
      const decSample = e.target.closest("[data-sample-decode]");
      if (decSample) {
        setDecoderInputAndReset(decSample.dataset.sampleDecode || "");
        runDecoder();
        return;
      }
      const histLoadBtn = e.target.closest("[data-dec-hist-load]");
      if (histLoadBtn) {
        const s = activeSession();
        const item = (s?.results?.decoder_history || []).find((x) => x.id === histLoadBtn.dataset.decHistLoad);
        if (item) {
          setDecoderInputAndReset(item.text);
          $("decoder-input").focus();
        }
        return;
      }
      const histDelBtn = e.target.closest("[data-dec-hist-del]");
      if (histDelBtn) {
        const s = activeSession();
        if (s?.results?.decoder_history) {
          s.results.decoder_history = s.results.decoder_history.filter((x) => x.id !== histDelBtn.dataset.decHistDel);
          renderDecoderHistory();
          scheduleSave();
        }
        return;
      }
      const histClearBtn = e.target.closest("[data-dec-hist-clear]");
      if (histClearBtn) {
        const s = activeSession();
        if (s?.results) {
          s.results.decoder_history = [];
          renderDecoderHistory();
          scheduleSave();
        }
        return;
      }
      const copyBtn = e.target.closest("[data-copy-text]");
      if (copyBtn) {
        navigator.clipboard.writeText(copyBtn.dataset.copyText || "").then(() => {
          const orig = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = orig; }, 1100);
        });
        return;
      }
      const sendDecBtn = e.target.closest("[data-send-decoder]");
      if (sendDecBtn) {
        setDecoderInputAndReset(sendDecBtn.dataset.sendDecoder || "");
        switchTab("decoder");
        runDecoder();
        return;
      }
      const frameBtn = e.target.closest("[data-frame-url]");
      if (frameBtn) {
        document.querySelectorAll(".frame-thumb-btn").forEach((b) => b.classList.remove("active"));
        frameBtn.classList.add("active");
        initVisualInspector(frameBtn.dataset.frameUrl, frameBtn.dataset.frameName || "frame.jpg");
        return;
      }
      const dateChip = e.target.closest("[data-date-chip]");
      if (dateChip) {
        const val = dateChip.dataset.dateChip || "";
        navigator.clipboard?.writeText(val).catch(() => {});
        const s = activeSession();
        if (s) {
          s.targets.keyword = val;
          $("target-keyword").value = val;
          renderDorks();
          scheduleSave();
        }
        return;
      }
      const sendFmtBtn = e.target.closest("[data-send-fmt]");
      if (sendFmtBtn) {
        openFormatterWith(sendFmtBtn.dataset.sendFmt || "");
        return;
      }
      const tok = e.target.closest(".ioc-token[data-pin-val]");
      if (tok) {
        pinLead(tok.dataset.pinKind, tok.dataset.pinVal);
        tok.classList.add("pinned");
        const kindEl = tok.querySelector(".ioc-kind");
        if (kindEl) {
          const orig = kindEl.textContent;
          kindEl.textContent = "pinned";
          setTimeout(() => { kindEl.textContent = orig; }, 900);
        }
      }
    });

    // File upload & dropzone
    const dz = $("file-dropzone");
    $("file-input").addEventListener("change", (e) => {
      if (e.target.files[0]) {
        state.selectedFile = e.target.files[0];
        $("dropzone-label").textContent = `${state.selectedFile.name} (${state.selectedFile.size} bytes)`;
      }
    });
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files[0]) {
        state.selectedFile = e.dataTransfer.files[0];
        $("dropzone-label").textContent = `${state.selectedFile.name} (${state.selectedFile.size} bytes)`;
      }
    });
    $("btn-run-file").addEventListener("click", runFileTriage);

    // Domain
    $("btn-run-domain").addEventListener("click", runDomainTriage);
    $("domain-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); runDomainTriage(); }
    });

    // Identity & GitHub
    $("btn-run-github").addEventListener("click", runGithubScan);
    $("identity-user-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); runGithubScan(); }
    });
    $("btn-run-sites").addEventListener("click", () => runIdentityChecks(true, false));
    $("btn-run-gravatar").addEventListener("click", () => runIdentityChecks(false, true));
    $("identity-email-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); runIdentityChecks(false, true); }
    });
    $("btn-run-sherlock").addEventListener("click", () => runCliJob("sherlock"));
    $("btn-run-holehe").addEventListener("click", () => runCliJob("holehe"));

    $("date-norm-input")?.addEventListener("input", updateDateNormalizer);
    updateDateNormalizer();

    // Decoder Workbench & Flag Formatter
    document.querySelectorAll("[data-dec-op]").forEach((btn) => {
      btn.addEventListener("click", () => applyDecoderTransform(btn.dataset.decOp));
    });
    $("btn-dec-undo").addEventListener("click", () => stepDecoderHistory(-1));
    $("btn-dec-redo").addEventListener("click", () => stepDecoderHistory(1));
    $("btn-dec-reset").addEventListener("click", resetDecoderToOriginal);
    $("btn-dec-replace").addEventListener("click", applyDecoderReplace);
    $("btn-dec-swap").addEventListener("click", applyDecoderSwap);

    $("btn-run-decode").addEventListener("click", runDecoder);
    $("btn-dec-save-hist").addEventListener("click", () => {
      const val = $("decoder-input").value;
      if (!val.trim()) {
        setDecoderFeedback("Nothing to save", true);
        return;
      }
      recordDecoderHistory(val, $("dec-step-trail")?.textContent || "saved");
      setDecoderFeedback("Saved to session history");
    });
    $("btn-dec-to-fmt").addEventListener("click", () => {
      openFormatterWith($("decoder-input").value);
    });
    $("btn-dec-pin").addEventListener("click", () => {
      const val = $("decoder-input").value.trim();
      if (!val) return;
      if (pinLead("note", val)) setDecoderFeedback("Pinned to leads");
      else setDecoderFeedback("Already pinned");
    });
    $("btn-copy-decode-in").addEventListener("click", async () => {
      const val = $("decoder-input").value;
      if (!val) return;
      await navigator.clipboard.writeText(val);
      $("btn-copy-decode-in").textContent = "Copied";
      setTimeout(() => ($("btn-copy-decode-in").textContent = "Copy"), 1100);
    });
    $("decoder-input").addEventListener("input", () => {
      setDecoderFeedback("");
    });
    $("decoder-input").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        runDecoder();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "z" && state.decoderStack.index > 0) {
        e.preventDefault();
        stepDecoderHistory(-1);
        return;
      }
      if (
        (e.ctrlKey || e.metaKey) &&
        (e.key.toLowerCase() === "y" || (e.shiftKey && e.key.toLowerCase() === "z")) &&
        state.decoderStack.index < state.decoderStack.entries.length - 1
      ) {
        e.preventDefault();
        stepDecoderHistory(1);
      }
    });
    $("btn-clear-decode").addEventListener("click", () => {
      resetDecoderStack("");
      renderDecoderResults(null);
    });

    [
      "fmt-input",
      "fmt-find",
      "fmt-replace"
    ].forEach((id) => $(id).addEventListener("input", updateFormatter));

    [
      "fmt-wrap",
      "fmt-case",
      "fmt-spaces",
      "fmt-sub-at",
      "fmt-sub-dot",
      "fmt-sub-slash",
      "fmt-strip-punct",
      "fmt-strip-braces",
      "fmt-trim"
    ].forEach((id) => $(id).addEventListener("change", updateFormatter));

    $("btn-fmt-paste").addEventListener("click", async () => {
      try {
        $("fmt-input").value = await navigator.clipboard.readText();
        updateFormatter();
      } catch {}
    });
    $("btn-fmt-copy-in").addEventListener("click", async () => {
      const val = $("fmt-input").value;
      if (!val) return;
      await navigator.clipboard.writeText(val);
      $("btn-fmt-copy-in").textContent = "Copied";
      setTimeout(() => ($("btn-fmt-copy-in").textContent = "Copy input"), 1100);
    });
    $("btn-fmt-to-decoder").addEventListener("click", () => {
      const val = $("fmt-input").value || "";
      setDecoderInputAndReset(val);
      switchTab("decoder");
      $("decoder-input").focus();
    });
    $("btn-fmt-clear").addEventListener("click", () => {
      $("fmt-input").value = "";
      $("fmt-find").value = "";
      $("fmt-replace").value = "";
      $("fmt-strip-braces").checked = false;
      updateFormatter();
    });
    $("btn-fmt-copy-out").addEventListener("click", async () => {
      const val = updateFormatter();
      if (!val) return;
      await navigator.clipboard.writeText(val);
      $("btn-fmt-copy-out").textContent = "Copied";
      setTimeout(() => ($("btn-fmt-copy-out").textContent = "Copy output"), 1100);
    });
    $("btn-fmt-use-flag").addEventListener("click", () => {
      const s = activeSession();
      const val = updateFormatter();
      if (!s || !val) return;
      $("case-flag-value").value = val;
      s.flag_value = val;
      validateFlagInput();
      scheduleSave();
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
