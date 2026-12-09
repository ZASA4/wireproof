// WIREPROOF v1.0.0 — Clean ES2024 Workbench Controller

const I18N = {
  en: {
    tab_wiretap: "Wiretap",
    tab_auditor: "Auditor",
    tab_doctor: "Quota Doctor",
    tab_recorder: "Flight Recorder",
    btn_plain: "Plain Mode",
    btn_qr: "Pair QR",
    btn_freeze: "Freeze",
    sec_targets: "Session Targets",
    sec_readiness: "M8ven / OpenAI Readiness",
    sec_locks: "Pinned Locks",
    empty_title: "Inline MCP Wiretap Armed",
    empty_desc: "Trigger a Hardened or Hostile simulation or wrap a live MCP stdio server to inspect every JSON-RPC frame in real time.",
    btn_sim_hostile: "Run Hostile Attack Simulation",
    ins_diff: "Pruned vs Raw Diff",
    ins_plain: "Plain-Language",
    ins_json: "JSON-RPC Tree",
    ins_patch: "Copy-Paste Fix Patch"
  },
  ar: {
    tab_wiretap: "مراقبة السلك",
    tab_auditor: "المدقق الأمني",
    tab_doctor: "طبيب الحصة",
    tab_recorder: "الصندوق الأسود",
    btn_plain: "الشرح المبسط",
    btn_qr: "اقتران QR",
    btn_freeze: "تجميد",
    sec_targets: "أهداف الجلسة",
    sec_readiness: "جاهزية M8ven / OpenAI",
    sec_locks: "الأقفال المثبتة",
    empty_title: "مراقب بروتوكول MCP جاهز",
    empty_desc: "شغّل محاكاة خادم آمن أو عدائي لفحص حزم JSON-RPC لحظياً.",
    btn_sim_hostile: "تشغيل محاكاة الهجوم",
    ins_diff: "مقارنة الاختصار",
    ins_plain: "الشرح المبسط",
    ins_json: "شجرة JSON-RPC",
    ins_patch: "رقعة الإصلاح"
  }
};

const state = {
  token: new URLSearchParams(window.location.search).get("token") || "",
  lang: "en",
  plain: false,
  theme: "ceramic",
  events: [],
  selectedIdx: 0,
  inspectorTab: "diff",
  lastSarif: null,
  frozen: false
};

function authHeaders() {
  const h = { "Content-Type": "application/json" };
  if (state.token) h["X-Wireproof-Token"] = state.token;
  return h;
}

async function apiFetch(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { ...authHeaders(), ...(opts.headers || {}) }
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function applyI18n() {
  const dict = I18N[state.lang];
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  renderInspector();
}

function switchView(viewName) {
  document.querySelectorAll(".segmented button").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === viewName);
  });
  document.querySelectorAll(".view-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${viewName}`);
  });
}

function renderTelemetry(sys, frozen) {
  if (sys) {
    document.getElementById("tel-ram").textContent = `${sys.ram_mb ?? "--"} MB`;
    document.getElementById("tel-thermal").textContent = sys.thermal ?? "--";
    document.getElementById("tel-backend").textContent = sys.engine_backend ?? "--";
  }
  state.frozen = Boolean(frozen);
  document.getElementById("kernel-led").classList.toggle("frozen", state.frozen);
  document.getElementById("btn-freeze").textContent = state.frozen ? "Unfreeze" : I18N[state.lang].btn_freeze;
}

function renderPackets() {
  const empty = document.getElementById("empty-state");
  const table = document.getElementById("packet-table");
  const tbody = document.getElementById("packet-tbody");
  if (!state.events.length) {
    empty.style.display = "flex";
    table.style.display = "none";
    return;
  }
  empty.style.display = "none";
  table.style.display = "table";

  const totalSaved = state.events.reduce((acc, e) => acc + (e.tokens_saved || 0), 0);
  document.getElementById("tel-saved").textContent = String(totalSaved);

  tbody.innerHTML = "";
  state.events.forEach((ev, idx) => {
    const tr = document.createElement("tr");
    if (idx === state.selectedIdx) tr.classList.add("selected");
    const cls = ev.verdict === "allow" ? "tag-allow" : ev.verdict === "pruned" ? "tag-pruned" : "tag-blocked";
    tr.innerHTML = `
      <td class="mono">${(ev.timestamp || "").slice(11, 19)}</td>
      <td class="mono">${ev.direction}</td>
      <td class="mono">${ev.method}</td>
      <td class="mono">${ev.tool_name || "-"}</td>
      <td class="mono">${ev.scan_us} µs</td>
      <td class="mono">-${ev.tokens_saved || 0} tok</td>
      <td><span class="tag ${cls}">${ev.verdict}</span></td>
    `;
    tr.addEventListener("click", () => {
      state.selectedIdx = idx;
      renderPackets();
      renderInspector();
    });
    tbody.appendChild(tr);
  });
}

function renderInspector() {
  const box = document.getElementById("inspector-content");
  const ev = state.events[state.selectedIdx];
  if (!ev) return;

  if (state.inspectorTab === "diff") {
    box.innerHTML = `
      <div class="diff-grid">
        <div>
          <div class="rail-section-title">RAW WIRE (${ev.raw_bytes} B)</div>
          <pre class="code-pane">${escapeHtml(ev.raw_preview || "")}</pre>
        </div>
        <div>
          <div class="rail-section-title">PRUNED &amp; GUARDED (-${ev.tokens_saved} tok)</div>
          <pre class="code-pane">${escapeHtml(ev.pruned_preview || ev.raw_preview || "")}</pre>
        </div>
      </div>`;
  } else if (state.inspectorTab === "plain") {
    const txt = state.lang === "ar" ? ev.plain_ar : ev.plain_en;
    box.innerHTML = `<pre class="code-pane">${escapeHtml(txt || ev.plain_en || "")}</pre>`;
  } else if (state.inspectorTab === "json") {
    box.innerHTML = `<pre class="code-pane">${escapeHtml(JSON.stringify(ev, null, 2))}</pre>`;
  } else {
    box.innerHTML = `<pre class="code-pane">${escapeHtml(ev.fix_patch || "No remediation patch needed for this frame.")}</pre>`;
  }
}

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function simulate(preset) {
  const data = await apiFetch("/api/simulate", {
    method: "POST",
    body: JSON.stringify({ preset, policy: "strict" })
  });
  state.events = data.events || [];
  state.selectedIdx = 0;
  renderPackets();
  renderInspector();
  switchView("wiretap");
}

async function runAudit(mode, input, preset = null) {
  const out = document.getElementById("audit-output");
  out.textContent = "Running deterministic audit...";
  const payload = mode === "repo"
    ? { mode: "repo", repo: input }
    : { mode: "live", cmd: preset ? null : input, preset };
  const data = await apiFetch("/api/audit", { method: "POST", body: JSON.stringify(payload) });
  state.lastSarif = data.sarif;
  const rep = data.report;
  document.getElementById("gauge-score").textContent = `${rep.grade} (${rep.score})`;
  document.getElementById("gauge-fill").style.width = `${rep.score}%`;
  document.getElementById("gauge-label").textContent = state.lang === "ar" ? rep.summary_ar : rep.summary_en;
  out.textContent = JSON.stringify(rep, null, 2);
}

const COMMANDS = [
  { label: "Simulate Hostile MCP Attack", hint: "F", run: () => simulate("hostile") },
  { label: "Simulate Hardened MCP Server", hint: "A+", run: () => simulate("hardened") },
  { label: "Audit Local Repo (.)", hint: "AST", run: () => { switchView("auditor"); runAudit("repo", "."); } },
  { label: "Scan Workspace Quota", hint: "Doctor", run: () => { switchView("doctor"); document.getElementById("btn-doc-scan").click(); } },
  { label: "Export SARIF 2.1.0", hint: "SARIF", run: () => document.getElementById("btn-audit-sarif").click() },
  { label: "Toggle Arabic / English (RTL/LTR)", hint: "i18n", run: () => document.getElementById("btn-lang").click() },
  { label: "Toggle Ceramic / OLED Dark", hint: "Theme", run: () => document.getElementById("btn-theme").click() },
  { label: "Open Mobile Pair QR", hint: "iPhone", run: () => document.getElementById("btn-qr").click() }
];

function openCmdk() {
  document.getElementById("modal-cmdk").classList.add("open");
  const f = document.getElementById("cmdk-filter");
  f.value = "";
  renderCmdk("");
  f.focus();
}

function renderCmdk(q) {
  const list = document.getElementById("cmdk-list");
  const norm = q.toLowerCase();
  list.innerHTML = "";
  COMMANDS.filter((c) => c.label.toLowerCase().includes(norm)).forEach((c) => {
    const btn = document.createElement("button");
    btn.className = "cmd-item";
    btn.innerHTML = `<span>${c.label}</span><span class="mono" style="color:var(--muted)">${c.hint}</span>`;
    btn.addEventListener("click", () => {
      document.getElementById("modal-cmdk").classList.remove("open");
      c.run();
    });
    list.appendChild(btn);
  });
}

function connectWebSocket() {
  if (!state.token) return;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${window.location.host}/ws?token=${encodeURIComponent(state.token)}`);
  ws.onmessage = (evt) => {
    const msg = JSON.parse(evt.data);
    if (msg.data?.events) {
      state.events = msg.data.events;
      renderPackets();
      renderInspector();
    }
    if (msg.data?.system || msg.data?.frozen !== undefined) {
      renderTelemetry(msg.data.system, msg.data.frozen);
    }
  };
}

async function init() {
  if (!state.token) {
    try {
      const pairing = await fetch("/api/pairing").then((r) => (r.ok ? r.json() : null));
      if (pairing?.session_token) state.token = pairing.session_token;
    } catch (_) {}
  }

  try {
    const health = await fetch("/api/health").then((r) => r.json());
    renderTelemetry(health, health.frozen);
  } catch (_) {}

  if (state.token) {
    try {
      const ev = await apiFetch("/api/events");
      state.events = ev.events || [];
      renderPackets();
      renderInspector();
    } catch (_) {}
    connectWebSocket();
  }

  document.querySelectorAll(".segmented button").forEach((b) => {
    b.addEventListener("click", () => switchView(b.dataset.view));
  });
  document.querySelectorAll(".inspector-tabs button").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".inspector-tabs button").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.inspectorTab = b.dataset.tab;
      renderInspector();
    });
  });

  document.getElementById("sim-hardened").addEventListener("click", () => simulate("hardened"));
  document.getElementById("sim-hostile").addEventListener("click", () => simulate("hostile"));
  document.getElementById("btn-run-hostile-now").addEventListener("click", () => simulate("hostile"));
  document.getElementById("btn-jump-cmd").addEventListener("click", () => {
    switchView("auditor");
    document.getElementById("audit-mode").value = "live";
  });
  document.getElementById("btn-jump-repo").addEventListener("click", () => {
    switchView("auditor");
    document.getElementById("audit-mode").value = "repo";
  });

  document.getElementById("btn-audit-run").addEventListener("click", () => {
    runAudit(document.getElementById("audit-mode").value, document.getElementById("audit-input").value);
  });
  document.getElementById("btn-audit-hostile").addEventListener("click", () => runAudit("live", "", "hostile"));
  document.getElementById("btn-audit-sarif").addEventListener("click", () => {
    if (!state.lastSarif) return;
    const blob = new Blob([JSON.stringify(state.lastSarif, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "wireproof-audit.sarif";
    a.click();
  });

  document.getElementById("btn-doc-scan").addEventListener("click", async () => {
    const ws = document.getElementById("doc-workspace").value || ".";
    const res = await apiFetch("/api/doctor", { method: "POST", body: JSON.stringify({ workspace: ws }) });
    document.getElementById("doctor-output").textContent = JSON.stringify(res.report, null, 2);
  });

  document.getElementById("btn-wrap-gen").addEventListener("click", async () => {
    const name = document.getElementById("wrap-name").value || "mcp";
    const cmd = document.getElementById("wrap-cmd").value;
    const res = await apiFetch("/api/wrap-config", {
      method: "POST",
      body: JSON.stringify({ name, cmd, policy: "strict", gate: "none" })
    });
    document.getElementById("doctor-output").textContent = JSON.stringify(res.snippet, null, 2);
  });

  document.getElementById("btn-rec-refresh").addEventListener("click", async () => {
    const rec = await apiFetch("/api/flight-recorder/export");
    document.getElementById("recorder-output").textContent = JSON.stringify(rec, null, 2);
  });

  document.getElementById("btn-rec-download").addEventListener("click", async () => {
    const rec = await apiFetch("/api/flight-recorder/export");
    const blob = new Blob([JSON.stringify(rec, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "wireproof-flight-record.json";
    a.click();
  });

  document.getElementById("btn-bench-run").addEventListener("click", async () => {
    const b = await apiFetch("/api/benchmark");
    document.getElementById("recorder-output").textContent = JSON.stringify(b.benchmark, null, 2);
  });

  document.getElementById("btn-plain").addEventListener("click", () => {
    state.plain = !state.plain;
    state.inspectorTab = state.plain ? "plain" : "diff";
    renderInspector();
  });

  document.getElementById("btn-lang").addEventListener("click", () => {
    state.lang = state.lang === "en" ? "ar" : "en";
    applyI18n();
  });

  document.getElementById("btn-theme").addEventListener("click", () => {
    state.theme = state.theme === "ceramic" ? "oled" : "ceramic";
    document.documentElement.setAttribute("data-theme", state.theme);
    document.getElementById("btn-theme").textContent = state.theme === "oled" ? "CERAMIC" : "OLED";
  });

  document.getElementById("btn-freeze").addEventListener("click", async () => {
    const res = await apiFetch("/api/freeze", {
      method: "POST",
      body: JSON.stringify({ frozen: !state.frozen })
    });
    renderTelemetry(null, res.frozen);
  });

  document.getElementById("btn-qr").addEventListener("click", async () => {
    const info = await apiFetch("/api/pairing");
    document.getElementById("qr-container").innerHTML = `
      <div>${info.qr_svg}</div>
      <div class="mono" style="font-size:11px;display:flex;flex-direction:column;gap:6px;">
        <div>LAN IP: <strong>${info.lan_ip}:${info.port}</strong></div>
        <div>ROTATING PIN: <strong style="font-size:18px;color:var(--cobalt);">${info.pin}</strong> (${info.pin_ttl_seconds}s)</div>
        <div style="word-break:break-all;color:var(--muted);">${info.mobile_url}</div>
      </div>
    `;
    document.getElementById("modal-qr").classList.add("open");
  });

  document.getElementById("close-qr").addEventListener("click", () => {
    document.getElementById("modal-qr").classList.remove("open");
  });
  document.getElementById("btn-cmdk").addEventListener("click", openCmdk);
  document.getElementById("close-cmdk").addEventListener("click", () => {
    document.getElementById("modal-cmdk").classList.remove("open");
  });
  document.getElementById("cmdk-filter").addEventListener("input", (e) => renderCmdk(e.target.value));

  window.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdk();
    } else if (e.key === "Escape") {
      document.getElementById("modal-cmdk").classList.remove("open");
      document.getElementById("modal-qr").classList.remove("open");
    } else if (e.key === "ArrowDown" && state.events.length) {
      state.selectedIdx = Math.min(state.events.length - 1, state.selectedIdx + 1);
      renderPackets();
      renderInspector();
    } else if (e.key === "ArrowUp" && state.events.length) {
      state.selectedIdx = Math.max(0, state.selectedIdx - 1);
      renderPackets();
      renderInspector();
    }
  });
}

init();
