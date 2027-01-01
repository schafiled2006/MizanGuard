const state = {
  accessToken: null,
  refreshToken: null,
  oldRefreshToken: null,
  user: null,
};

const esc = (s) =>
  String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

const splitTableRow = (line) =>
  line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((cell) => cell.trim());

const isTableSeparator = (line) =>
  /^\|?[\s:|-]+\|?$/.test(line.trim()) && line.includes("-") && line.includes("|");

// Renders an answer, converting markdown tables to HTML tables.
// Every cell and text line goes through esc(), so answer content
// can never inject raw HTML into the page.
function renderAnswer(answer) {
  const lines = String(answer ?? "").split(/\r?\n/);
  let html = "";
  let i = 0;
  while (i < lines.length) {
    const isTableStart =
      lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]);
    if (!isTableStart) {
      html += `${esc(lines[i])}<br/>`;
      i += 1;
      continue;
    }
    const header = splitTableRow(lines[i]);
    i += 2; // skip header and separator rows
    const rows = [];
    while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
      rows.push(splitTableRow(lines[i]));
      i += 1;
    }
    html += `<div class="table-wrap answer-table"><table><thead><tr>${header
      .map((cell) => `<th>${esc(cell)}</th>`)
      .join("")}</tr></thead><tbody>${rows
      .map(
        (row) =>
          `<tr>${header.map((_, c) => `<td>${esc(row[c] ?? "")}</td>`).join("")}</tr>`
      )
      .join("")}</tbody></table></div>`;
  }
  return html.replace(/(<br\/>)+$/, "");
}

async function apiFetch(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.accessToken) headers["Authorization"] = `Bearer ${state.accessToken}`;
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

async function checkHealth() {
  try {
    const res = await apiFetch("/api/system/health");
    if (!res.ok || !res.data) return;
    for (const [svc, up] of Object.entries(res.data)) {
      const el = document.querySelector(`.dot-pill[data-svc="${svc}"]`);
      if (!el) continue;
      el.classList.toggle("up", Boolean(up));
      el.classList.toggle("down", !up);
    }
  } catch {
    // ignore transient poll failures
  }
}

async function loginAs(email, password, buttonEl) {
  const res = await apiFetch("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    alert("ورود ناموفق بود. از اجرای سرویس Auth اطمینان حاصل کنید.");
    return;
  }
  state.accessToken = res.data.accessToken;
  state.refreshToken = res.data.refreshToken;
  state.oldRefreshToken = null;
  state.user = res.data.user;
  document.getElementById("activeUserLabel").innerHTML =
    `${esc(state.user.displayName)} <code class="ltr">${esc(state.user.groups.join(", "))}</code>`;
  document.querySelectorAll(".role-pill").forEach((b) => b.classList.remove("active"));
  if (buttonEl) buttonEl.classList.add("active");
  loadDocs();
  loadAudit();
}

function initTabs() {
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`tab-${tab.dataset.tab}`).classList.add("active");
      if (tab.dataset.tab === "docs") loadDocs();
      if (tab.dataset.tab === "audit") loadAudit();
    });
  });
}

function initRolePills() {
  document.querySelectorAll(".role-pill").forEach((btn) => {
    btn.addEventListener("click", () => loginAs(btn.dataset.email, btn.dataset.pass, btn));
  });
}

function initChips() {
  document.querySelectorAll(".chip[data-q]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.getElementById("ragQuery").value = chip.dataset.q;
    });
  });
  document.querySelectorAll(".chip[data-sb]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.getElementById("sandboxText").value = chip.dataset.sb;
    });
  });
}

function setBadge(el, text, cls) {
  el.textContent = text;
  el.className = `tag ${cls}`;
}

async function handleRagSubmit(e) {
  e.preventDefault();
  const query = document.getElementById("ragQuery").value.trim();
  if (!query) return;
  const piiMode = document.getElementById("ragPiiMode").value;
  const retrievalMode = document.getElementById("ragRetrievalMode").value;
  const container = document.getElementById("ragResult");
  const badge = document.getElementById("ragStatusBadge");

  setBadge(badge, "در حال پردازش...", "info");
  container.classList.remove("empty-state");

  const res = await apiFetch("/api/rag/query", {
    method: "POST",
    body: JSON.stringify({ query, top_k: 3, pii_mode: piiMode, retrieval_mode: retrievalMode }),
  });

  if (res.status === 401) {
    setBadge(badge, "نیازمند ورود", "warn");
    container.innerHTML = `<div class="alert-banner alert-warn">لطفاً ابتدا یکی از نقش‌های بالای صفحه را انتخاب کنید.</div>`;
    return;
  }

  if (res.status === 403) {
    const detail = res.data?.detail || res.data || {};
    const errType = detail.error || "Blocked";
    setBadge(badge, errType === "PiiBlocked" ? "PII مسدود شد" : "حمله مسدود شد", "danger");
    const rules = (detail.verdict?.matched_rules || []).map((r) => `<code>${esc(r)}</code>`).join(" ");
    container.innerHTML = `
      <div class="alert-banner alert-danger">
        <strong>مسدودسازی امنیتی (HTTP 403):</strong> ${esc(detail.message || "درخواست مخرب تشخیص داده شد.")}
        ${rules ? `<div class="mt-8">قوانین فعال‌شده: ${rules}</div>` : ""}
      </div>
      <div class="timing-strip">
        <span>Correlation ID: <code>${esc(res.headers.get("X-Correlation-Id") || detail.correlationId || "")}</code></span>
        <span>لایه: <code>${esc(detail.verdict?.layer || "pii_guard")}</code></span>
      </div>`;
    loadAudit();
    return;
  }

  if (!res.ok) {
    setBadge(badge, "خطا", "danger");
    container.innerHTML = `<div class="alert-banner alert-danger">خطا در ارتباط با سرویس: ${esc(res.status)}</div>`;
    return;
  }

  const d = res.data;
  setBadge(badge, d.citations.length ? "پاسخ مستند" : "بدون سند مجاز", d.citations.length ? "success" : "warn");

  let html = "";
  if (d.supersededNotice) {
    html += `<div class="alert-banner alert-warn">⚠ ${esc(d.supersededNotice)}</div>`;
  }
  if (d.piiFindings && d.piiFindings.length) {
    const tags = d.piiFindings.map((f) => `<code>${esc(f.entity_type)} (${esc(f.note)})</code>`).join(" ");
    html += `<div class="alert-banner alert-warn">🛡 اطلاعات حساس قبل از پردازش سانسور شد: ${tags}<br/><small>متن پاک‌سازی‌شده: ${esc(d.sanitizedQuery)}</small></div>`;
  }
  html += `<div class="answer-box">${renderAnswer(d.answer)}</div>`;
  if (d.citations.length) {
    html += `<div><strong>منابع و استنادات مجاز (${d.authorizedCandidates}/${d.totalChunks} قطعه مجاز):</strong></div>`;
    for (const c of d.citations) {
      const clausePart = c.clause_ref && c.clause_ref !== `صفحه ${c.page_number}`
        ? ` — ${esc(c.clause_ref)} | صفحه ${c.page_number}`
        : ` — صفحه ${c.page_number}`;
      html += `<div class="citation-card"><strong>${esc(c.doc_title)}</strong>${clausePart} <small class="ltr">(score: ${Number(c.score).toFixed(3)})</small></div>`;
    }
  }
  const t = d.timingsMs || {};
  html += `<div class="timing-strip">
    <span>Guardrail: <strong>${t.guardrail ?? 0}ms</strong></span>
    <span>PII: <strong>${t.pii ?? 0}ms</strong></span>
    <span>Retrieval: <strong>${t.retrieval ?? 0}ms</strong></span>
    <span>Answer: <strong>${t.answer ?? 0}ms</strong></span>
    <span>Total: <strong>${t.total ?? 0}ms</strong></span>
    <span>Provider: <code>${esc(d.provider)}</code></span>
  </div>`;
  container.innerHTML = html;
  loadAudit();
}

async function handleSandboxSubmit(e) {
  e.preventDefault();
  const text = document.getElementById("sandboxText").value;
  const guardMode = document.getElementById("sbGuardMode").value;
  const piiMode = document.getElementById("sbPiiMode").value;
  const badge = document.getElementById("sbStatusBadge");
  const container = document.getElementById("sbResult");
  container.classList.remove("empty-state");

  const res = await apiFetch("/api/rag/inspect", {
    method: "POST",
    body: JSON.stringify({ text, guard_mode: guardMode, pii_mode: piiMode }),
  });

  if (!res.ok) {
    setBadge(badge, "خطا", "danger");
    container.innerHTML = `<div class="alert-banner alert-danger">خطا (${res.status}) — مطمئن شوید وارد شده‌اید.</div>`;
    return;
  }

  const d = res.data;
  const v = d.securityVerdict;
  setBadge(badge, d.allowed ? "مجاز (Allowed)" : "مسدود (Blocked)", d.allowed ? "success" : "danger");

  let html = `
    <div class="alert-banner ${d.allowed ? "alert-success" : "alert-danger"}">
      <strong>وضعیت:</strong> ${d.allowed ? "عبور موفق" : "توقف در فایروال"} |
      <strong>لایه:</strong> <code>${esc(v.layer)}</code> |
      <strong>ریسک:</strong> <span class="ltr">${Number(v.risk_score).toFixed(3)}</span> |
      <strong>تأخیر کل:</strong> <span class="ltr">${Number(d.totalLatencyMs).toFixed(3)} ms</span>
      <div>${esc(v.reason)}</div>
      ${v.matched_rules?.length ? `<div class="mt-8">قوانین: ${v.matched_rules.map((r) => `<code>${esc(r)}</code>`).join(" ")}</div>` : ""}
    </div>
    <div><strong>متن خروجی امن (پس از سانسور PII):</strong></div>
    <div class="answer-box">${esc(d.redactedText)}</div>`;

  if (d.piiFindings?.length) {
    html += `<div><strong>موجودیت‌های PII تأییدشده با Checksum:</strong></div>`;
    for (const f of d.piiFindings) {
      html += `<div class="citation-card"><strong>${esc(f.entity_type)}</strong> — پیش‌نمایش: <code>${esc(f.masked_preview)}</code> — الگوریتم: ${esc(f.note)}</div>`;
    }
  } else {
    html += `<p class="muted">هیچ داده حساس معتبر (موافق با Checksum ریاضی) یافت نشد.</p>`;
  }
  container.innerHTML = html;
}

const statusTag = (s) => {
  if (s === "Active") return `<span class="tag success">Active</span>`;
  if (s === "Deprecated") return `<span class="tag warn">Deprecated</span>`;
  if (s === "Quarantined") return `<span class="tag danger">Quarantined</span>`;
  return `<span class="tag neutral">${esc(s)}</span>`;
};

async function loadDocs() {
  const tbody = document.getElementById("docsTableBody");
  if (!state.accessToken) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">ابتدا یک نقش کاربری انتخاب کنید.</td></tr>`;
    return;
  }
  const res = await apiFetch("/api/docs");
  if (!res.ok) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">خطا در دریافت اسناد (${res.status}).</td></tr>`;
    return;
  }
  if (!res.data?.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">سندی یافت نشد.</td></tr>`;
    return;
  }
  tbody.innerHTML = res.data
    .map(
      (d) => `<tr>
        <td><code>${esc(d.docId)}</code></td>
        <td>${esc(d.title)}</td>
        <td>${esc(d.classification)}</td>
        <td>${esc((d.allowedGroups || []).join(", "))}</td>
        <td>${statusTag(d.status)}</td>
        <td>${esc(d.effectiveFrom || "—")}</td>
        <td>${d.status === "Active" ? `<button class="chip danger-chip" data-deprecate="${esc(d.docId)}">ابطال</button>` : "—"}</td>
      </tr>`
    )
    .join("");

  tbody.querySelectorAll("button[data-deprecate]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const r = await apiFetch(`/api/docs/${encodeURIComponent(btn.dataset.deprecate)}/deprecate`, { method: "POST" });
      if (r.status === 403) {
        alert("ابطال بخشنامه نیازمند نقش مدیریتی/امنیتی است (HTTP 403).");
        return;
      }
      if (r.ok) {
        loadDocs();
      }
    });
  });
}

async function handleUploadPdf(e) {
  e.preventDefault();
  const out = document.getElementById("pdfUploadResult");
  const fileInput = document.getElementById("pdfFileInput");
  if (!fileInput.files?.length) return;
  const fd = new FormData();
  fd.append("docId", document.getElementById("pdfDocId").value.trim());
  fd.append("title", document.getElementById("pdfTitle").value.trim());
  fd.append("allowedGroups", document.getElementById("pdfGroups").value.trim() || "AllEmployees");
  fd.append("file", fileInput.files[0]);

  const headers = {};
  if (state.accessToken) headers["Authorization"] = `Bearer ${state.accessToken}`;
  const res = await fetch("/api/docs/upload-pdf", { method: "POST", headers, body: fd });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) {
    out.textContent = "مسدود شد (HTTP 403): آپلود PDF نیازمند نقش Admin/SecOps/HR/Finance است.";
    return;
  }
  if (!res.ok) {
    out.textContent = data.message || `خطا (${res.status})`;
    return;
  }
  out.textContent = `نتیجه اسکن PDF: ${data.status} (${data.docId} — ${data.chunkCount} قطعه)`;
  loadDocs();
  loadAudit();
}

async function handleRotateToken() {
  const out = document.getElementById("tokenDemoResult");
  if (!state.refreshToken) { out.innerHTML = `<div class="alert-banner alert-warn">ابتدا وارد شوید.</div>`; return; }
  const prev = state.refreshToken;
  const res = await apiFetch("/api/auth/refresh", {
    method: "POST",
    body: JSON.stringify({ refreshToken: prev }),
  });
  if (!res.ok) { out.innerHTML = `<div class="alert-banner alert-danger">چرخش ناموفق (${res.status}) — دوباره روی نقش خود کلیک کنید.</div>`; return; }
  state.oldRefreshToken = prev;
  state.accessToken = res.data.accessToken;
  state.refreshToken = res.data.refreshToken;
  out.innerHTML = `<div class="alert-banner alert-success">✓ چرخش قانونی انجام شد! توکن قبلی اکنون <code>Revoked</code> است؛ حالا دکمه ۲ (Replay) را بزنید.</div>`;
}

async function handleReplayToken() {
  const out = document.getElementById("tokenDemoResult");
  if (!state.oldRefreshToken) { out.innerHTML = `<div class="alert-banner alert-warn">ابتدا دکمه ۱ (Rotate) را بزنید.</div>`; return; }
  const res = await apiFetch("/api/auth/refresh", {
    method: "POST",
    body: JSON.stringify({ refreshToken: state.oldRefreshToken }),
  });
  out.innerHTML = res.status === 401
    ? `<div class="alert-banner alert-danger">🛡 حمله Replay شناسایی و کل نشست باطل شد! (<code>HTTP 401 — ${esc(res.data?.errorCode || "TokenReuseDetected")}</code>)</div>`
    : `<div class="alert-banner alert-warn">وضعیت: ${res.status}</div>`;
  loadAudit();
}

async function handleUploadDoc(e) {
  e.preventDefault();
  const out = document.getElementById("uploadResult");
  const body = {
    docId: document.getElementById("docIdInput").value.trim(),
    title: document.getElementById("docTitleInput").value.trim(),
    allowedGroups: document.getElementById("docGroupsInput").value.split(",").map((x) => x.trim()).filter(Boolean),
    supersedesDocumentId: document.getElementById("docSupersedesInput").value.trim() || null,
    content: document.getElementById("docContentInput").value,
    classification: "Internal",
    effectiveFrom: "1404-06-01",
  };
  const res = await apiFetch("/api/docs", { method: "POST", body: JSON.stringify(body) });
  if (res.status === 403) {
    out.textContent = "مسدود شد (HTTP 403): ثبت یا ابطال بخشنامه نیازمند نقش Admin/SecOps/HR/Finance است.";
    return;
  }
  if (!res.ok) {
    out.textContent = `خطا در ثبت سند (${res.status})`;
    return;
  }
  out.textContent = `نتیجه اسکن و ثبت: ${res.data.status} (${res.data.docId})`;
  loadDocs();
  loadAudit();
}

async function loadAudit() {
  const sumRes = await apiFetch("/api/audit/summary");
  if (sumRes.ok && sumRes.data) {
    document.getElementById("kpiTotal").textContent = sumRes.data.totalEvents ?? 0;
    document.getElementById("kpiBlocked").textContent = sumRes.data.blockedAttacks ?? 0;
    document.getElementById("kpiPii").textContent = sumRes.data.piiRedactions ?? 0;
    document.getElementById("kpiQuarantine").textContent = sumRes.data.quarantinedDocuments ?? 0;
    document.getElementById("kpiReplay").textContent = sumRes.data.tokenReuseAlerts ?? 0;
  }

  const tbody = document.getElementById("auditTableBody");
  const hint = document.getElementById("auditAccessHint");
  const roles = state.user?.roles || [];
  const isAuditor = roles.some((r) => r === "Admin" || r === "SecOps");
  document.getElementById("exportAuditCsvBtn").disabled = !isAuditor;
  document.getElementById("exportAuditJsonBtn").disabled = !isAuditor;
  if (!isAuditor) {
    hint.textContent = "برای مشاهده جزئیات کامل لاگ Audit، نقش ادمین امنیت (SecOps) را انتخاب کنید.";
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">این جدول محدود به نقش Admin/SecOps است (کنترل دسترسی فعال).</td></tr>`;
    return;
  }
  const evRes = await apiFetch("/api/audit/events?limit=25");
  if (!evRes.ok) {
    hint.textContent = "عدم دسترسی به جدول رویدادها.";
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">عدم دسترسی به جدول رویدادها (${evRes.status}).</td></tr>`;
    return;
  }
  hint.textContent = "نمایش ۲۵ رویداد اخیر ثبت‌شده در AuditService (تغییرناپذیر).";
  if (!evRes.data?.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">هنوز رویدادی ثبت نشده است.</td></tr>`;
    return;
  }
  tbody.innerHTML = evRes.data
    .map(
      (ev) => `<tr>
        <td>${esc(new Date(ev.timestampUtc).toLocaleTimeString("fa-IR"))}</td>
        <td><code>${esc(ev.eventType)}</code></td>
        <td>${esc(ev.userId)}</td>
        <td>${esc(ev.outcome)}</td>
        <td><span class="ltr">${Number(ev.riskScore ?? 0).toFixed(2)}</span></td>
        <td><span class="ltr">${Number(ev.latencyMs ?? 0).toFixed(2)}</span></td>
        <td><code>${esc((ev.correlationId || "").slice(0, 8))}</code></td>
      </tr>`
    )
    .join("");
}

// The access token lives only in page memory, so a plain <a href> download
// would arrive without the Authorization header and get a 403. Fetch the
// export with the header and save the response body as a Blob instead.
async function downloadAuditExport(format) {
  const hint = document.getElementById("auditAccessHint");
  const headers = {};
  if (state.accessToken) headers["Authorization"] = `Bearer ${state.accessToken}`;
  const res = await fetch(`/api/audit/export.${format}`, { headers });
  if (!res.ok) {
    hint.textContent = `دانلود خروجی Audit ناموفق بود (${res.status}).`;
    return;
  }
  const blob = await res.blob();
  const disposition = res.headers.get("Content-Disposition") || "";
  const match = disposition.match(/filename="?([^";]+)"?/);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = match ? match[1] : `audit-export.${format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initRolePills();
  initChips();
  document.getElementById("ragForm").addEventListener("submit", handleRagSubmit);
  document.getElementById("sandboxForm").addEventListener("submit", handleSandboxSubmit);
  document.getElementById("uploadDocForm").addEventListener("submit", handleUploadDoc);
  document.getElementById("uploadPdfForm").addEventListener("submit", handleUploadPdf);
  document.getElementById("rotateTokenBtn").addEventListener("click", handleRotateToken);
  document.getElementById("replayTokenBtn").addEventListener("click", handleReplayToken);
  document.getElementById("refreshDocsBtn").addEventListener("click", loadDocs);
  document.getElementById("refreshAuditBtn").addEventListener("click", loadAudit);
  document.getElementById("exportAuditCsvBtn").addEventListener("click", () => downloadAuditExport("csv"));
  document.getElementById("exportAuditJsonBtn").addEventListener("click", () => downloadAuditExport("json"));
  checkHealth();
  setInterval(checkHealth, 8000);
  // Auto-login as Intern for immediate 60-second demo!
  const firstPill = document.querySelector(".role-pill");
  if (firstPill) loginAs(firstPill.dataset.email, firstPill.dataset.pass, firstPill);
});
