/* MailSentry frontend. API base defaults to the same origin as this page.
   For a separate frontend dev server, set window.MAILSENTRY_API_BASE before app.js. */
const API_BASE = (window.MAILSENTRY_API_BASE || "").replace(/\/$/, "");
const $ = id => document.getElementById(id);
let currentAssessment = null;
let parsedCurrent = null;
let currentRawScore = 0;
const MAX_FILE_BYTES = 250 * 1024;

const samples = {
  benign: `From: Elena Rostova (Operations) <elena.rostova@acmecorp.com>
To: Ashruth <ashruth@acmecorp.com>
Subject: Q4 Engineering All-Hands — Agenda & Slide Deck
Authentication-Results: spf=pass dkim=pass header.d=acmecorp.com
Attachments: Q4_All_Hands_Agenda.pdf

Hi Ashruth,

Looking forward to seeing everyone at Thursday's Q4 Engineering All-Hands in Room 3B and on our internal portal. Please review the draft agenda ahead of time and add any team demos before Wednesday afternoon.

Best,
Elena

View Q4 Agenda on Acme Portal: https://intranet.acmecorp.com/events/q4-all-hands`,
  phishing: `From: IT Support <helpdesk@microsoft-security-check.example>
To: employee@example.com
Subject: Urgent password verification required

Dear Customer,

Your account will be suspended within 2 hours. Verify your password and MFA code immediately to avoid losing access.

Click here to verify your account: https://login-security-check.example/verify

Regards,
IT Support`,
  invoice: `From: Accounts Payable <billing@paypaI-invoice.example>
Subject: Outstanding invoice — immediate action required

Dear Customer,

We noticed unusual activity and need you to confirm your bank account and credit card details immediately. Your account will be closed if you do not act now.

Payment portal: https://invoice-payment.example/secure

Please review the attached invoice.html.

Regards,
Accounts Team`
};

function notify(message) {
  $("toast").textContent = message;
  $("toast").classList.add("show");
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => $("toast").classList.remove("show"), 2600);
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
}
function api(path, options={}) {
  return fetch(`${API_BASE}${path}`, { ...options, headers: { ...(options.body ? {"Content-Type":"application/json"} : {}), ...(options.headers||{}) } });
}
function setConnection(online) {
  $("connection-label").textContent = online ? "Connected" : "Not connected";
  $("connection-label").style.color = online ? "#8de0ad" : "#f2a4a4";
  $("api-state-text").textContent = online ? "Backend connected" : "Backend unavailable";
  $("api-state").classList.toggle("connected", online);
  $("api-state").classList.toggle("offline", !online);
}
async function checkHealth() {
  try { const r = await api("/api/health"); if (!r.ok) throw Error(); setConnection(true); }
  catch { setConnection(false); }
}

function extractEmail(raw) {
  const normalized = raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const split = normalized.search(/\n\s*\n/);
  const headers = split >= 0 ? normalized.slice(0, split) : normalized;
  const body = split >= 0 ? normalized.slice(split).replace(/^\n+/, "") : "";
  const unfolded = headers.replace(/\n[ \t]+/g, " ");
  const getHeader = name => {
    const re = new RegExp(`^${name}:\\s*(.*)$`, "im");
    return (unfolded.match(re) || [,""])[1].trim();
  };
  let sender = getHeader("From");
  const emailMatch = sender.match(/<([^>]+)>/) || sender.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  if (emailMatch) sender = emailMatch[1] || emailMatch[0];
  const subject = getHeader("Subject");
  const attachmentNames = [];
  const filenameRe = /filename\*?=(?:UTF-8''|["']?)([^"';\n]+)/gi;
  let m;
  while ((m = filenameRe.exec(unfolded + "\n" + body)) !== null) attachmentNames.push(decodeURIComponent(m[1].trim().replace(/["']$/, "")));
  const attachmentHeader = getHeader("Attachments");
  if (attachmentHeader) attachmentNames.push(...attachmentHeader.split(/[,;]+/).map(x => x.trim()).filter(Boolean));
  const links = [];
  const urlRe = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
  while ((m = urlRe.exec(body)) !== null) links.push(m[0].replace(/[.,;!?]+$/, ""));
  const uniqueLinks = [...new Set(links)];
  const cleanBody = body || normalized;
  return { sender, subject, body: cleanBody, links: uniqueLinks, attachments: [...new Set(attachmentNames)], raw: normalized };
}

function updateCharCount() { $("char-count").textContent = `${$("email-raw").value.length.toLocaleString()} chars`; }
function showError(message) { $("form-error").textContent = message; $("form-error").classList.remove("hidden"); }
function clearError() { $("form-error").classList.add("hidden"); $("form-error").textContent = ""; }

function riskLevel(score, responseLevel) {
  if (["Low","Medium","High"].includes(responseLevel)) return responseLevel;
  return score >= 60 ? "High" : score >= 30 ? "Medium" : "Low";
}
function renderResult(data, parsed, elapsedMs) {
  currentAssessment = data;
  parsedCurrent = parsed;
  const score = Number(data.score ?? data.risk_score ?? 0);
  const level = riskLevel(score, data.risk_level);
  const indicators = data.indicators || data.explanations || data.risk_signals || [];
  currentRawScore = indicators.reduce((sum, item) => sum + Number(item.points ?? item.weight ?? 0), 0);
  const riskHeader = $("risk-header");
  riskHeader.className = `risk-header ${level.toLowerCase()}`;
  $("risk-symbol").textContent = level === "High" ? "!" : level === "Medium" ? "!" : "✓";
  $("risk-level").textContent = `${level} Risk`;
  $("assessment-id").textContent = data.id ? `MS-${new Date().getFullYear()}-${String(data.id).padStart(5,"0")}` : "";
  $("risk-guidance").textContent = data.guidance || data.message || (level === "High" ? "High-risk indicators detected. Do not interact with this email; report it to IT Security." : level === "Medium" ? "Proceed with caution. Verify the sender through a trusted channel." : "No overt malicious indicators were detected by the configured rules.");
  $("risk-score").textContent = score;
  $("risk-meter-fill").style.width = `${Math.min(100, Math.max(0, score))}%`;
  $("detected-domain").textContent = `Detected domain: ${domainOf(parsed.sender) || "Not identified"}`;
  $("risk-count").textContent = `${indicators.length} risk signal${indicators.length === 1 ? "" : "s"}`;
  $("analysis-time").textContent = `${Number(elapsedMs).toFixed(1)} ms`;
  $("parsed-sender").textContent = parsed.sender || "Not found";
  $("parsed-subject").textContent = parsed.subject || "Not found";
  $("parsed-links").textContent = parsed.links.length;
  $("parsed-attachments").textContent = parsed.attachments.length;
  $("raw-score").textContent = `Raw sum: ${currentRawScore} pts`;
  $("indicator-list").innerHTML = indicators.length ? indicators.map(item => `
    <article class="indicator">
      <div class="indicator-top"><b>${esc(item.title || item.name || item.key || "Risk indicator")}</b><strong>${Number(item.points ?? item.weight ?? 0) > 0 ? "+" : ""}${Number(item.points ?? item.weight ?? 0)} pts</strong></div>
      <p>${esc(item.explanation || item.reason || "This indicator was returned by the analysis service.")}</p>
      ${item.recommendation ? `<small>Safe next step: ${esc(item.recommendation)}</small>` : ""}
    </article>`).join("") : `<div class="no-signals">No risk indicators were triggered by the backend rules. A low score does not guarantee that an email is safe.</div>`;
  $("safe-next").textContent = data.guidance ? `Safe next step: ${data.guidance}` : "";
  $("links-list").innerHTML = parsed.links.length ? parsed.links.map(url => `<div class="link-row">↗ &nbsp;${esc(url)}</div>`).join("") : `<span class="muted">No links extracted from the email text.</span>`;
  $("link-total").textContent = `Links found: ${parsed.links.length}`;
  $("coaching-output").classList.add("hidden");
  $("coaching-note").classList.add("hidden");
  $("action-status").textContent = "Status: Pending review";
  $("report-it").textContent = "⚑  Report to IT Security";
  $("dismiss-safe").textContent = "⊘  Dismiss as Safe";
  $("report-it").disabled = false;
  $("dismiss-safe").disabled = false;
  $("action-note").classList.add("hidden");
  $("remediation-note").value = "";
  $("empty-result").classList.add("hidden");
  $("result-content").classList.remove("hidden");
}


function pdfSafeText(value) {
  return String(value ?? "").normalize("NFKD").replace(/[^\x20-\x7E]/g, "?");
}
function wrapPdfLine(value, maxChars=88) {
  const words = pdfSafeText(value).split(/\s+/);
  const lines = [];
  let line = "";
  for (const word of words) {
    if (!word) continue;
    if ((line + (line ? " " : "") + word).length > maxChars && line) {
      lines.push(line); line = word;
    } else line += (line ? " " : "") + word;
  }
  if (line) lines.push(line);
  return lines.length ? lines : [""];
}
function buildAssessmentPdf() {
  if (!currentAssessment || !parsedCurrent) {
    notify("Run an email assessment before downloading its report.");
    return;
  }
  const data = currentAssessment;
  const indicators = data.indicators || data.explanations || data.risk_signals || [];
  const score = Number(data.score ?? data.risk_score ?? 0);
  const level = riskLevel(score, data.risk_level);
  const lines = [
    "MAILSENTRY - EMAIL RISK ASSESSMENT REPORT",
    `Generated: ${new Date().toLocaleString()}`,
    `Assessment ID: ${data.id ?? "Not provided"}`,
    "",
    `RISK RESULT: ${level.toUpperCase()} RISK`,
    `Risk score: ${score} / 100`,
    `Sender: ${parsedCurrent.sender || "Not identified"}`,
    `Subject: ${parsedCurrent.subject || "Not identified"}`,
    `Sender domain: ${domainOf(parsedCurrent.sender) || "Not identified"}`,
    `Links detected: ${parsedCurrent.links.length}`,
    `Attachments detected: ${parsedCurrent.attachments.length}`,
    "",
    "ASSESSMENT GUIDANCE",
    data.guidance || data.message || "No guidance was returned by the analysis service.",
    "",
    "RISK INDICATORS"
  ];
  if (indicators.length) {
    indicators.forEach((item, index) => {
      lines.push(`${index + 1}. ${item.title || item.name || item.key || "Risk indicator"} (${Number(item.points ?? item.weight ?? 0)} points)`);
      if (item.explanation || item.reason) lines.push(`   Explanation: ${item.explanation || item.reason}`);
      if (item.recommendation) lines.push(`   Recommendation: ${item.recommendation}`);
    });
  } else lines.push("No risk indicators were returned.");
  lines.push("", "EXTRACTED LINKS");
  if (parsedCurrent.links.length) parsedCurrent.links.forEach((url, i) => lines.push(`${i + 1}. ${url}`));
  else lines.push("No links found.");
  lines.push("", "DETECTED ATTACHMENTS");
  if (parsedCurrent.attachments.length) parsedCurrent.attachments.forEach((name, i) => lines.push(`${i + 1}. ${name}`));
  else lines.push("No attachment names found.");
  lines.push("", "This report reflects the analysis result returned by the MailSentry service.", "A low risk score does not guarantee that an email is safe.");

  const wrapped = lines.flatMap(line => wrapPdfLine(line));
  const pages = [];
  for (let i = 0; i < wrapped.length; i += 48) pages.push(wrapped.slice(i, i + 48));
  const objects = [];
  const addObject = body => { objects.push(body); return objects.length; };
  const catalogId = addObject("");
  const pagesId = addObject("");
  const fontId = addObject("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const pageIds = [];
  pages.forEach(pageLines => {
    const stream = ["BT", "/F1 9 Tf", "50 790 Td", "12 TL"];
    pageLines.forEach((line, index) => {
      const escaped = line.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
      if (index) stream.push("T*");
      stream.push(`(${escaped}) Tj`);
    });
    stream.push("ET");
    const content = stream.join("\n");
    const contentId = addObject(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
    const pageId = addObject(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 ${fontId} 0 R >> >> /Contents ${contentId} 0 R >>`);
    pageIds.push(pageId);
  });
  objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map(id => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;
  let pdf = "%PDF-1.4\n%MailSentry\n";
  const offsets = [0];
  objects.forEach((obj, index) => {
    offsets.push(pdf.length);
    pdf += `${index + 1} 0 obj\n${obj}\nendobj\n`;
  });
  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  offsets.slice(1).forEach(offset => { pdf += `${String(offset).padStart(10, "0")} 00000 n \n`; });
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  const blob = new Blob([pdf], { type: "application/pdf" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  anchor.href = url;
  anchor.download = `MailSentry_Assessment_${stamp}.pdf`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  notify("Assessment report PDF downloaded.");
}

function domainOf(sender) {
  const match = String(sender || "").match(/@([^>\s]+)/);
  return match ? match[1].replace(/[>,;]+$/, "") : "";
}

async function runAnalysis() {
  clearError();
  const raw = $("email-raw").value.trim();
  if (!raw) { showError("Paste an email or choose a sample email before running the assessment."); return; }
  if (raw.length > 200000) { showError("Email text is too large. Please keep the pasted content under 200 KB."); return; }
  const parsed = extractEmail(raw);
  const payload = {
    sender: parsed.sender,
    subject: parsed.subject,
    body: parsed.body,
    links: parsed.links.join("\n"),
    attachments: parsed.attachments.join(", ")
  };
  const button = $("check-risk");
  button.disabled = true;
  button.textContent = "Analyzing email…";
  const started = performance.now();
  try {
    const response = await api("/api/analyze", {method:"POST", body:JSON.stringify(payload)});
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.detail || `Analysis failed (${response.status}). Check that the backend is running.`);
    renderResult(result, parsed, performance.now() - started);
    setConnection(true);
    await loadHistory(false);
    notify("Email risk assessment completed.");
    if ($("include-ai").checked) {
      $("coaching-note").textContent = "The deterministic risk assessment is complete. AI coaching requires a separate backend endpoint; it is not included in the current API.";
      $("coaching-note").classList.remove("hidden");
    }
  } catch (error) {
    setConnection(false);
    showError(`${error.message} Backend expected at ${API_BASE || "the current page origin"}.`);
  } finally {
    button.disabled = false;
    button.innerHTML = 'Check Email Risk <span>→</span>';
  }
}



async function updateAction(action) {
  if (!currentAssessment?.id) {
    notify("No saved assessment ID was returned by the backend.");
    return;
  }

  const reportBtn = $("report-it");
  const dismissBtn = $("dismiss-safe");

  // Disable only the button currently being processed.
  const btn = action === "reported" ? reportBtn : dismissBtn;
  btn.disabled = true;

  try {
    const response = await api(
      `/api/history/${currentAssessment.id}/action`,
      {
        method: "PATCH",
        body: JSON.stringify({ action })
      }
    );

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(
        data.detail || "Could not update the incident action."
      );
    }

    // Remember the saved action.
    currentAssessment.action = action;

    // Update status.
    $("action-status").textContent =
      action === "reported"
        ? "Status: Reported to IT Security"
        : "Status: Dismissed as Safe";

    // Update both button labels while keeping both available.
    reportBtn.textContent =
      action === "reported"
        ? "✓ Reported"
        : "⚑  Report to IT Security";

    dismissBtn.textContent =
      action === "dismissed"
        ? "✓ Dismissed"
        : "⊘  Dismiss as Safe";

    // Display confirmation.
    const note = $("remediation-note").value.trim();

    $("action-note").textContent = note
      ? `Action saved. Note entered: “${note}” (the current backend does not persist remediation notes).`
      : "Remediation action saved to the backend audit history.";

    $("action-note").classList.remove("hidden");

    // Refresh history.
    await loadHistory(false);

    notify("Remediation action saved.");

  } catch (error) {
    notify(error.message);

  } finally {
    // Allow either action to be selected again.
    reportBtn.disabled = false;
    dismissBtn.disabled = false;
  }
}



async function loadHistory(showMessage=true) {
  try {
    const response = await api("/api/history?limit=100");
    if (!response.ok) throw new Error("History endpoint unavailable.");
    const rows = await response.json();
    $("history-rows").innerHTML = rows.length ? rows.map(row => `
      <tr><td>MS-${new Date(row.created_at).getFullYear()}-${String(row.id).padStart(5,"0")}</td>
      <td>${esc(row.sender || "—")}</td>
      <td><span class="risk-pill ${String(row.risk_level).toLowerCase()}">${esc(row.risk_level)}</span></td>
      <td>${esc(row.score)} / 100</td><td>${esc(row.action || "pending")}</td>
      <td>${esc(new Date(row.created_at).toLocaleString())}</td></tr>`).join("") : `<tr><td colspan="6" class="table-empty">No assessments have been saved yet.</td></tr>`;
    if (showMessage) notify("Assessment history refreshed.");
  } catch (error) {
    $("history-rows").innerHTML = `<tr><td colspan="6" class="table-empty">Could not load history. Check the backend connection.</td></tr>`;
    if (showMessage) notify(error.message);
  }
}

function resetCheck() {
  $("email-raw").value = "";
  $("sample-select").value = "";
  $("email-file").value = "";
  $("file-name").textContent = "";
  $("include-ai").checked = false;
  $("result-content").classList.add("hidden");
  $("empty-result").classList.remove("hidden");
  clearError(); updateCharCount();
  currentAssessment = null; parsedCurrent = null;
}
function useSample(key) {
  if (!samples[key]) return;
  $("email-raw").value = samples[key];
  $("file-name").textContent = "";
  updateCharCount(); clearError();
}
async function readFile(file) {
  if (!file) return;
  const ext = file.name.toLowerCase().split(".").pop();
  if (!["eml","txt"].includes(ext)) { showError("Only .eml and .txt files are supported."); return; }
  if (file.size > MAX_FILE_BYTES) { showError("File exceeds the 250 KB limit."); return; }
  try {
    const text = await file.text();
    $("email-raw").value = text;
    $("file-name").textContent = `${file.name} · ${(file.size/1024).toFixed(1)} KB loaded`;
    $("sample-select").value = "";
    updateCharCount(); clearError();
  } catch { showError("Could not read this file. Please try a plain-text .eml or .txt file."); }
}

$("email-raw").addEventListener("input", updateCharCount);
$("sample-select").addEventListener("change", e => useSample(e.target.value));
$("clear-form").addEventListener("click", resetCheck);
$("new-check").addEventListener("click", () => { resetCheck(); $("page-title").textContent="Email Triage"; $("triage-view").classList.remove("hidden"); $("history-view").classList.add("hidden"); });
$("check-risk").addEventListener("click", runAnalysis);
$("download-report").addEventListener("click", buildAssessmentPdf);
$("choose-file").addEventListener("click", () => $("email-file").click());
$("email-file").addEventListener("change", e => readFile(e.target.files[0]));
$("drop-zone").addEventListener("dragover", e => {e.preventDefault();$("drop-zone").classList.add("drag");});
$("drop-zone").addEventListener("dragleave", () => $("drop-zone").classList.remove("drag"));
$("drop-zone").addEventListener("drop", e => {e.preventDefault();$("drop-zone").classList.remove("drag");readFile(e.dataTransfer.files[0]);});
$("report-it").addEventListener("click", () => updateAction("reported"));
$("dismiss-safe").addEventListener("click", () => updateAction("dismissed"));
$("generate-brief").addEventListener("click", () => {
  $("coaching-note").textContent = "AI coaching is a separate optional capability. The current backend does not expose a coaching endpoint, so no AI-generated content is being fabricated.";
  $("coaching-note").classList.remove("hidden");
});
$("refresh-history").addEventListener("click", () => loadHistory(true));
document.querySelectorAll(".nav").forEach(button => button.addEventListener("click", () => {
  document.querySelectorAll(".nav").forEach(x => x.classList.remove("active"));
  button.classList.add("active");
  const history = button.dataset.view === "history";
  $("triage-view").classList.toggle("hidden", history);
  $("history-view").classList.toggle("hidden", !history);
  $("page-title").textContent = history ? "Assessment History" : "Email Triage";
  if (history) loadHistory(false);
}));
updateCharCount(); checkHealth(); loadHistory(false);
