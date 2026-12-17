const $ = (id) => document.getElementById(id);
let mode = "url";

function setMode(m) {
  mode = m;
  $("tab-url").classList.toggle("active", m === "url");
  $("tab-email").classList.toggle("active", m === "email");
  $("url-input").hidden = m !== "url";
  $("email-input").hidden = m !== "email";
}
$("tab-url").onclick = () => setMode("url");
$("tab-email").onclick = () => setMode("email");

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

async function scan() {
  const err = $("error");
  err.hidden = true;
  const body = { check_domain_age: $("age").checked };
  if (mode === "url") body.url = $("url-input").value.trim();
  else body.email = $("email-input").value.trim();
  if (!body.url && !body.email) { err.textContent = "Enter something to scan."; err.hidden = false; return; }

  $("scan-btn").disabled = true;
  try {
    const res = await fetch("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    render(data);
    loadHistory();
  } catch (e) {
    err.textContent = e.message; err.hidden = false;
  } finally {
    $("scan-btn").disabled = false;
  }
}

function render(d) {
  $("result").hidden = false;
  const bad = d.verdict === "phishing";
  const v = $("verdict");
  v.textContent = bad ? "⚠ Likely phishing" : "✓ Looks safe";
  v.className = "verdict " + d.verdict;
  const fill = $("meter-fill");
  fill.style.width = Math.round(d.phishing_probability * 100) + "%";
  fill.style.background = bad ? "var(--bad)" : "var(--ok)";
  $("conf").textContent = `Confidence: ${(d.confidence * 100).toFixed(1)}%  ·  phishing probability ${(d.phishing_probability * 100).toFixed(1)}%`;
  $("why-title").textContent = bad ? "Why flagged (top reasons)" : "Why it looks safe";
  const items = bad ? d.reasons : d.safe_signals;
  $("reasons").innerHTML = items.length
    ? items.map((r) => `<li>${escapeHtml(r.reason)}</li>`).join("")
    : "<li>No strong risk signals found.</li>";
}

async function loadHistory() {
  const rows = await (await fetch("/api/history?limit=20")).json();
  $("history").innerHTML = rows.map((r) => `
    <tr>
      <td>${escapeHtml(r.created_at)}</td>
      <td>${escapeHtml(r.kind)}</td>
      <td class="target" title="${escapeHtml(r.target)}">${escapeHtml(r.target)}</td>
      <td><span class="pill ${escapeHtml(r.verdict)}">${escapeHtml(r.verdict)}</span></td>
      <td>${(r.confidence * 100).toFixed(1)}%</td>
    </tr>`).join("");
}

$("scan-btn").onclick = scan;
$("url-input").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(); });
loadHistory();
