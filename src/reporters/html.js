function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Format scan results as a standalone, zero-CDN interactive dark HTML report.
 * @param {object} report
 */
export function formatHtml(report) {
  const safeJson = JSON.stringify(report)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');

  const {
    score,
    grade,
    bySeverity,
    filesScanned,
    rulesExecuted,
    totalFindings,
    taintedFindings,
    sanitizedFindings = 0,
    suppressedInline = 0,
  } = report.stats;
  const gradeClass = grade === 'A+' || grade === 'A'
    ? 'grade-good'
    : grade === 'B' || grade === 'C'
      ? 'grade-warn'
      : 'grade-bad';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Sinkhound Security Report — ${escapeHtml(report.target)}</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #121926;
    --surface-2: #192233;
    --border: #263248;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --critical: #ef4444;
    --high: #d946ef;
    --medium: #f59e0b;
    --low: #3b82f6;
    --info: #64748b;
    --good: #22c55e;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 28px;
  }
  .container { max-width: 1180px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 24px;
  }
  .brand h1 { font-size: 24px; letter-spacing: 0.04em; color: var(--accent); }
  .brand p { color: var(--muted); font-size: 13px; margin-top: 4px; word-break: break-all; }
  .score-card {
    display: flex; align-items: center; gap: 16px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px 20px;
  }
  .grade { font-size: 32px; font-weight: 800; line-height: 1; }
  .grade-good { color: var(--good); }
  .grade-warn { color: var(--medium); }
  .grade-bad { color: var(--critical); }
  .stats {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px; margin-bottom: 20px;
  }
  .stat {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .stat .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 20px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 12px;
  }
  .controls input, .controls select {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 14px; outline: none;
  }
  .controls input { flex: 1; min-width: 220px; }
  .pill-btn {
    border: 1px solid var(--border); background: var(--surface-2); color: var(--muted);
    padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer;
    text-transform: uppercase; letter-spacing: 0.04em;
  }
  .pill-btn.active { color: #fff; border-color: var(--accent); background: rgba(56, 189, 248, 0.16); }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 18px; margin-bottom: 14px; transition: border-color 0.15s;
  }
  .card:hover { border-color: #3d4f6f; }
  .card-top { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 8px; }
  .badge {
    font-size: 11px; font-weight: 700; text-transform: uppercase; padding: 3px 8px;
    border-radius: 6px; letter-spacing: 0.05em; color: #fff;
  }
  .badge-critical { background: var(--critical); }
  .badge-high { background: var(--high); }
  .badge-medium { background: var(--medium); color: #111827; }
  .badge-low { background: var(--low); }
  .badge-info { background: var(--info); }
  .taint-badge {
    font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px;
    background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4);
  }
  .crossfile-badge {
    font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px;
    background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.4);
  }
  .sanitized-badge {
    font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px;
    background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4);
  }
  .audit {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 14px 18px; margin-top: 20px; font-size: 13px; color: var(--muted);
  }
  .audit summary { cursor: pointer; font-weight: 600; color: var(--text); }
  .audit ul { margin-top: 10px; padding-left: 18px; }
  .tag { font-size: 12px; color: var(--muted); background: var(--surface-2); padding: 2px 8px; border-radius: 6px; }
  .loc { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: var(--accent); margin-bottom: 10px; }
  pre {
    background: #070a10; border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; overflow-x: auto; font-size: 13px; margin: 10px 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .desc { font-size: 14px; color: var(--text); margin-bottom: 6px; }
  .fix { font-size: 13px; color: #86efac; }
  .empty { text-align: center; padding: 60px 20px; color: var(--muted); background: var(--surface); border-radius: 12px; border: 1px dashed var(--border); }
  footer { margin-top: 28px; text-align: center; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <h1>SINKHOUND SECURITY REPORT</h1>
      <p>${escapeHtml(report.target)} · ${escapeHtml(report.timestamp)} · ${report.durationMs} ms</p>
    </div>
    <div class="score-card">
      <div class="grade ${gradeClass}">${escapeHtml(grade)}</div>
      <div>
        <div style="font-size:18px;font-weight:700;">${score} / 100</div>
        <div style="font-size:12px;color:var(--muted);">Security Score</div>
      </div>
    </div>
  </header>

  <section class="stats">
    <div class="stat"><div class="label">Total Findings</div><div class="val">${totalFindings}</div></div>
    <div class="stat"><div class="label">Critical</div><div class="val" style="color:var(--critical)">${bySeverity.critical}</div></div>
    <div class="stat"><div class="label">High</div><div class="val" style="color:var(--high)">${bySeverity.high}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="val" style="color:var(--medium)">${bySeverity.medium}</div></div>
    <div class="stat"><div class="label">Low / Info</div><div class="val" style="color:var(--low)">${bySeverity.low + bySeverity.info}</div></div>
    <div class="stat"><div class="label">Taint-Linked</div><div class="val" style="color:#fbbf24">${taintedFindings}</div></div>
    <div class="stat"><div class="label">Sanitized</div><div class="val" style="color:#86efac">${sanitizedFindings}</div></div>
    <div class="stat"><div class="label">Suppressed</div><div class="val" style="color:var(--muted)">${suppressedInline}</div></div>
    <div class="stat"><div class="label">Files Scanned</div><div class="val">${filesScanned}</div></div>
    <div class="stat"><div class="label">Rules Run</div><div class="val">${rulesExecuted}</div></div>
  </section>

  <section class="controls">
    <input id="search" type="search" placeholder="Search file, rule ID, CWE, message..." />
    <select id="category"><option value="">All Categories</option></select>
    <button class="pill-btn active" data-sev="all">All</button>
    <button class="pill-btn" data-sev="critical">Critical</button>
    <button class="pill-btn" data-sev="high">High</button>
    <button class="pill-btn" data-sev="medium">Medium</button>
    <button class="pill-btn" data-sev="low">Low</button>
  </section>

  <main id="list"></main>
  <section id="audit"></section>
  <footer>Generated by Sinkhound v${escapeHtml(report.version)} — Zero-Dependency Source Code Vulnerability Scanner</footer>
</div>

<script id="report-data" type="application/json">${safeJson}</script>
<script>
  const report = JSON.parse(document.getElementById('report-data').textContent);
  const listEl = document.getElementById('list');
  const searchEl = document.getElementById('search');
  const catEl = document.getElementById('category');
  const buttons = Array.from(document.querySelectorAll('.pill-btn'));
  let activeSev = 'all';

  const categories = Array.from(new Set(report.findings.map((f) => f.category))).sort();
  for (const cat of categories) {
    const opt = document.createElement('option');
    opt.value = cat;
    opt.textContent = cat;
    catEl.appendChild(opt);
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = String(text);
    return el;
  }

  function render() {
    const q = searchEl.value.trim().toLowerCase();
    const cat = catEl.value;
    const filtered = report.findings.filter((f) => {
      if (activeSev !== 'all' && f.severity !== activeSev) return false;
      if (cat && f.category !== cat) return false;
      if (q) {
        const hay = [f.ruleId, f.title, f.file, f.message, f.cwe, f.owasp, f.category].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    listEl.replaceChildren();
    if (filtered.length === 0) {
      listEl.appendChild(makeEl('div', 'empty', 'No matching findings. Great job!'));
      return;
    }

    const frag = document.createDocumentFragment();
    for (const f of filtered) {
      const card = makeEl('article', 'card');
      const top = makeEl('div', 'card-top');
      top.appendChild(makeEl('span', 'badge badge-' + f.severity, f.severity));
      top.appendChild(makeEl('strong', '', f.title));
      top.appendChild(makeEl('span', 'tag', f.ruleId));
      top.appendChild(makeEl('span', 'tag', f.cwe));
      top.appendChild(makeEl('span', 'tag', f.owasp));
      if (f.crossFile) {
        top.appendChild(makeEl('span', 'crossfile-badge', 'Cross-file'));
      }
      if (f.tainted && f.taintSource) {
        top.appendChild(makeEl('span', 'taint-badge', 'Taint: ' + f.taintSource));
      } else if (f.sanitized && f.sanitizer) {
        top.appendChild(makeEl('span', 'sanitized-badge', 'Sanitized: ' + f.sanitizer));
      }
      card.appendChild(top);
      card.appendChild(makeEl('div', 'loc', f.file + ':' + f.line + ':' + f.column));

      const pre = makeEl('pre');
      pre.appendChild(makeEl('code', '', f.snippet));
      card.appendChild(pre);

      if (Array.isArray(f.taintChain) && f.taintChain.length > 1) {
        card.appendChild(makeEl('p', 'desc', 'Provenance: ' + f.taintChain.join(' → ')));
      }
      card.appendChild(makeEl('p', 'desc', f.message));
      const fixP = makeEl('p', 'fix');
      fixP.appendChild(makeEl('strong', '', 'Fix: '));
      fixP.appendChild(document.createTextNode(String(f.remediation ?? '')));
      card.appendChild(fixP);
      frag.appendChild(card);
    }
    listEl.appendChild(frag);
  }

  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      buttons.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeSev = btn.dataset.sev;
      render();
    });
  });
  searchEl.addEventListener('input', render);
  catEl.addEventListener('change', render);
  render();

  const auditEl = document.getElementById('audit');
  const suppressedDetails = (report.stats && report.stats.suppressedDetails) || [];
  if (suppressedDetails.length > 0) {
    const details = document.createElement('details');
    details.className = 'audit';
    details.appendChild(makeEl('summary', '', 'Suppressed Findings Audit (' + suppressedDetails.length + ')'));
    const ul = document.createElement('ul');
    for (const s of suppressedDetails) {
      ul.appendChild(makeEl('li', '', s.ruleId + ' — ' + s.file + ':' + s.line + ' (' + s.reason + ')'));
    }
    details.appendChild(ul);
    auditEl.appendChild(details);
  }
</script>
</body>
</html>
`;
}
