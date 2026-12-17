/* ==========================================================================
   Maltriage | Forensic Analysis Workbench — Frontend Logic
   ========================================================================== */

const API = '';

const PAGE_LABELS = {
  overview: 'Overview',
  upload: 'Evidence Intake',
  analysis: 'Static Analysis',
  imports: 'Imports & Crypto',
  strings: 'Strings & Deobfuscation',
  iocs: 'IOC Explorer',
  yara: 'YARA Engine',
  sandbox: 'Sandbox Correlation',
  history: 'Case History',
  reports: 'Investigation Dossier',
};

// ── Theme Management (Obsidian Gold / Ivory Edition) ────────────────────────
function getActiveTheme() {
  return document.documentElement.getAttribute('data-theme') || 'obsidian';
}

function applyTheme(theme) {
  const resolved = theme === 'ivory' ? 'ivory' : 'obsidian';
  document.documentElement.setAttribute('data-theme', resolved);
  try { localStorage.setItem('maltriage_theme', resolved); } catch {}
  const lbl = document.getElementById('themeToggleLabel');
  if (lbl) lbl.textContent = resolved === 'ivory' ? 'Obsidian Edition' : 'Ivory Edition';
}

function initTheme() {
  let saved = 'obsidian';
  try { saved = localStorage.getItem('maltriage_theme') || 'obsidian'; } catch {}
  applyTheme(saved);
  document.getElementById('themeToggleBtn')?.addEventListener('click', () => {
    const next = getActiveTheme() === 'ivory' ? 'obsidian' : 'ivory';
    applyTheme(next);
    if (currentJob?.result) renderActiveJob();
  });
}

function themeColors() {
  const cs = getComputedStyle(document.documentElement);
  const get = (v, fb) => cs.getPropertyValue(v).trim() || fb;
  return {
    text: get('--text', '#f1ece2'),
    text2: get('--text-2', '#b8b0a2'),
    muted: get('--muted', '#797267'),
    gold: get('--gold', '#c9a55c'),
    goldHi: get('--gold-hi', '#e2c484'),
    grid: get('--chart-grid', 'rgba(201, 165, 92, 0.18)'),
    ring: get('--chart-ring', '#191d27'),
    fill: get('--chart-fill', 'rgba(201, 165, 92, 0.22)'),
    stroke: get('--chart-stroke', '#e2c484'),
    red: get('--red', '#e25e6c'),
    amber: get('--amber', '#e4ab58'),
    green: get('--green', '#4bb784'),
    blue: get('--blue', '#6d9ef2'),
    purple: get('--purple', '#b092eb'),
  };
}

// ── State ───────────────────────────────────────────────────────────────────
let currentJobId = null;
let currentJob = null;
let selectedSampleIdx = 0;
let pollTimer = null;
let selectedFiles = [];
let selectedSandboxFile = null;
let yaraCatalogData = null;
let historyCache = [];
let currentStringsCat = 'all';
let currentIocScope = 'sample';
let currentIocDefang = true;

// ── Navigation ──────────────────────────────────────────────────────────────
function go(pageId) {
  document.querySelectorAll('.page').forEach(p => p.classList.toggle('active', p.id === pageId));
  document.querySelectorAll('#mainNav button, .nav button').forEach(b =>
    b.classList.toggle('active', b.dataset.page === pageId)
  );
  document.getElementById('sidebar')?.classList.remove('mobile-open');
  document.getElementById('crumbPage').textContent = PAGE_LABELS[pageId] || pageId;
  if (pageId === 'overview') loadDashboard();
  if (pageId === 'upload') loadSampleCorpus();
  if (pageId === 'yara') loadYaraCatalog();
  if (pageId === 'history') loadHistoryPage();
  window.scrollTo(0, 0);
}

document.querySelectorAll('.nav button[data-page]').forEach(btn =>
  btn.addEventListener('click', () => go(btn.dataset.page))
);
document.getElementById('sidebarNewBtn').addEventListener('click', () => go('upload'));
document.getElementById('mobileMenuBtn')?.addEventListener('click', () => {
  document.getElementById('sidebar')?.classList.toggle('mobile-open');
});

// Segmented sub-tabs inside Static Analysis
document.querySelectorAll('.seg-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.seg-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.subtab-panel').forEach(p => p.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById(tab.dataset.subtab).classList.add('active');
  });
});

// ── Health & Dashboard ──────────────────────────────────────────────────────
async function loadHealth() {
  try {
    const r = await fetch(`${API}/api/health`);
    const h = await r.json();
    document.getElementById('sidebarEngineInfo').textContent =
      `${h.yara_engine || 'yara'} · ${h.capstone_available ? 'Capstone' : 'Static'} · SQLite`;
    document.getElementById('statYara').textContent = h.yara_rules_total ?? 0;
    document.getElementById('statYaraNote').textContent = `${h.yara_files_total ?? 0} rule files loaded`;
  } catch {}
}

async function loadDashboard() {
  try {
    const r = await fetch(`${API}/api/dashboard`);
    const data = await r.json();
    const m = data.metrics || {};
    document.getElementById('statFiles').textContent = m.files_processed ?? 0;
    document.getElementById('statCasesNote').textContent = `Across ${m.total_cases ?? 0} investigation case(s)`;
    document.getElementById('statFlagged').textContent = m.requires_review ?? 0;
    document.getElementById('statIocs').textContent = m.total_iocs_extracted ?? 0;

    const recent = data.recent_jobs || [];
    const tableWrap = document.getElementById('overviewRecentTable');
    if (!recent.length) {
      tableWrap.innerHTML = '<div class="empty-note">No cases recorded yet. Submit an artifact or run the verification corpus.</div>';
    } else {
      tableWrap.innerHTML = `<table>
        <thead><tr><th>Evidence Item</th><th>Case</th><th>Verdict</th><th>Score</th><th>IOCs</th><th>Submitted</th></tr></thead>
        <tbody>${recent.slice(0, 8).map(j => {
          const sc = j.risk_score;
          const scColor = sc !== null && sc !== undefined ? sevHexColor(j.risk_level || j.verdict) : 'var(--muted)';
          const scHtml = sc !== null && sc !== undefined
            ? `<span class="mono" style="color:${scColor}"><strong>${sc}</strong><span style="color:var(--muted)">/100</span></span><span class="risk-bar-track"><span class="risk-bar-fill" style="width:${sc}%;background:${scColor}"></span></span>`
            : '—';
          return `
          <tr class="clickable" onclick="openJob('${esc(j.job_id)}')">
            <td>
              <div class="file-name">${esc(j.file_name)}</div>
              <div class="subtext mono">${j.primary_sha256 ? esc(j.primary_sha256.slice(0, 14)) + '…' : `${j.file_count} item(s)`}</div>
            </td>
            <td class="mono td-nowrap">${esc(j.case_ref || j.job_id.slice(0, 8))}</td>
            <td class="td-nowrap">${verdictPill(j.verdict || j.status)}</td>
            <td class="td-nowrap">${scHtml}</td>
            <td class="mono td-nowrap">${j.unique_iocs ?? '—'}</td>
            <td class="mono td-nowrap">${esc(formatTime(j.submitted_at).slice(0, 16))}</td>
          </tr>`;
        }).join('')}
        </tbody></table>`;
    }

    const events = data.events || [];
    const actBox = document.getElementById('overviewActivityList');
    if (!events.length) {
      actBox.innerHTML = '<div class="empty-note">No pipeline events recorded yet.</div>';
    } else {
      actBox.innerHTML = events.slice(0, 8).map(ev => `
        <div class="activity">
          <div class="activity-dot"></div>
          <div>
            <div class="activity-title">${esc(ev.title)}</div>
            <div class="activity-desc">${esc(ev.detail)}</div>
          </div>
          <div class="activity-time">${esc(formatTime(ev.created_at))}</div>
        </div>`).join('');
    }
  } catch {}
}

// ── File Intake & Dropzone ──────────────────────────────────────────────────
const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const sandboxFileInput = document.getElementById('sandboxFileInput');
const analyzeBtn = document.getElementById('analyzeBtn');

dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', e => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  if (e.dataTransfer.files.length) addFiles(e.dataTransfer.files);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files.length) addFiles(fileInput.files);
  fileInput.value = '';
});

function addFiles(list) {
  for (const f of list) {
    if (!selectedFiles.some(x => x.name === f.name && x.size === f.size)) {
      selectedFiles.push(f);
    }
  }
  renderSelectedFiles();
}

function removeSelectedFile(idx) {
  selectedFiles.splice(idx, 1);
  renderSelectedFiles();
}

document.getElementById('clearFilesBtn').addEventListener('click', () => {
  selectedFiles = [];
  renderSelectedFiles();
});

function renderSelectedFiles() {
  const wrap = document.getElementById('selectedFilesWrap');
  if (!selectedFiles.length) {
    wrap.style.display = 'none';
    analyzeBtn.disabled = true;
    return;
  }
  wrap.style.display = 'block';
  document.getElementById('selectedFilesCount').textContent = `${selectedFiles.length} file(s) staged`;
  document.getElementById('selectedFilesList').innerHTML = selectedFiles.map((f, idx) => `
    <span class="file-chip">
      <strong class="mono">${esc(f.name)}</strong>
      <span class="muted-text">${humanSize(f.size)}</span>
      <button type="button" onclick="removeSelectedFile(${idx})">x</button>
    </span>`).join('');
  analyzeBtn.disabled = false;
}

sandboxFileInput.addEventListener('change', () => {
  const f = sandboxFileInput.files[0];
  if (f) {
    selectedSandboxFile = f;
    const el = document.getElementById('selectedSandboxFile');
    el.textContent = `${f.name} (${humanSize(f.size)})`;
    el.style.display = 'inline';
    document.getElementById('clearSandboxBtn').style.display = 'inline';
  }
});

document.getElementById('clearSandboxBtn').addEventListener('click', () => {
  selectedSandboxFile = null;
  sandboxFileInput.value = '';
  document.getElementById('selectedSandboxFile').style.display = 'none';
  document.getElementById('clearSandboxBtn').style.display = 'none';
});

analyzeBtn.addEventListener('click', () => {
  if (!selectedFiles.length) return;
  const form = new FormData();
  for (const f of selectedFiles) form.append('files', f);
  if (selectedSandboxFile) form.append('sandbox_file', selectedSandboxFile);
  form.append('enable_yara', document.getElementById('enableYara').checked);
  form.append('include_legacy_rules', document.getElementById('ruleProfile').value === 'all');
  form.append('enable_xor_scan', document.getElementById('enableXorScan').checked);
  form.append('include_benign_infra', document.getElementById('includeBenignInfra').checked);
  form.append('auto_match_sandbox', document.getElementById('autoMatchSandbox').checked);
  form.append('min_string_length', parseInt(document.getElementById('minStringLen').value, 10) || 4);
  const caseRef = document.getElementById('caseRefInput').value.trim();
  if (caseRef) form.append('case_ref', caseRef);
  form.append('evidence_source', document.getElementById('evidenceSourceInput').value);
  form.append('analyst_notes', document.getElementById('analystNotesInput').value.trim());

  submitAnalysis(() => fetch(`${API}/api/analyze`, { method: 'POST', body: form }));
});

document.getElementById('overviewCorpusBtn').addEventListener('click', () => runCorpusSamples([]));
document.getElementById('runCorpusIntakeBtn').addEventListener('click', () => runCorpusSamples([]));

async function runCorpusSamples(sampleNames) {
  const payload = {
    sample_names: sampleNames,
    auto_match_sandbox: document.getElementById('autoMatchSandbox')?.checked ?? true,
    enable_yara: document.getElementById('enableYara')?.checked ?? true,
    include_legacy_rules: document.getElementById('ruleProfile')?.value === 'all',
    enable_xor_scan: document.getElementById('enableXorScan')?.checked ?? true,
    include_benign_infra: document.getElementById('includeBenignInfra')?.checked ?? false,
    min_string_length: parseInt(document.getElementById('minStringLen')?.value || '4', 10) || 4,
  };
  submitAnalysis(() =>
    fetch(`${API}/api/analyze/samples`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
  );
}

async function submitAnalysis(fetchFn) {
  setProgress(true, 10, 'Submitting artifacts to static pipeline...');
  analyzeBtn.disabled = true;
  try {
    const r = await fetchFn();
    if (!r.ok) {
      const err = await r.json();
      throw new Error(err.detail || 'Submission failed');
    }
    const data = await r.json();
    currentJobId = data.job_id;
    setProgress(true, 22, `Queued (${data.case_ref || data.job_id.slice(0, 8)})`);
    pollJob();
  } catch (err) {
    setProgress(false);
    showToast(`Submission failed: ${err.message}`);
    analyzeBtn.disabled = !selectedFiles.length;
  }
}

function pollJob() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    try {
      const r = await fetch(`${API}/api/jobs/${currentJobId}`);
      const job = await r.json();
      if (job.status === 'queued') {
        setProgress(true, 20, 'Queued — waiting for worker...');
      } else if (job.status === 'running') {
        const pct = job.progress?.includes('building IoC') ? 85 : 55;
        setProgress(true, pct, `Running: ${job.progress || 'inspecting'}`);
      } else if (job.status === 'completed') {
        clearInterval(pollTimer);
        setProgress(false);
        analyzeBtn.disabled = !selectedFiles.length;
        currentJob = job;
        selectedSampleIdx = 0;
        currentIocScope = (job.result?.samples?.length > 1) ? 'manifest' : 'sample';
        renderActiveJob();
        loadDashboard();
        go('analysis');
      } else if (job.status === 'failed') {
        clearInterval(pollTimer);
        setProgress(false);
        analyzeBtn.disabled = !selectedFiles.length;
        showToast(`Analysis error: ${job.error}`);
      }
    } catch (err) {
      clearInterval(pollTimer);
      setProgress(false);
      showToast(`Polling error: ${err.message}`);
    }
  }, 700);
}

function setProgress(visible, pct = 0, label = '') {
  const strip = document.getElementById('progressStrip');
  strip.style.display = visible ? 'block' : 'none';
  if (visible) {
    document.getElementById('progressFill').style.width = `${pct}%`;
    document.getElementById('progressPct').textContent = `${pct}%`;
    document.getElementById('progressLabel').textContent = label;
  }
}

async function openJob(jobId) {
  const r = await fetch(`${API}/api/jobs/${jobId}`);
  if (!r.ok) {
    showToast('Unable to load case record');
    return;
  }
  const job = await r.json();
  if (job.status !== 'completed' || !job.result) {
    showToast(`Case status: ${job.status}`);
    return;
  }
  currentJobId = jobId;
  currentJob = job;
  selectedSampleIdx = 0;
  currentIocScope = (job.result?.samples?.length > 1) ? 'manifest' : 'sample';
  renderActiveJob();
  go('analysis');
}

// ── Render Active Job Across All Views ──────────────────────────────────────
function renderActiveJob() {
  if (!currentJob || !currentJob.result) return;
  const r = currentJob.result;
  const samples = r.samples || [r];
  if (selectedSampleIdx >= samples.length) selectedSampleIdx = 0;
  const sample = samples[selectedSampleIdx];
  const manifest = r.ioc_manifest;

  document.getElementById('analysisEmpty').style.display = 'none';
  document.getElementById('analysisBody').style.display = 'block';

  const fname = sample.file_info?.name || currentJob.file_name;
  document.getElementById('crumbSampleWrap').style.display = 'inline';
  document.getElementById('crumbSample').textContent = fname;
  document.getElementById('topExportBtn').style.display = 'inline-block';
  document.getElementById('topExportBtn').onclick = () => go('reports');

  renderBatchMatrix(samples, r.batch_summary);
  renderAnalysisHeader(sample, samples.length);
  renderStaticOverview(sample);
  renderHeadersAndSections(sample);
  renderDisassemblyAndHex(sample);
  renderNonBinary(sample);
  renderHashesAndClustering(sample, r.batch_clusters);

  renderImportsAndCrypto(sample);
  renderStringsPage(sample);
  renderIOCExplorer(sample, manifest, samples.length, r.batch_clusters);
  renderYaraSampleHits(sample.yara);
  renderSandboxPage(sample.sandbox_correlation);
  renderReportPaper(currentJob, sample, manifest);
}

function renderBatchMatrix(samples, batchSummary) {
  const panel = document.getElementById('batchMatrixPanel');
  if (!samples || samples.length <= 1) {
    panel.style.display = 'none';
    return;
  }
  panel.style.display = 'block';
  const bs = batchSummary || {};
  document.getElementById('batchSummaryPills').innerHTML = `
    <span class="pill gray">${bs.total_samples || samples.length} Samples</span>
    <span class="pill red">${bs.malicious_count || 0} Malicious</span>
    <span class="pill amber">${bs.suspicious_count || 0} Suspicious</span>
    <span class="pill green">${bs.clean_count || 0} Clean</span>
    <span class="pill purple">${bs.total_unique_iocs || 0} Unique IOCs</span>`;

  document.getElementById('batchMatrixTable').innerHTML = `
    <thead><tr><th>Sample</th><th>Format</th><th>Size</th><th>Entropy</th><th>YARA</th><th>Caps</th><th>IOCs</th><th>Sandbox</th><th>Score</th><th>Verdict</th></tr></thead>
    <tbody>${samples.map((s, idx) => {
      const fi = s.file_info || {};
      const sb = s.sandbox_correlation;
      const sbTxt = sb ? `${Math.round((sb.metrics?.ioc_confirmation_rate || 0) * 100)}% conf` : '—';
      return `<tr class="clickable ${idx === selectedSampleIdx ? 'selected-row' : ''}" onclick="selectBatchSample(${idx})">
        <td class="file-name">${esc(fi.name || 'sample')}</td>
        <td class="mono">${esc(fi.magic_type || '—')}</td>
        <td class="mono">${esc(fi.size_human || '—')}</td>
        <td class="mono">${(fi.overall_entropy || 0).toFixed(2)}</td>
        <td class="mono">${s.yara?.matches_count || 0}</td>
        <td class="mono">${s.header_inspection?.capabilities?.length || 0}</td>
        <td class="mono">${s.iocs?.length || 0}</td>
        <td class="mono">${esc(sbTxt)}</td>
        <td class="mono"><strong>${s.risk_score ?? 0}/100</strong></td>
        <td>${verdictPill(s.verdict || s.risk_level)}</td>
      </tr>`;
    }).join('')}</tbody>`;
}

function selectBatchSample(idx) {
  selectedSampleIdx = idx;
  renderActiveJob();
}

function renderRiskGauge(score, sev) {
  const host = document.getElementById('analysisGaugeSvg');
  if (!host) return;
  const tc = themeColors();
  const clamped = Math.max(0, Math.min(100, Number(score || 0)));
  const r = 19;
  const circ = 2 * Math.PI * r;
  const fill = (clamped / 100) * circ;
  const col = sevHexColor(sev);
  const ticks = Array.from({ length: 12 }, (_, idx) => {
    const a = (idx * 30 - 90) * (Math.PI / 180);
    const x1 = (26 + 22.5 * Math.cos(a)).toFixed(1);
    const y1 = (26 + 22.5 * Math.sin(a)).toFixed(1);
    const x2 = (26 + 24.5 * Math.cos(a)).toFixed(1);
    const y2 = (26 + 24.5 * Math.sin(a)).toFixed(1);
    return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${tc.grid}" stroke-width="1"/>`;
  }).join('');
  host.innerHTML = `
    <svg width="52" height="52" viewBox="0 0 52 52" aria-label="Risk gauge ${clamped}">
      ${ticks}
      <circle cx="26" cy="26" r="${r}" fill="none" stroke="${tc.ring}" stroke-width="4.5"/>
      <circle cx="26" cy="26" r="${r}" fill="none" stroke="${col}" stroke-width="4.5" stroke-linecap="round"
              stroke-dasharray="${fill.toFixed(2)} ${circ.toFixed(2)}" transform="rotate(-90 26 26)"/>
      <text x="26" y="30" text-anchor="middle" fill="${tc.text}" font-size="12" font-weight="700" font-family="var(--font-mono)">${clamped}</text>
    </svg>`;
}

function renderAnalysisHeader(sample, totalCount) {
  const fi = sample.file_info || {};
  const sev = (sample.risk_level || 'CLEAN').toUpperCase();
  const verdict = (sample.verdict || 'CLEAN').toUpperCase();
  const score = sample.risk_score ?? 0;

  document.getElementById('analysisCaseEyebrow').textContent =
    `${currentJob.case_ref || currentJob.job_id.slice(0, 8)} · ${totalCount > 1 ? `SPECIMEN ${selectedSampleIdx + 1} OF ${totalCount}` : 'SINGLE SPECIMEN'}`;
  document.getElementById('analysisSampleName').textContent = fi.name || 'artifact';

  const sevPill = document.getElementById('analysisSeverityPill');
  if (sev === verdict) {
    sevPill.style.display = 'none';
  } else {
    sevPill.style.display = 'inline-flex';
    sevPill.className = `pill ${sevClass(sev)}`;
    sevPill.textContent = `RISK · ${sev}`;
  }

  const vPill = document.getElementById('analysisVerdictPill');
  vPill.className = `pill ${verdictClass(verdict)}`;
  vPill.innerHTML = `<i class="dot"></i>${esc(verdict)}`;

  renderRiskGauge(score, sev);
  document.getElementById('analysisScoreNum').textContent = `${score} / 100`;
  document.getElementById('analysisScoreNum').style.color = sevHexColor(sev);

  const metaItems = [
    `Format: <strong class="mono">${esc(fi.magic_type || '—')}</strong>`,
    `Size: <strong class="mono">${esc(fi.size_human || '—')}</strong>`,
    `Entropy: <strong class="mono">${(fi.overall_entropy ?? 0).toFixed(2)}</strong> (peak ${(fi.max_window_entropy ?? 0).toFixed(2)})`,
    `YARA: <strong class="mono">${sample.yara?.matches_count ?? 0}</strong>`,
    `IOCs: <strong class="mono">${sample.iocs?.length ?? 0}</strong>`,
  ];
  document.getElementById('analysisMetaRow').innerHTML = metaItems.map(x => `<span>${x}</span>`).join('');
  document.getElementById('analysisExportJsonBtn').onclick = () =>
    (window.location.href = `${API}/api/jobs/${currentJobId}/export/json`);
}

// ── Static Overview (2x2 Dashboard Grid) ────────────────────────────────────
function renderStaticOverview(sample) {
  const fi = sample.file_info || {};
  const h = sample.hashes || {};
  const cc = sample.crypto_and_compilers || {};
  const fps = (cc.compiler_packer_fingerprints || []).map(f => f.name).join(', ') || 'None detected';
  document.getElementById('metaFormatTag').textContent = fi.magic_type || '—';

  document.getElementById('saMetadataBox').innerHTML = `
    <div class="kv"><label>Classification</label><span>${esc(fi.magic_description || '—')}</span></div>
    <div class="kv"><label>MIME / Extension</label><span class="mono">${esc(fi.mime_type || '—')} (${esc(fi.extension || 'none')})</span></div>
    <div class="kv"><label>Compiler / Packer</label><span>${esc(fps)}</span></div>
    <div class="kv"><label>SHA-256</label><span class="mono">${esc(h.sha256 || '—')}</span></div>
    ${h.imphash ? `<div class="kv"><label>PE Imphash</label><span class="mono">${esc(h.imphash)}</span></div>` : ''}
    ${h.rich_header_sha256 ? `<div class="kv"><label>Rich Header SHA-256</label><span class="mono">${esc(h.rich_header_sha256)}</span></div>` : ''}
    <div class="kv"><label>MITRE ATT&amp;CK</label><span>${(sample.mitre_attack || []).length ? sample.mitre_attack.map(t => `<span class="mitre-tag">${esc(t)}</span>`).join(' ') : 'None mapped'}</span></div>`;

  renderRadarChart(sample.attack_surface_vectors || {});
  renderRiskBreakdown(sample.risk_assessment || {});
  renderEntropyAndEntities(sample);
}

function renderRadarChart(vectors) {
  const tc = themeColors();
  const axes = [
    { key: 'execution_injection', label: 'Execution' },
    { key: 'persistence', label: 'Persistence' },
    { key: 'evasion_packing', label: 'Evasion' },
    { key: 'credential_spyware', label: 'Credential' },
    { key: 'network_c2', label: 'Network C2' },
    { key: 'impact_sabotage', label: 'Impact' },
  ];
  const cx = 148, cy = 118, r = 74;
  const ringSteps = [0.25, 0.5, 0.75, 1.0];

  const ptAt = (idx, frac) => {
    const angle = (-Math.PI / 2) + (idx * 2 * Math.PI / axes.length);
    return [cx + r * frac * Math.cos(angle), cy + r * frac * Math.sin(angle)];
  };

  const ringsSvg = ringSteps.map((f, idx) => {
    const pts = axes.map((_, i) => ptAt(i, f).map(n => n.toFixed(1)).join(',')).join(' ');
    const op = idx === 3 ? 0.9 : 0.55;
    return `<polygon points="${pts}" fill="none" stroke="${tc.grid}" stroke-opacity="${op}" stroke-width="1"/>`;
  }).join('');

  const spokesSvg = axes.map((ax, i) => {
    const [x, y] = ptAt(i, 1.0);
    const [lx, ly] = ptAt(i, 1.25);
    const anchor = lx < cx - 10 ? 'end' : (lx > cx + 10 ? 'start' : 'middle');
    return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${tc.grid}" stroke-opacity="0.7" stroke-width="1"/>
            <text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" text-anchor="${anchor}" fill="${tc.text2}" font-size="10.5" font-weight="500">${ax.label}</text>`;
  }).join('');

  const dataPts = axes.map((ax, i) => {
    const val = Math.max(8, Number(vectors[ax.key] || 0)) / 100;
    return ptAt(i, val).map(n => n.toFixed(1)).join(',');
  }).join(' ');

  const dotsSvg = axes.map((ax, i) => {
    const val = Math.max(8, Number(vectors[ax.key] || 0)) / 100;
    const [dx, dy] = ptAt(i, val);
    return `<circle cx="${dx.toFixed(1)}" cy="${dy.toFixed(1)}" r="3.4" fill="${tc.stroke}" stroke="${tc.ring}" stroke-width="1.2"/>`;
  }).join('');

  document.getElementById('saRadarBox').innerHTML = `
    <svg width="296" height="236" viewBox="0 0 296 236">
      <defs>
        <radialGradient id="radarGoldFill" cx="50%" cy="50%" r="60%">
          <stop offset="0%" stop-color="${tc.stroke}" stop-opacity="0.34"/>
          <stop offset="100%" stop-color="${tc.gold}" stop-opacity="0.12"/>
        </radialGradient>
      </defs>
      ${ringsSvg}
      ${spokesSvg}
      <polygon points="${dataPts}" fill="url(#radarGoldFill)" stroke="${tc.stroke}" stroke-width="1.9" stroke-linejoin="round"/>
      ${dotsSvg}
    </svg>
    <div class="radar-legend">
      ${axes.map(ax => `<span>${ax.label}: <strong class="mono">${vectors[ax.key] ?? 0}</strong></span>`).join('')}
    </div>`;
}

function renderRiskBreakdown(ra) {
  const tc = themeColors();
  const factors = ra.factors || [];
  document.getElementById('saFactorCount').textContent = `${factors.length} factor(s)`;

  if (!factors.length) {
    document.getElementById('saRiskBox').innerHTML = '<div class="empty-note">Zero risk factors triggered — artifact scored 0/100.</div>';
    return;
  }

  const buckets = {};
  const colors = {
    yara_detection: tc.red,
    header_anomaly: tc.goldHi,
    import_capability: tc.amber,
    obfuscation: tc.purple,
    ioc_indicators: tc.blue,
    sandbox_validation: tc.green,
    sandbox_evasion: tc.red,
    entropy: tc.gold,
  };
  for (const f of factors) {
    if (f.points > 0) buckets[f.category] = (buckets[f.category] || 0) + f.points;
  }
  const totalPos = Object.values(buckets).reduce((a, b) => a + b, 0) || 1;
  const circ = 2 * Math.PI * 39;
  let offset = 0;
  const segs = Object.entries(buckets).map(([cat, pts]) => {
    const len = (pts / totalPos) * circ;
    const seg = `<circle cx="56" cy="56" r="39" fill="none" stroke="${colors[cat] || tc.muted}" stroke-width="11"
                  stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"
                  transform="rotate(-90 56 56)"/>`;
    offset += len;
    return seg;
  }).join('');

  document.getElementById('saRiskBox').innerHTML = `
    <div class="donut-row">
      <svg width="112" height="112" viewBox="0 0 112 112">
        <circle cx="56" cy="56" r="39" fill="none" stroke="${tc.ring}" stroke-width="11"/>
        <circle cx="56" cy="56" r="46" fill="none" stroke="${tc.grid}" stroke-width="0.8"/>
        ${segs}
        <text x="56" y="62" text-anchor="middle" fill="${tc.text}" font-size="24" font-weight="600" font-family="var(--font-serif)">${ra.score ?? 0}</text>
      </svg>
      <div class="donut-legend">
        ${Object.entries(buckets).map(([cat, pts]) => `
          <div class="donut-legend-item">
            <span><i class="swatch" style="background:${colors[cat] || tc.muted}"></i>${esc(cat.replace(/_/g, ' '))}</span>
            <strong class="mono">+${pts}</strong>
          </div>`).join('')}
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Factor</th><th>Points</th><th>Evidence</th></tr></thead>
        <tbody>${factors.map(f => `
          <tr>
            <td>${esc(f.description)}</td>
            <td class="mono td-nowrap" style="color:${f.points >= 0 ? 'var(--amber)' : 'var(--green)'}"><strong>${f.points >= 0 ? '+' : ''}${f.points}</strong></td>
            <td class="mono td-wrap">${esc(f.evidence)}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;
}

function renderEntropyAndEntities(sample) {
  const tc = themeColors();
  const prof = sample.entropy_profile || [];
  const fi = sample.file_info || {};
  document.getElementById('saEntropyTag').textContent =
    `Overall ${(fi.overall_entropy ?? 0).toFixed(2)} · Peak ${(fi.max_window_entropy ?? 0).toFixed(2)}`;

  let chartHtml = '<div class="empty-note">Insufficient bytes for entropy curve</div>';
  if (prof.length >= 2) {
    const w = 440, h = 118, pad = 12;
    const pts = prof.map((p, i) => {
      const x = pad + (i / (prof.length - 1)) * (w - pad * 2);
      const y = (h - pad) - (Math.min(8, p.entropy) / 8) * (h - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    const guides = [2, 4, 6].map(v => {
      const gy = ((h - pad) - (v / 8) * (h - pad * 2)).toFixed(1);
      return `<line x1="${pad}" y1="${gy}" x2="${w - pad}" y2="${gy}" stroke="${tc.grid}" stroke-opacity="0.45" stroke-width="0.8"/>`;
    }).join('');
    const threshY = (h - pad) - (7.0 / 8) * (h - pad * 2);
    const polyArea = `${pad},${h - pad} ${pts.join(' ')} ${w - pad},${h - pad}`;
    chartHtml = `
      <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:118px;display:block;margin-bottom:12px">
        <defs>
          <linearGradient id="entropyGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${tc.stroke}" stop-opacity="0.34"/>
            <stop offset="100%" stop-color="${tc.stroke}" stop-opacity="0.02"/>
          </linearGradient>
        </defs>
        ${guides}
        <line x1="${pad}" y1="${threshY.toFixed(1)}" x2="${w - pad}" y2="${threshY.toFixed(1)}" stroke="${tc.red}" stroke-dasharray="4 3" stroke-width="1"/>
        <text x="${w - pad - 4}" y="${(threshY - 4).toFixed(1)}" text-anchor="end" fill="${tc.red}" font-size="9.5" font-weight="600">7.0 packed threshold</text>
        <polygon points="${polyArea}" fill="url(#entropyGrad)"/>
        <polyline points="${pts.join(' ')}" fill="none" stroke="${tc.stroke}" stroke-width="1.8" stroke-linejoin="round"/>
      </svg>`;
  }

  // Build top key findings / affected indicators table
  const items = [];
  for (const c of sample.header_inspection?.capabilities || []) {
    items.push({ kind: 'Capability', label: c.capability, sev: c.severity, score: c.severity === 'high' ? 85 : 55, detail: (c.matched_apis || []).slice(0, 3).join(', ') });
  }
  for (const ym of sample.yara?.matches || []) {
    const s = String(ym.meta?.severity || 'medium').toLowerCase();
    items.push({ kind: 'YARA', label: ym.rule, sev: s, score: s === 'critical' ? 95 : (s === 'high' ? 80 : 55), detail: ym.meta?.mitre_attack || ym.namespace });
  }
  for (const ioc of (sample.iocs || []).slice(0, 4)) {
    items.push({ kind: ioc.ioc_type, label: ioc.defanged, sev: ioc.severity, score: Math.round((ioc.confidence || 0.7) * 100), detail: ioc.validation_status });
  }

  const rowsHtml = items.slice(0, 6).map(it => {
    const color = sevHexColor(it.sev);
    return `<tr>
      <td class="mono">${esc(it.kind)}</td>
      <td class="file-name mono">${esc(String(it.label).slice(0, 34))}</td>
      <td style="white-space:nowrap"><span class="mono" style="color:${color}">${it.score}</span><span class="risk-bar-track"><span class="risk-bar-fill" style="width:${it.score}%;background:${color}"></span></span></td>
      <td class="mono">${esc(it.detail || '—')}</td>
    </tr>`;
  }).join('');

  document.getElementById('saEntropyAndEntitiesBox').innerHTML = `
    ${chartHtml}
    ${items.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Kind</th><th>Indicator / Rule</th><th>Signal</th><th>Context</th></tr></thead>
      <tbody>${rowsHtml}</tbody>
    </table></div>` : '<div class="empty-note">No elevated findings</div>'}`;
}

// ── Headers & Sections Subtab ───────────────────────────────────────────────
function renderHeadersAndSections(sample) {
  const el = document.getElementById('saHeadersContent');
  const pe = sample.pe;
  const elf = sample.elf;
  const hi = sample.header_inspection || {};

  if (!pe && !elf) {
    el.innerHTML = `<div class="panel"><div class="panel-body"><div class="empty-note">Artifact format (${esc(sample.file_info?.magic_type || 'non-binary')}) does not contain PE or ELF headers. Inspect the Document / Script / Archive sub-tab instead.</div></div></div>`;
    return;
  }

  if (pe && !pe.error) {
    const mits = pe.security_mitigations || {};
    const ind = pe.pe_indicators || {};
    const checks = [
      ['ASLR', mits.ASLR], ['High-Entropy VA', mits.HIGH_ENTROPY_VA], ['DEP / NX', mits.DEP_NX],
      ['Control Flow Guard', mits.GUARD_CF], ['Authenticode', pe.has_authenticode],
      ['No RWX Sections', (ind.executable_writable_sections || []).length === 0],
    ];
    el.innerHTML = `
      <div class="mitigation-grid">${checks.map(([lbl, ok]) => `
        <div class="mitigation-card"><span>${esc(lbl)}</span><span class="pill ${ok ? 'green' : 'red'}">${ok ? 'PASS' : 'FLAG'}</span></div>`).join('')}
      </div>
      <div class="grid two-col-eq" style="margin-bottom:14px">
        <div class="panel"><div class="panel-head"><span class="panel-title">PE Headers</span></div><div class="panel-body">${kvTable({
          Architecture: `${pe.architecture || '—'} (${pe.bitness || '?'}-bit ${pe.binary_subtype || ''})`,
          'Compile Timestamp': pe.file_header?.timestamp_human,
          Subsystem: pe.optional_header?.subsystem_name,
          'Entry Point': `${pe.optional_header?.entry_point} (${pe.optional_header?.entry_point_section || 'N/A'})`,
          'Image Base': pe.optional_header?.image_base,
          'TLS Callbacks': (pe.tls_callbacks || []).join(', ') || 'None',
          'PDB Debug Paths': (pe.debug_pdb_paths || []).join(', ') || 'None',
          Overlay: pe.overlay_size ? `${pe.overlay_size} B (entropy ${pe.overlay_entropy})` : '0 B',
        })}</div></div>
        <div class="panel"><div class="panel-head"><span class="panel-title">Structural Anomalies</span></div><div class="panel-body">
          ${(pe.anomalies || []).length ? pe.anomalies.map(a => `<div style="margin-bottom:6px"><span class="pill red">${esc(a)}</span></div>`).join('') : '<span class="pill green">No structural anomalies</span>'}
          ${Object.keys(pe.version_info || {}).length ? `<div style="margin-top:12px">${kvTable(pe.version_info)}</div>` : ''}
        </div></div>
      </div>
      <div class="panel"><div class="panel-head"><span class="panel-title">Sections (${pe.sections?.length || 0})</span></div><div class="table-wrap">
        <table><thead><tr><th>Name</th><th>VA</th><th>Virtual Size</th><th>Raw Size</th><th>Entropy</th><th>Perms</th><th>Anomalies</th><th>SHA-256</th></tr></thead>
        <tbody>${(pe.sections || []).map(s => `<tr>
          <td class="mono file-name">${esc(s.name)}</td>
          <td class="mono">${esc(s.virtual_address)}</td>
          <td class="mono">${s.virtual_size}</td>
          <td class="mono">${s.raw_size}</td>
          <td class="mono" style="color:${s.entropy >= 7 ? 'var(--red)' : 'var(--text)'}">${s.entropy}</td>
          <td class="mono">${esc(s.permissions)}</td>
          <td>${(s.anomalies || []).map(a => `<span class="pill red">${esc(a)}</span>`).join(' ') || '—'}</td>
          <td class="mono">${esc((s.sha256 || '').slice(0, 16))}...</td>
        </tr>`).join('')}</tbody></table>
      </div></div>`;
  } else if (elf && !elf.error) {
    const ind = elf.elf_indicators || {};
    const checks = [
      ['PIE', elf.is_pie], ['NX Stack', elf.security_mitigations?.NX_STACK],
      ['No RWX PT_LOAD', (ind.rwx_segments || []).length === 0], ['Not High-Entropy', !ind.packed_or_encrypted],
    ];
    el.innerHTML = `
      <div class="mitigation-grid">${checks.map(([lbl, ok]) => `
        <div class="mitigation-card"><span>${esc(lbl)}</span><span class="pill ${ok ? 'green' : 'red'}">${ok ? 'PASS' : 'FLAG'}</span></div>`).join('')}
      </div>
      <div class="grid two-col-eq" style="margin-bottom:14px">
        <div class="panel"><div class="panel-head"><span class="panel-title">ELF Header</span></div><div class="panel-body">${kvTable({
          Architecture: `${elf.architecture} (${elf.bitness}-bit ${elf.endianness})`,
          Subtype: elf.binary_subtype,
          'Entry Point': `${elf.elf_header?.entry_point} (${elf.elf_header?.entry_point_section || 'N/A'})`,
          'PT_INTERP': elf.interpreter || 'None / Static',
          'GNU Build ID': elf.build_id || 'N/A',
          'RPATH / RUNPATH': (elf.rpath_runpath || []).join(', ') || 'None',
        })}</div></div>
        <div class="panel"><div class="panel-head"><span class="panel-title">ELF Anomalies</span></div><div class="panel-body">
          ${(elf.anomalies || []).length ? elf.anomalies.map(a => `<div style="margin-bottom:6px"><span class="pill red">${esc(a)}</span></div>`).join('') : '<span class="pill green">No anomalies</span>'}
        </div></div>
      </div>
      <div class="panel" style="margin-bottom:14px"><div class="panel-head"><span class="panel-title">Sections (${elf.sections?.length || 0})</span></div><div class="table-wrap">
        <table><thead><tr><th>Name</th><th>Type</th><th>Address</th><th>Size</th><th>Perms</th><th>Entropy</th><th>Anomalies</th></tr></thead>
        <tbody>${(elf.sections || []).map(s => `<tr>
          <td class="mono file-name">${esc(s.name)}</td>
          <td class="mono">${esc(s.type)}</td>
          <td class="mono">${esc(s.address)}</td>
          <td class="mono">${s.size}</td>
          <td class="mono">${esc(s.permissions)}</td>
          <td class="mono">${s.entropy}</td>
          <td>${(s.anomalies || []).map(a => `<span class="pill red">${esc(a)}</span>`).join(' ') || '—'}</td>
        </tr>`).join('')}</tbody></table>
      </div></div>
      <div class="panel"><div class="panel-head"><span class="panel-title">Segments (${elf.segments?.length || 0})</span></div><div class="table-wrap">
        <table><thead><tr><th>Type</th><th>VAddr</th><th>File Size</th><th>Mem Size</th><th>Perms</th></tr></thead>
        <tbody>${(elf.segments || []).map(s => `<tr>
          <td class="mono">${esc(s.type)}</td>
          <td class="mono">${esc(s.virtual_address || s.vaddr)}</td>
          <td class="mono">${s.file_size ?? s.filesz}</td>
          <td class="mono">${s.memory_size ?? s.memsz}</td>
          <td class="mono">${esc(s.permissions)}</td>
        </tr>`).join('')}</tbody></table>
      </div></div>`;
  } else {
    const fb = (pe || elf)?.fallback_inspection || hi;
    el.innerHTML = `<div class="notice">Primary parser rejected malformed binary headers (${esc((pe || elf)?.error || '')}); pure-Python fallback extracted partial fields.</div>
      <div class="panel"><div class="panel-body">${kvTable(fb)}</div></div>`;
  }
}

// ── Capstone Disassembly & Hex Subtab ───────────────────────────────────────
function renderDisassemblyAndHex(sample) {
  const el = document.getElementById('saDisasmContent');
  const d = sample.disassembly || {};
  const hdrHex = sample.header_hex_dump || [];

  const disasmHtml = d.available ? `
    ${(d.notes || []).length ? `<div class="notice">${d.notes.map(n => esc(n)).join('<br>')}</div>` : ''}
    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head">
        <span class="panel-title">Entry-Point Disassembly (${esc(d.architecture || '')})</span>
        <span class="panel-meta mono">${esc(d.engine || '')} · VA ${esc(d.virtual_address || '')} (raw ${esc(d.raw_offset || '')})</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Address</th><th>Bytes</th><th>Mnemonic</th><th>Operands</th><th>Annotation</th></tr></thead>
          <tbody>${(d.instructions || []).map(ins => {
            const mLow = String(ins.mnemonic || '').toLowerCase();
            const isBranch = ['call', 'jmp', 'je', 'jne', 'jz', 'jnz', 'ret', 'retn', 'syscall', 'int'].includes(mLow);
            return `<tr>
              <td class="mono" style="color:var(--gold)">${esc(ins.address)}</td>
              <td class="mono" style="color:var(--muted)">${esc(ins.bytes)}</td>
              <td class="mono" style="color:${isBranch ? 'var(--gold-hi)' : 'var(--blue)'};font-weight:700">${esc(ins.mnemonic)}</td>
              <td class="mono">${esc(ins.op_str)}</td>
              <td>${ins.tag ? `<span class="pill amber">${esc(ins.tag)}</span>` : '—'}</td>
            </tr>`;
          }).join('')}</tbody>
        </table>
      </div>
    </div>` : `<div class="panel" style="margin-bottom:14px"><div class="panel-body"><div class="empty-note">${esc(d.reason || 'Disassembly not applicable for this file type')}</div></div></div>`;

  const renderDump = (rows, title) => rows.length ? `
    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head"><span class="panel-title">${esc(title)}</span></div>
      <div class="panel-body" style="overflow-x:auto">
        ${rows.map(r => `<div class="hex-row"><span class="hex-off">${esc(r.offset)}</span><span class="hex-bytes">${esc(r.hex)}</span><span class="hex-ascii">${esc(r.ascii)}</span></div>`).join('')}
      </div>
    </div>` : '';

  el.innerHTML = disasmHtml + renderDump(d.entry_hex_dump || [], 'Entry-Point Raw Hex Slice') + renderDump(hdrHex, 'File Header Hex Dump (0x0000 - 0x0100)');
}

// ── Document / Script / Archive Subtab ──────────────────────────────────────
function renderNonBinary(sample) {
  const el = document.getElementById('saNonBinaryContent');
  const nb = sample.non_binary_inspection;
  if (!nb) {
    el.innerHTML = '<div class="panel"><div class="panel-body"><div class="empty-note">Artifact is a binary executable or raw data; no archive, PDF, OLE2, or script metadata applies.</div></div></div>';
    return;
  }
  el.innerHTML = `<div class="panel">
    <div class="panel-head"><span class="panel-title">${esc(nb.artifact_kind || 'Artifact Inspection')}</span>
      <div>${(nb.anomalies || []).map(a => `<span class="pill amber">${esc(a)}</span>`).join(' ')}</div>
    </div>
    <div class="panel-body">
      ${nb.entries ? `<div class="table-wrap"><table><thead><tr><th>Archive Entry</th><th>Compressed</th><th>Uncompressed</th><th>Flags</th></tr></thead>
        <tbody>${nb.entries.map(e => `<tr><td class="mono">${esc(e.name)}</td><td class="mono">${e.compressed_size}</td><td class="mono">${e.uncompressed_size}</td><td>${(e.flags || []).map(f => `<span class="pill amber">${esc(f)}</span>`).join(' ') || '—'}</td></tr>`).join('')}</tbody>
      </table></div>` : kvTable(nb)}
    </div>
  </div>`;
}

// ── Hashes & Clustering Subtab ──────────────────────────────────────────────
function renderHashesAndClustering(sample, clusters) {
  const h = sample.hashes || {};
  const clusterHtml = (clusters && (clusters.shared_imphashes?.length || clusters.shared_iocs?.length)) ? `
    <div class="panel" style="margin-top:14px">
      <div class="panel-head"><span class="panel-title">Cross-Sample Family Clustering</span></div>
      <div class="panel-body">
        ${(clusters.shared_imphashes || []).map(g => `<div class="kv"><label>Shared Imphash</label><span class="mono">${esc(g.imphash)} -> ${esc(g.samples.join(', '))}</span></div>`).join('')}
        ${(clusters.shared_iocs || []).map(g => `<div class="kv"><label>Shared IOC</label><span class="mono">${esc(g.indicator)} -> ${esc(g.samples.join(', '))}</span></div>`).join('')}
      </div>
    </div>` : '';

  document.getElementById('saHashesContent').innerHTML = `
    <div class="panel">
      <div class="panel-head"><span class="panel-title">Cryptographic &amp; Structural Digests</span></div>
      <div class="panel-body">
        ${['md5', 'sha1', 'sha256', 'sha512', 'imphash', 'rich_header_sha256', 'ssdeep']
          .filter(k => h[k])
          .map(k => `<div class="kv"><label class="mono">${k.toUpperCase()}</label>
            <span style="display:flex;justify-content:space-between;gap:10px;align-items:center">
              <span class="mono">${esc(h[k])}</span>
              <button class="btn small" onclick="copyText('${esc(h[k])}', this)" type="button">Copy</button>
            </span></div>`).join('')}
      </div>
    </div>
    ${clusterHtml}`;
}

// ── Page 4: Imports & Crypto ────────────────────────────────────────────────
function renderImportsAndCrypto(sample) {
  const el = document.getElementById('importsContent');
  const cc = sample.crypto_and_compilers || {};
  const caps = sample.header_inspection?.capabilities || [];
  const pe = sample.pe;
  const elf = sample.elf;

  const cryptoHtml = `
    <div class="grid two-col-eq" style="margin-bottom:14px">
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Cryptographic Constants</span><span class="panel-meta">${(cc.crypto_constants || []).length} hit(s)</span></div>
        <div class="table-wrap">${(cc.crypto_constants || []).length ? `<table>
          <thead><tr><th>Algorithm / Table</th><th>Category</th><th>Offset</th><th>MITRE</th></tr></thead>
          <tbody>${cc.crypto_constants.map(c => `<tr><td class="file-name">${esc(c.algorithm)}</td><td>${esc(c.category)}</td><td class="mono">${esc(c.offset)}</td><td><span class="mitre-tag">${esc(c.mitre_attack)}</span></td></tr>`).join('')}</tbody>
        </table>` : '<div class="empty-note">No standard cryptographic S-boxes or IV tables matched</div>'}</div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Compiler / Runtime / Packer Fingerprints</span></div>
        <div class="table-wrap">${(cc.compiler_packer_fingerprints || []).length ? `<table>
          <thead><tr><th>Fingerprint</th><th>Type</th><th>Evidence</th></tr></thead>
          <tbody>${cc.compiler_packer_fingerprints.map(f => `<tr><td class="file-name">${esc(f.name)}</td><td><span class="pill blue">${esc(f.category)}</span></td><td class="mono">${esc(f.evidence)}</td></tr>`).join('')}</tbody>
        </table>` : '<div class="empty-note">No specific compiler or packer markers identified</div>'}</div>
      </div>
    </div>`;

  const capsHtml = `
    <div class="panel" style="margin-bottom:14px">
      <div class="panel-head"><span class="panel-title">Inferred Behavioral Capabilities</span><span class="panel-meta">${caps.length} matched</span></div>
      <div class="table-wrap">${caps.length ? `<table>
        <thead><tr><th>Capability</th><th>Severity</th><th>MITRE ATT&amp;CK</th><th>Matched APIs / Symbols</th><th>Description</th></tr></thead>
        <tbody>${caps.map(c => `<tr>
          <td class="mono file-name">${esc(c.capability)}</td>
          <td><span class="pill ${sevClass(c.severity)}">${esc(c.severity)}</span></td>
          <td>${(c.mitre_attack || []).map(t => `<span class="mitre-tag">${esc(t)}</span>`).join('')}</td>
          <td class="mono">${esc((c.matched_apis || []).join(', '))}</td>
          <td>${esc(c.description)}</td>
        </tr>`).join('')}</tbody>
      </table>` : '<div class="empty-note">No suspicious API capability clusters detected</div>'}</div>
    </div>`;

  const importRows = [];
  if (pe?.imports) {
    for (const lib of pe.imports) {
      const suspSet = new Set((pe.suspicious_imports || []).filter(s => s.dll === lib.dll).map(s => s.function));
      for (const fn of lib.functions || []) {
        importRows.push({ lib: lib.dll, fn, susp: suspSet.has(fn) });
      }
    }
  } else if (elf?.imports) {
    const suspSyms = new Set(elf.suspicious_symbols || []);
    for (const lib of elf.imports) {
      for (const fn of lib.functions || []) {
        importRows.push({ lib: lib.library, fn, susp: suspSyms.has(fn) });
      }
    }
  }

  const impHtml = `
    <div class="panel">
      <div class="panel-head"><span class="panel-title">Imported Symbols (${importRows.length})</span></div>
      <div class="panel-body">
        <div class="toolbar"><input class="input" placeholder="Search module or symbol..." oninput="filterRows(this, '#impSymTable tbody tr')" /></div>
        <div class="table-wrap"><table id="impSymTable">
          <thead><tr><th>Library / Module</th><th>Symbol / API</th><th>Assessment</th></tr></thead>
          <tbody>${importRows.length ? importRows.slice(0, 300).map(r => `<tr>
            <td class="mono">${esc(r.lib)}</td>
            <td class="mono file-name">${esc(r.fn)}</td>
            <td>${r.susp ? '<span class="pill amber">Review</span>' : '<span class="pill gray">Standard</span>'}</td>
          </tr>`).join('') : '<tr><td colspan="3" class="empty-note">No imported symbols parsed</td></tr>'}</tbody>
        </table></div>
      </div>
    </div>`;

  el.innerHTML = cryptoHtml + capsHtml + impHtml;
}

// ── Page 5: Strings & Deobfuscation ─────────────────────────────────────────
function renderStringsPage(sample) {
  const el = document.getElementById('stringsContent');
  const st = sample.strings;
  if (!st) { el.innerHTML = '<div class="panel"><div class="panel-body"><div class="empty-note">No string data available</div></div></div>'; return; }

  const deobf = st.deobfuscated_strings || [];
  const detailed = st.strings_detailed || [];
  const suspSet = new Set((st.suspicious_keywords || []).map(k => k.toLowerCase()));
  currentStringsCat = 'all';

  el.innerHTML = `
    ${deobf.length ? `<div class="panel" style="margin-bottom:14px">
      <div class="panel-head"><span class="panel-title">Statically Deobfuscated Payloads (Base64 / Zlib / Hex / CharCode / Backtick / XOR)</span><span class="pill purple">${deobf.length} decoded</span></div>
      <div class="table-wrap"><table>
        <thead><tr><th>Method</th><th>Offset</th><th>Section</th><th>Decoded Content</th></tr></thead>
        <tbody>${deobf.map(d => `<tr>
          <td><span class="pill purple">${esc(d.encoding)}</span></td>
          <td class="mono">0x${(d.offset ?? 0).toString(16)}</td>
          <td class="mono">${esc(d.section || '—')}</td>
          <td class="mono file-name">${esc(d.value)}</td>
        </tr>`).join('')}</tbody>
      </table></div>
    </div>` : ''}
    <div class="panel">
      <div class="panel-head">
        <span class="panel-title">Extracted Strings (${st.total_strings || detailed.length})</span>
        <span class="panel-meta mono">ASCII: ${st.ascii_count || 0} · UTF-16LE: ${st.utf16le_count || 0} · UTF-16BE: ${st.utf16be_count || 0} · B64: ${st.decoded_base64_count || 0} · Hex/Chr: ${st.decoded_hex_charcode_count || 0} · XOR: ${st.xor_decoded_count || 0}</span>
      </div>
      <div class="panel-body">
        <div class="toolbar">
          <input class="input" id="strFilterInput" placeholder="Filter strings..." oninput="applyStringFilter()" />
          <div class="seg-tabs" style="margin:0">
            <button class="seg-tab active" onclick="setStrCat('all', this)" type="button">All</button>
            <button class="seg-tab" onclick="setStrCat('deobf', this)" type="button">Deobfuscated (${deobf.length})</button>
            <button class="seg-tab" onclick="setStrCat('susp', this)" type="button">Suspicious</button>
            <button class="seg-tab" onclick="setStrCat('utf16', this)" type="button">UTF-16</button>
          </div>
        </div>
        <div class="strings-box" id="stringsListBox">
          ${detailed.map(s => {
            const val = s.value || '';
            const enc = s.encoding || 'ascii';
            const isDeobf = ['base64-decoded', 'base64-zlib-decoded', 'hex-decoded', 'charcode-decoded', 'backtick-decoded'].includes(enc) || enc.startsWith('xor-');
            const isSusp = [...suspSet].some(k => val.toLowerCase().includes(k));
            const off = s.offset !== null && s.offset !== undefined ? `0x${s.offset.toString(16)}` : '';
            return `<div class="s-line ${isDeobf ? 'deobf' : (isSusp ? 'suspicious' : '')}" data-deobf="${isDeobf ? '1' : '0'}" data-susp="${isSusp ? '1' : '0'}" data-enc="${esc(enc)}">
              <span class="s-meta">[${esc(enc)}${off ? ' @ ' + off : ''}${s.section ? ' ' + esc(s.section) : ''}]</span>
              <span>${esc(val)}</span>
            </div>`;
          }).join('')}
        </div>
      </div>
    </div>`;
}

function setStrCat(cat, btn) {
  currentStringsCat = cat;
  btn.parentElement.querySelectorAll('.seg-tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyStringFilter();
}

function applyStringFilter() {
  const q = (document.getElementById('strFilterInput')?.value || '').toLowerCase();
  document.querySelectorAll('#stringsListBox .s-line').forEach(row => {
    const okQ = row.textContent.toLowerCase().includes(q);
    let okC = true;
    if (currentStringsCat === 'deobf') okC = row.dataset.deobf === '1';
    else if (currentStringsCat === 'susp') okC = row.dataset.susp === '1' || row.dataset.deobf === '1';
    else if (currentStringsCat === 'utf16') okC = (row.dataset.enc || '').startsWith('utf-16');
    row.style.display = (okQ && okC) ? 'flex' : 'none';
  });
}

// ── Page 6: IOC Explorer ────────────────────────────────────────────────────
function renderIOCExplorer(sample, manifest, totalCount) {
  const el = document.getElementById('iocContent');
  document.getElementById('iocExportCsvBtn').onclick = () => (window.location.href = `${API}/api/jobs/${currentJobId}/export/csv`);
  document.getElementById('iocExportStixBtn').onclick = () => (window.location.href = `${API}/api/jobs/${currentJobId}/export/stix`);

  const items = (currentIocScope === 'manifest' && manifest?.iocs) ? manifest.iocs : (sample.iocs || []);
  const types = [...new Set(items.map(i => i.ioc_type))].sort();
  const vals = [...new Set(items.map(i => i.validation_status))].sort();

  el.innerHTML = `<div class="panel">
    <div class="panel-head">
      <span class="panel-title">Extracted Indicators (${items.length})</span>
      ${totalCount > 1 ? `<div class="seg-tabs" style="margin:0">
        <button class="seg-tab ${currentIocScope === 'manifest' ? 'active' : ''}" onclick="switchIocScope('manifest')" type="button">Batch Manifest (${manifest?.total_unique_iocs || 0})</button>
        <button class="seg-tab ${currentIocScope === 'sample' ? 'active' : ''}" onclick="switchIocScope('sample')" type="button">Selected Sample (${sample.iocs?.length || 0})</button>
      </div>` : ''}
    </div>
    <div class="panel-body">
      <div class="toolbar">
        <input class="input" id="iocSearch" placeholder="Search indicator value, tag, or MITRE ID..." oninput="filterIocTable()" />
        <select class="input inline-select" id="iocTypeFilter" onchange="filterIocTable()">
          <option value="">All types</option>
          ${types.map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join('')}
        </select>
        <select class="input inline-select" id="iocValFilter" onchange="filterIocTable()">
          <option value="">All validation</option>
          ${vals.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('')}
        </select>
        <label class="chk"><input type="checkbox" ${currentIocDefang ? 'checked' : ''} onchange="toggleDefang(this.checked)" /> SOC-Safe Defanged</label>
      </div>
      <div class="table-wrap">${items.length ? `<table id="iocTable">
        <thead><tr><th>Type</th><th>Indicator</th><th>Severity</th><th>Validation</th><th>Confidence</th><th>Context &amp; Tags</th><th></th></tr></thead>
        <tbody>${items.map(i => {
          const val = currentIocDefang ? (i.defanged || i.value) : i.value;
          const ctx = i.context || (i.sources ? i.sources.map(s => `${s.sample_name} (${s.extraction_context})`).join('; ') : '');
          const tags = (i.tags || []).map(t => `<span class="pill gray">${esc(t)}</span>`).join(' ');
          const mitre = (i.mitre_attack || []).map(m => `<span class="mitre-tag">${esc(m)}</span>`).join('');
          return `<tr data-type="${esc(i.ioc_type)}" data-val="${esc(i.validation_status)}">
            <td class="mono td-nowrap">${esc(i.ioc_type)}</td>
            <td class="mono file-name td-wrap">${esc(val)}</td>
            <td class="td-nowrap"><span class="pill ${sevClass(i.severity)}">${esc(i.severity)}</span></td>
            <td class="td-nowrap">${validationPill(i.validation_status)}</td>
            <td class="mono td-nowrap">${Number(i.confidence || 0).toFixed(2)}</td>
            <td class="td-wrap"><div class="subtext">${esc(ctx)}</div><div>${tags} ${mitre}</div></td>
            <td class="td-nowrap"><button class="btn small" onclick="copyText('${esc(val)}', this)" type="button">Copy</button></td>
          </tr>`;
        }).join('')}</tbody>
      </table>` : '<div class="empty-note">No IOCs extracted from this artifact</div>'}</div>
    </div>
  </div>`;
}

function switchIocScope(scope) {
  currentIocScope = scope;
  const samples = currentJob.result.samples || [currentJob.result];
  renderIOCExplorer(samples[selectedSampleIdx], currentJob.result.ioc_manifest, samples.length);
}
function toggleDefang(checked) {
  currentIocDefang = checked;
  const samples = currentJob.result.samples || [currentJob.result];
  renderIOCExplorer(samples[selectedSampleIdx], currentJob.result.ioc_manifest, samples.length);
}
function filterIocTable() {
  const q = (document.getElementById('iocSearch')?.value || '').toLowerCase();
  const t = document.getElementById('iocTypeFilter')?.value || '';
  const v = document.getElementById('iocValFilter')?.value || '';
  document.querySelectorAll('#iocTable tbody tr').forEach(tr => {
    const okQ = tr.textContent.toLowerCase().includes(q);
    const okT = !t || tr.dataset.type === t;
    const okV = !v || tr.dataset.val === v;
    tr.style.display = (okQ && okT && okV) ? '' : 'none';
  });
}

// ── Page 7: YARA Engine & Rule Synthesizer ──────────────────────────────────
function renderYaraSampleHits(yara) {
  const box = document.getElementById('yaraSampleHitsBox');
  if (!yara) { box.innerHTML = ''; return; }
  if (yara.error) { box.innerHTML = `<div class="notice danger">${esc(yara.error)}</div>`; return; }

  box.innerHTML = `<div class="panel" style="margin-bottom:14px">
    <div class="panel-head"><span class="panel-title">Active Sample YARA Matches (${yara.matches_count})</span><span class="pill ${sevClass(yara.severity)}">${esc((yara.severity || 'none').toUpperCase())}</span></div>
    <div class="table-wrap">${(yara.matches || []).length ? `<table>
      <thead><tr><th>Rule</th><th>Namespace</th><th>Severity</th><th>MITRE</th><th>Matched Offsets</th><th>Description</th></tr></thead>
      <tbody>${yara.matches.map(m => {
        const sev = String(m.meta?.severity || 'medium');
        const hits = (m.matched_strings || []).slice(0, 3).map(s => `${s.identifier}@${s.offset_hex || s.offset}`).join(', ');
        return `<tr>
          <td class="mono file-name">${esc(m.rule)}</td>
          <td class="mono">${esc(m.namespace)}</td>
          <td><span class="pill ${sevClass(sev)}">${esc(sev)}</span></td>
          <td>${m.meta?.mitre_attack ? `<span class="mitre-tag">${esc(m.meta.mitre_attack)}</span>` : '—'}</td>
          <td class="mono">${esc(hits || '—')}</td>
          <td>${esc(m.meta?.description || '—')}</td>
        </tr>`;
      }).join('')}</tbody>
    </table>` : '<div class="empty-note">Zero YARA signatures matched on the currently selected artifact</div>'}</div>
  </div>`;
}

async function loadYaraCatalog() {
  try {
    const r = await fetch(`${API}/api/yara/rules?include_legacy=true`);
    yaraCatalogData = await r.json();
    renderYaraCatalogTable();
  } catch {}
}

document.getElementById('yaraProfileFilter').addEventListener('change', renderYaraCatalogTable);

function renderYaraCatalogTable() {
  if (!yaraCatalogData) return;
  const prof = document.getElementById('yaraProfileFilter').value;
  const rows = (yaraCatalogData.rules || []).filter(r => prof === 'all' || r.profile === prof);
  document.getElementById('yaraRulesTableWrap').innerHTML = rows.length ? `<table>
    <thead><tr><th>Rule</th><th>Profile / File</th><th>Severity</th><th>MITRE</th><th>FP Risk</th><th></th></tr></thead>
    <tbody>${rows.map(r => `<tr>
      <td><div class="mono file-name">${esc(r.rule)}</div><div class="subtext">${esc(r.description || '')}</div></td>
      <td><span class="pill gray">${esc(r.profile)}</span> <span class="mono">${esc(r.file.split(/[/\\]/).pop())}</span></td>
      <td><span class="pill ${sevClass(r.severity)}">${esc(r.severity || 'medium')}</span></td>
      <td>${r.mitre_attack ? `<span class="mitre-tag">${esc(r.mitre_attack)}</span>` : '—'}</td>
      <td class="mono">${esc(r.false_positive_risk || '—')}</td>
      <td>${r.profile === 'custom' ? `<button class="btn small danger" onclick="deleteCustomRule('${esc(r.file.split(/[/\\]/).pop())}')" type="button">Delete</button>` : ''}</td>
    </tr>`).join('')}</tbody>
  </table>` : '<div class="empty-note">No rules found for this profile</div>';
}

document.getElementById('validateYaraBtn').addEventListener('click', async () => {
  const includeLegacy = document.getElementById('yaraBenchIncludeLegacy').checked;
  const r = await fetch(`${API}/api/yara/validate`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ include_legacy: includeLegacy }),
  });
  const res = await r.json();
  document.getElementById('yaraValidationBanner').innerHTML = `<div class="notice ${res.valid ? 'ok' : 'danger'}" style="margin-top:12px">
    <strong>Index validation:</strong> ${esc(res.detail)} (${res.files_loaded || 0} files)
  </div>`;
});

document.getElementById('runBenchmarkBtn').addEventListener('click', async () => {
  const includeLegacy = document.getElementById('yaraBenchIncludeLegacy').checked;
  const box = document.getElementById('yaraBenchmarkResults');
  box.innerHTML = '<div class="notice">Running precision / recall / false-positive benchmark against sample corpus...</div>';
  const r = await fetch(`${API}/api/yara/benchmark`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ include_legacy: includeLegacy }),
  });
  const m = await r.json();
  if (!r.ok) { box.innerHTML = `<div class="notice danger">${esc(m.detail || 'Benchmark failed')}</div>`; return; }

  box.innerHTML = `
    <div class="grid stats" style="margin-top:12px">
      <div class="panel stat"><div class="stat-top">PRECISION</div><div class="stat-value" style="color:var(--green)">${(m.precision * 100).toFixed(1)}%</div><div class="stat-note">TP=${m.true_positives} · FP=${m.false_positives}</div></div>
      <div class="panel stat"><div class="stat-top">RECALL</div><div class="stat-value" style="color:var(--green)">${(m.recall * 100).toFixed(1)}%</div><div class="stat-note">TN=${m.true_negatives} · FN=${m.false_negatives}</div></div>
      <div class="panel stat"><div class="stat-top">F1 SCORE</div><div class="stat-value">${(m.f1_score * 100).toFixed(1)}%</div><div class="stat-note">${esc(m.validation_status)}</div></div>
      <div class="panel stat"><div class="stat-top">FALSE-POSITIVE RATE</div><div class="stat-value" style="color:${m.false_positive_rate > 0 ? 'var(--red)' : 'var(--green)'}">${(m.false_positive_rate * 100).toFixed(1)}%</div><div class="stat-note">${m.elapsed_ms} ms scan</div></div>
    </div>`;
});

document.getElementById('loadAutoRuleBtn').addEventListener('click', () => {
  if (!currentJob?.result) { showToast('Analyze or select a sample first'); return; }
  const samples = currentJob.result.samples || [currentJob.result];
  const s = samples[selectedSampleIdx];
  if (s?.generated_yara_rule) {
    document.getElementById('customRuleEditor').value = s.generated_yara_rule;
    const base = (s.file_info?.name || 'candidate').replace(/[^a-zA-Z0-9_]/g, '_');
    document.getElementById('customRuleFilename').value = `candidate_${base}.yar`;
    showToast('Loaded auto-synthesized YARA candidate rule');
  }
});

document.getElementById('testCustomRuleBtn').addEventListener('click', async () => {
  const source = document.getElementById('customRuleEditor').value;
  const r = await fetch(`${API}/api/yara/validate`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source }),
  });
  const res = await r.json();
  document.getElementById('customRuleStatus').innerHTML = `<div class="notice ${res.valid ? 'ok' : 'danger'}">${esc(res.detail)}</div>`;
});

document.getElementById('saveCustomRuleBtn').addEventListener('click', async () => {
  const filename = document.getElementById('customRuleFilename').value;
  const content = document.getElementById('customRuleEditor').value;
  const r = await fetch(`${API}/api/yara/rules`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ filename, content }),
  });
  const res = await r.json();
  if (!r.ok) {
    document.getElementById('customRuleStatus').innerHTML = `<div class="notice danger">${esc(res.detail)}</div>`;
    return;
  }
  document.getElementById('customRuleStatus').innerHTML = `<div class="notice ok">Saved ${esc(res.saved)} (${esc(res.validation_detail)})</div>`;
  yaraCatalogData = res.catalog;
  renderYaraCatalogTable();
  loadHealth();
});

async function deleteCustomRule(filename) {
  await fetch(`${API}/api/yara/rules/${encodeURIComponent(filename)}`, { method: 'DELETE' });
  loadYaraCatalog();
  loadHealth();
}

// ── Page 8: Sandbox Correlation ─────────────────────────────────────────────
function renderSandboxPage(sc) {
  const el = document.getElementById('sandboxContent');
  if (!sc) {
    el.innerHTML = `<div class="panel"><div class="panel-body"><div class="empty-note">No sandbox telemetry was matched or attached for the active sample. Attach a Standard or Cuckoo/CAPE JSON report in Evidence Intake or enable sandbox_data/ auto-matching.</div></div></div>`;
    return;
  }
  const m = sc.metrics || {};
  el.innerHTML = `
    <div class="notice ${sc.evasion_detected ? 'danger' : 'ok'}">
      <strong>Engine:</strong> ${esc(sc.sandbox_engine)} · <strong>Matched by:</strong> <span class="mono">${esc(sc.matched_by)}</span> ·
      <strong>Duration:</strong> ${sc.execution_duration_sec ?? '—'}s · <strong>Evasion Detected:</strong> ${sc.evasion_detected ? 'YES (Anti-Sandbox / Early Exit)' : 'No'}
    </div>
    <div class="grid stats">
      <div class="panel stat"><div class="stat-top">IOC CONFIRMATION</div><div class="stat-value">${Math.round((m.ioc_confirmation_rate || 0) * 100)}%</div><div class="stat-note">${sc.confirmed_iocs?.length || 0} confirmed / ${sc.static_only_iocs?.length || 0} dormant</div></div>
      <div class="panel stat"><div class="stat-top">CAPABILITY PRECISION</div><div class="stat-value">${(m.capability_precision ?? 0).toFixed(2)}</div><div class="stat-note">Static vs runtime</div></div>
      <div class="panel stat"><div class="stat-top">CAPABILITY RECALL</div><div class="stat-value">${(m.capability_recall ?? 0).toFixed(2)}</div><div class="stat-note">Coverage of observed behavior</div></div>
      <div class="panel stat"><div class="stat-top">CAPABILITY F1</div><div class="stat-value">${(m.capability_f1 ?? 0).toFixed(2)}</div><div class="stat-note">${sc.dynamic_only_iocs?.length || 0} dynamic-only IOC(s)</div></div>
    </div>
    ${(sc.validation_notes || []).length ? `<div class="panel" style="margin-bottom:14px"><div class="panel-head"><span class="panel-title">Validation Notes</span></div><div class="panel-body">${sc.validation_notes.map(n => `<p class="muted-note">• ${esc(n)}</p>`).join('')}</div></div>` : ''}
    <div class="grid two-col-eq" style="margin-bottom:14px">
      <div class="panel"><div class="panel-head"><span class="panel-title">Confirmed IOCs (${sc.confirmed_iocs?.length || 0})</span></div><div class="table-wrap">${sbIocTable(sc.confirmed_iocs, 'confirmed')}</div></div>
      <div class="panel"><div class="panel-head"><span class="panel-title">Static-Only / Dormant (${sc.static_only_iocs?.length || 0})</span></div><div class="table-wrap">${sbIocTable(sc.static_only_iocs, 'static_only')}</div></div>
    </div>
    <div class="grid two-col-eq">
      <div class="panel"><div class="panel-head"><span class="panel-title">Dynamic-Only / Runtime IOCs (${sc.dynamic_only_iocs?.length || 0})</span></div><div class="table-wrap">${sbIocTable(sc.dynamic_only_iocs, 'dynamic_only')}</div></div>
      <div class="panel"><div class="panel-head"><span class="panel-title">Processes &amp; Behavioral Signatures</span></div><div class="panel-body">
        ${(sc.observed_processes || []).map(p => `<div class="kv"><label class="mono">PID ${esc(p.pid ?? '—')}</label><span class="mono">${esc(p.process_name)} · ${esc(p.command_line || '')}</span></div>`).join('')}
        ${(sc.observed_signatures || []).map(s => `<div class="kv"><label class="mono">${esc(s.name)}</label><span>${esc(s.description || '')}</span></div>`).join('')}
      </div></div>
    </div>`;
}

function sbIocTable(items, status) {
  if (!items || !items.length) return '<div class="empty-note">None</div>';
  return `<table><thead><tr><th>Type</th><th>Defanged Indicator</th><th>Context</th></tr></thead>
    <tbody>${items.map(i => `<tr><td class="mono">${esc(i.ioc_type)}</td><td class="mono file-name">${esc(i.defanged || i.value)}</td><td>${esc(i.reason || i.static_context || status)}</td></tr>`).join('')}</tbody></table>`;
}

// ── Page 9: Case History & Sample Corpus ────────────────────────────────────
async function loadSampleCorpus() {
  const wrap = document.getElementById('corpusTableWrap');
  try {
    const r = await fetch(`${API}/api/samples`);
    const data = await r.json();
    const samples = data.samples || [];
    wrap.innerHTML = samples.length ? `<table>
      <thead><tr><th>Fixture</th><th>Category</th><th>Size</th><th>Sandbox</th><th></th></tr></thead>
      <tbody>${samples.map(s => `<tr>
        <td class="mono file-name corpus-name">${esc(s.name)}</td>
        <td class="td-nowrap"><span class="pill ${s.category === 'suspicious' ? 'red' : 'green'}">${esc(s.category)}</span></td>
        <td class="mono td-nowrap">${humanSize(s.size_bytes)}</td>
        <td class="td-nowrap">${s.has_sandbox_telemetry ? '<span class="pill green">Paired</span>' : '<span class="pill gray">None</span>'}</td>
        <td class="td-nowrap" style="text-align:right"><button class="btn small" onclick='runCorpusSamples(["${esc(s.name)}"])' type="button">Inspect</button></td>
      </tr>`).join('')}</tbody>
    </table>` : '<div class="empty-note">No built-in samples found</div>';
  } catch {}
}

async function loadHistoryPage() {
  try {
    const r = await fetch(`${API}/api/jobs`);
    historyCache = await r.json();
    renderHistoryTable();
  } catch {}
}

function renderHistoryTable() {
  const wrap = document.getElementById('historyTableWrap');
  const q = (document.getElementById('historySearch')?.value || '').toLowerCase();
  const vf = document.getElementById('historyVerdictFilter')?.value || '';
  const rows = historyCache.filter(j => {
    const okQ = !q || `${j.file_name} ${j.case_ref || ''} ${j.primary_sha256 || ''}`.toLowerCase().includes(q);
    const okV = !vf || (j.verdict || '').toUpperCase() === vf;
    return okQ && okV;
  });
  wrap.innerHTML = rows.length ? `<table>
    <thead><tr><th>Case Ref</th><th>Evidence Name</th><th>Items</th><th>Score</th><th>Verdict</th><th>IOCs</th><th>Submitted</th><th></th></tr></thead>
    <tbody>${rows.map(j => `<tr>
      <td class="mono td-nowrap">${esc(j.case_ref || j.job_id.slice(0, 8))}</td>
      <td><div class="file-name td-wrap">${esc(j.file_name)}</div><div class="subtext mono td-wrap">${j.primary_sha256 ? esc(j.primary_sha256.slice(0, 20)) + '…' : ''}</div></td>
      <td class="mono td-nowrap">${j.file_count || 1}</td>
      <td class="mono td-nowrap">${j.risk_score !== null && j.risk_score !== undefined ? `${j.risk_score}/100` : '—'}</td>
      <td class="td-nowrap">${verdictPill(j.verdict || j.status)}</td>
      <td class="mono td-nowrap">${j.unique_iocs ?? '—'}</td>
      <td class="mono td-nowrap">${esc(formatTime(j.submitted_at))}</td>
      <td class="td-nowrap">
        <button class="btn small" onclick="openJob('${esc(j.job_id)}')" type="button">Open</button>
        <button class="btn small danger" onclick="deleteJob('${esc(j.job_id)}')" type="button">Delete</button>
      </td>
    </tr>`).join('')}</tbody>
  </table>` : '<div class="empty-note">No matching cases in register</div>';
}

async function deleteJob(jobId) {
  await fetch(`${API}/api/jobs/${jobId}`, { method: 'DELETE' });
  if (currentJobId === jobId) {
    currentJobId = null;
    currentJob = null;
    document.getElementById('analysisEmpty').style.display = 'block';
    document.getElementById('analysisBody').style.display = 'none';
    document.getElementById('crumbSampleWrap').style.display = 'none';
    document.getElementById('topExportBtn').style.display = 'none';
  }
  loadHistoryPage();
  loadDashboard();
}

// ── Page 10: Investigation Report Paper ─────────────────────────────────────
function renderReportPaper(job, sample, manifest) {
  const ex = job.result?.exports || {};
  document.getElementById('repDlJson').onclick = () => (window.location.href = ex.json || `${API}/api/jobs/${job.job_id}/export/json`);
  document.getElementById('repDlStix').onclick = () => (window.location.href = ex.stix || `${API}/api/jobs/${job.job_id}/export/stix`);
  document.getElementById('repDlCsv').onclick  = () => (window.location.href = ex.csv  || `${API}/api/jobs/${job.job_id}/export/csv`);
  document.getElementById('repDlMd').onclick   = () => (window.location.href = ex.markdown || `${API}/api/jobs/${job.job_id}/export/markdown`);
  document.getElementById('repDlHtml').onclick = () => window.open(`${ex.html || `${API}/api/jobs/${job.job_id}/export/html`}?inline=true`, '_blank');

  const fi = sample.file_info || {};
  const h = sample.hashes || {};
  const bs = job.result?.batch_summary || {};
  const caps = (sample.header_inspection?.capabilities || []).map(c => c.capability).join(', ') || 'None';

  document.getElementById('reportPaperWrap').innerHTML = `<div class="report-paper">
    <div style="display:flex;justify-content:space-between;gap:16px;align-items:flex-start;flex-wrap:wrap">
      <div>
        <div class="eyebrow">SKANDAVEL · DIGITAL EVIDENCE EXAMINATION RECORD</div>
        <div class="report-title">Static Malware Triage &amp; IOC Dossier</div>
        <div class="subtitle">${esc(job.case_ref || job.job_id)} · Generated ${esc(formatTime(job.completed_at || job.submitted_at))}</div>
      </div>
      ${verdictPill(sample.verdict || bs.overall_verdict || 'CLEAN')}
    </div>
    <hr class="report-rule" />
    <div class="report-summary-strip">
      <div><div class="eyebrow">PRIMARY SPECIMEN</div><strong class="mono">${esc(fi.name || job.file_name)}</strong></div>
      <div><div class="eyebrow">FORMAT / SIZE</div><strong class="mono">${esc(fi.magic_type || '—')} · ${esc(fi.size_human || '—')}</strong></div>
      <div><div class="eyebrow">RISK INDEX</div><strong class="mono">${sample.risk_score ?? 0} / 100 (${esc(sample.risk_level || 'CLEAN')})</strong></div>
    </div>
    <div class="report-section">
      <h3>I. Executive Summary</h3>
      <p>Static inspection evaluated ${bs.total_samples || 1} artifact(s) in read-only mode without code execution. Extracted ${manifest?.total_unique_iocs || 0} unique indicator(s) across the case, with ${sample.yara?.matches_count || 0} YARA signature match(es) on the primary specimen.</p>
    </div>
    <div class="report-section">
      <h3>II. Artifact Integrity</h3>
      <p class="mono"><strong>SHA-256:</strong> ${esc(h.sha256 || '—')}<br/><strong>MD5:</strong> ${esc(h.md5 || '—')}<br/><strong>PE Imphash:</strong> ${esc(h.imphash || 'N/A')}<br/><strong>Entropy:</strong> ${(fi.overall_entropy ?? 0).toFixed(4)} (Max 1 KiB window: ${(fi.max_window_entropy ?? 0).toFixed(4)})</p>
    </div>
    <div class="report-section">
      <h3>III. Technical Observations &amp; Capabilities</h3>
      <p><strong>Inferred Capabilities:</strong> ${esc(caps)}<br/><strong>MITRE ATT&amp;CK Techniques:</strong> ${esc((sample.mitre_attack || []).join(', ') || 'None')}<br/><strong>Structural Anomalies:</strong> ${esc((sample.header_inspection?.anomalies || []).join(', ') || 'None')}</p>
    </div>
    <div class="report-section">
      <h3>IV. Defanged Indicators of Compromise (Top 15)</h3>
      ${(manifest?.iocs || []).length ? `<table><thead><tr><th>Type</th><th>Defanged Indicator</th><th>Severity</th><th>Validation</th></tr></thead>
        <tbody>${manifest.iocs.slice(0, 15).map(i => `<tr><td class="mono">${esc(i.ioc_type)}</td><td class="mono">${esc(i.defanged)}</td><td>${esc(i.severity)}</td><td class="mono">${esc(i.validation_status)}</td></tr>`).join('')}</tbody>
      </table>` : '<p>No actionable IOCs extracted.</p>'}
    </div>
  </div>`;
}

// ── Utilities ───────────────────────────────────────────────────────────────
function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function humanSize(b) {
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0, n = Number(b || 0);
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(1)} ${u[i]}`;
}
function formatTime(iso) {
  if (!iso) return '—';
  return String(iso).slice(0, 19).replace('T', ' ');
}
function sevClass(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'malicious') return 'red';
  if (s === 'medium' || s === 'suspicious') return 'amber';
  if (s === 'low' || s === 'info') return 'blue';
  return 'green';
}
function sevHexColor(sev) {
  const tc = themeColors();
  const s = String(sev || '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'malicious') return tc.red;
  if (s === 'medium' || s === 'suspicious') return tc.amber;
  if (s === 'low' || s === 'info') return tc.blue;
  return tc.green;
}
function verdictClass(v) {
  const s = String(v || '').toUpperCase();
  if (s === 'MALICIOUS' || s === 'CRITICAL' || s === 'HIGH') return 'red';
  if (s === 'SUSPICIOUS' || s === 'MEDIUM') return 'amber';
  if (s === 'CLEAN' || s === 'COMPLETED') return 'green';
  return 'gray';
}
function verdictPill(v) {
  return `<span class="pill ${verdictClass(v)}"><i class="dot"></i>${esc(v || 'UNKNOWN')}</span>`;
}
function validationPill(status) {
  const map = { confirmed: 'green', dynamic_only: 'purple', static_only: 'amber', unverified: 'gray' };
  return `<span class="pill ${map[status] || 'gray'}">${esc(status || 'unverified')}</span>`;
}
function kvTable(obj) {
  if (!obj || !Object.keys(obj).length) return '<div class="empty-note">—</div>';
  return Object.entries(obj).map(([k, v]) =>
    `<div class="kv"><label>${esc(k)}</label><span class="mono">${esc(typeof v === 'object' ? JSON.stringify(v) : String(v ?? '—'))}</span></div>`
  ).join('');
}
function filterRows(input, selector) {
  const q = input.value.toLowerCase();
  document.querySelectorAll(selector).forEach(r => { r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none'; });
}
function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = orig; }, 1200);
  });
}
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { t.style.display = 'none'; }, 3500);
}

function initSplashIntro() {
  const overlay = document.getElementById('splashOverlay');
  if (!overlay) {
    document.body.classList.remove('splash-active');
    return;
  }

  let dismissed = false;
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const holdMs = reduced ? 220 : 1750;
  const fadeMs = reduced ? 160 : 560;

  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    clearTimeout(autoTimer);
    document.body.classList.remove('splash-active');
    overlay.classList.add('splash-leaving');
    setTimeout(() => {
      overlay.classList.add('splash-hidden');
      overlay.setAttribute('aria-hidden', 'true');
    }, fadeMs);
  };

  const autoTimer = setTimeout(dismiss, holdMs);
  overlay.addEventListener('click', dismiss, { once: true });
  document.addEventListener('keydown', e => {
    if (!dismissed && (e.key === 'Escape' || e.key === 'Enter' || e.key === ' ')) {
      dismiss();
    }
  }, { once: true });
}

// Init
initTheme();
initSplashIntro();
loadHealth();
loadDashboard();
loadSampleCorpus();
