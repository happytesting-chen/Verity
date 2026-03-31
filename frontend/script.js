// ── Tailwind class maps for JS-generated HTML ──────────────────────────────
const CLS = {
    dot: {
        base: 'w-[7px] h-[7px] rounded-full',
        online: 'w-[7px] h-[7px] rounded-full bg-green shadow-[0_0_6px_#00ff88] animate-pulse',
        offline: 'w-[7px] h-[7px] rounded-full bg-red',
        neutral: 'w-[7px] h-[7px] rounded-full bg-muted',
    },
    panel: 'bg-surface border border-border rounded-lg mb-5',
    panelHdr: 'bg-surface2 px-5 py-[13px] border-b border-border flex items-center gap-2.5',
    panelTitle: 'text-base font-bold tracking-wide text-white',
    panelBody: 'p-5',
    progWrap: 'my-3',
    progLabel: 'font-mono text-[0.8em] text-muted mb-1.5 flex justify-between',
    progBar: 'h-1 bg-border rounded-sm overflow-hidden',
    progFill: 'h-full bg-gradient-to-r from-accent to-accent2 transition-[width] duration-[400ms] rounded-sm',
    progLog: 'bg-bg border border-border rounded-md p-3 font-mono text-[0.77em] max-h-[180px] overflow-y-auto mt-2.5',
    scoreGrid: 'grid grid-cols-[repeat(auto-fit,minmax(95px,1fr))] gap-[11px] mb-3.5',
    sc: 'bg-surface2 border border-border rounded-lg text-center py-3.5 px-2 relative overflow-hidden sc',
    scNum: 'text-[2.1em] font-bold leading-none',
    scLbl: 'text-[0.68em] tracking-wide text-muted mt-1 font-mono',
    sev: {
        CRITICAL: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-red/20 text-red border border-red/30',
        HIGH: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-orange/20 text-orange border border-orange/30',
        MEDIUM: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-yellow/20 text-yellow border border-yellow/30',
        LOW: 'inline-block px-2 py-[2px] rounded text-[0.76em] font-bold font-mono bg-green/20 text-green border border-green/30',
    },
    conf: {
        CONFIRMED: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-red/[0.15] text-red border border-red/[0.35]',
        PROBABLE: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-orange/[0.15] text-orange border border-orange/[0.35]',
        POSSIBLE: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-yellow/[0.12] text-yellow border border-yellow/30',
        LOW: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.7em] font-bold font-mono tracking-[0.5px] bg-muted/10 text-muted border border-muted/25',
    },
    res: {
        PASS: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-green/[0.15] text-green border border-green/30',
        FAIL: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-red/[0.15] text-red border border-red/30',
        WARNING: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-orange/[0.15] text-orange border border-orange/30',
        MANUAL: 'px-[9px] py-[2px] rounded text-[0.73em] font-bold font-mono bg-muted/[0.15] text-muted border border-muted/30',
    },
    jobSt: {
        completed: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.85em] mt-[3px] bg-green/10 text-green',
        running: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.85em] mt-[3px] bg-accent/10 text-accent',
        failed: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.85em] mt-[3px] bg-red/10 text-red',
        queued: 'inline-block px-[7px] py-[2px] rounded-[3px] text-[0.85em] mt-[3px] bg-orange/10 text-orange',
    },
    hostChip: 'flex items-center justify-between bg-surface2 border border-border rounded-md px-2.5 py-[7px] mb-1.5 font-mono text-[0.79em] hover:border-accent hover:bg-accent/5 transition-colors',
    auditBtn: 'bg-accent text-bg border-none rounded px-[9px] py-[3px] text-[0.8em] cursor-pointer font-bold font-ui hover:opacity-80',
    jobItem: 'p-2.5 rounded-md cursor-pointer border border-transparent transition-all mb-1.5 font-mono text-[0.77em] hover:bg-surface2 hover:border-border2',
    jobItemAct: 'p-2.5 rounded-md cursor-pointer border transition-all mb-1.5 font-mono text-[0.77em] bg-surface2 border-accent',
    cveCode: 'bg-bg text-[#79c0ff] px-1.5 py-[2px] rounded font-mono text-[0.84em] whitespace-nowrap',
    nvdLnk: 'text-accent text-[0.74em] font-mono no-underline ml-1.5 hover:underline',
    patchTxt: 'text-green text-[0.8em] font-mono',
    actionBtn: 'bg-transparent border border-border2 text-muted rounded px-[9px] py-[3px] cursor-pointer text-[0.73em] font-mono transition-all whitespace-nowrap m-[1px] hover:border-accent hover:text-accent',
    exploitBtn: 'bg-transparent border border-red/40 text-red rounded px-[9px] py-[3px] cursor-pointer text-[0.73em] font-mono transition-all whitespace-nowrap m-[1px] hover:bg-red/10 hover:border-red disabled:opacity-40 disabled:cursor-not-allowed',
    evDrawer: 'bg-bg p-[14px_18px] border-l-[3px] border-border2',
    evSection: 'mb-3',
    evLabel: 'text-[0.66em] tracking-[2px] text-muted uppercase font-mono mb-1.5',
    evItem: 'font-mono text-[0.77em] text-text px-2 py-[3px] my-0.5 bg-surface rounded-[3px] border-l-2 border-border2 break-all',
    evRaw: 'font-mono text-[0.77em] text-[#79c0ff] px-2 py-[3px] my-0.5 bg-surface rounded-[3px] border-l-2 border-accent break-all',
    evStep: 'font-mono text-[0.77em] text-text px-2 py-[3px] my-0.5 bg-surface rounded-[3px] border-l-2 border-green break-all',
    evWarn: 'font-mono text-[0.77em] text-orange px-2 py-[3px] my-0.5 bg-surface rounded-[3px] border-l-2 border-orange break-all',
    rationaleBox: 'font-mono text-[0.79em] text-text bg-accent/[0.05] border border-accent/[0.15] rounded px-[11px] py-[7px] mb-[9px]',
    affectedBox: 'font-mono text-[0.77em] text-muted px-[9px] py-[5px] bg-surface rounded mb-[9px]',
    fpBox: 'font-mono text-[0.75em] text-orange bg-orange/[0.05] border border-orange/20 rounded px-[9px] py-[5px] mt-[7px]',
    aiResp: 'bg-bg border border-border rounded-md p-3.5 font-mono text-[0.81em] leading-[1.7] whitespace-pre-wrap break-words max-h-[480px] overflow-y-auto text-text',
    chatUser: 'px-[13px] py-[9px] rounded-md font-mono text-[0.81em] leading-[1.6] bg-accent/[0.08] border border-accent/[0.15] text-accent',
    chatAI: 'px-[13px] py-[9px] rounded-md font-mono text-[0.81em] leading-[1.6] bg-surface2 border border-border',
    attackPath: 'bg-red/[0.05] border border-red/20 rounded-md px-[15px] py-[11px] my-1.5 font-mono text-[0.81em] attack-path',
    clsGrid: 'grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-[9px] mb-[18px]',
    clsStat: 'bg-surface2 border border-border rounded-lg text-center py-[13px] px-[7px]',
    clsStatNum: 'text-[1.9em] font-bold',
    clsStatLbl: 'text-[0.66em] tracking-wide text-muted mt-[3px] font-mono',
    provRow: 'border border-border rounded-md mb-[7px] overflow-hidden',
    provHdr: 'flex items-center gap-[9px] px-[13px] py-[9px] cursor-pointer bg-surface2 transition-colors hover:bg-accent/[0.05]',
    provId: 'font-mono text-[0.84em] text-accent min-w-[50px]',
    provTitle: 'flex-1 text-[0.86em] font-semibold',
    provLvl: 'font-mono text-[0.7em] text-muted',
    provBodyCls: 'p-[11px_15px] border-t border-border bg-bg prov-body',
    provLbl: 'text-[0.67em] tracking-wide text-muted font-mono mt-2 mb-1',
    clsRef: 'text-muted text-[0.73em] font-mono mt-1.5 italic',
    gaugeBar: 'h-[7px] bg-border rounded my-[11px] overflow-hidden',
    gaugeFill: 'h-full rounded transition-[width] duration-1000',
    saGrid: 'grid grid-cols-[repeat(auto-fit,minmax(90px,1fr))] gap-[9px] mb-3.5',
    saStat: 'bg-surface2 border border-border rounded-lg text-center py-[13px] px-[7px]',
    saStatNum: 'text-[1.8em] font-bold',
    saStatLbl: 'text-[0.66em] tracking-wide text-muted mt-[3px] font-mono',
};

// ── State ──────────────────────────────────────────────────────────────────
const S = { activeJob: null, jobs: {}, socket: null };

// ── Helpers ────────────────────────────────────────────────────────────────
const esc = s => String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

// ── Socket ─────────────────────────────────────────────────────────────────
function initSocket() {
    S.socket = io();
    S.socket.on('progress', onProgress);
    S.socket.on('audit_complete', onComplete);
    S.socket.on('audit_error', onError);
}

// ── Status ─────────────────────────────────────────────────────────────────
async function checkStatus() {
    try {
        const d = await (await fetch('/api/status')).json();
        document.getElementById('svc-dot').className = CLS.dot.online;
        document.getElementById('svc-lbl').textContent = 'Engine Online';
        document.getElementById('ai-dot').className = d.ai_available ? CLS.dot.online : CLS.dot.offline;
        document.getElementById('ai-lbl').textContent = d.ai_available ? 'AI: GPU Ready' : 'AI: Install Ollama';
    } catch {
        document.getElementById('svc-dot').className = CLS.dot.offline;
        document.getElementById('svc-lbl').textContent = 'Backend Offline';
    }
}

// ── Discover ───────────────────────────────────────────────────────────────
async function discoverHosts() {
    const list = document.getElementById('host-list');
    list.innerHTML = '<div class="text-muted font-mono text-[0.79em]">Scanning…</div>';
    try {
        const subnet = document.getElementById('subnet-input').value.trim();
        const d = await (await fetch('/api/discover', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ subnet: subnet || undefined })
        })).json();
        list.innerHTML = '';
        if (!d.hosts?.length) {
            list.innerHTML = '<div class="text-muted text-[0.79em] font-mono">No hosts found</div>';
            return;
        }
        d.hosts.forEach(h => {
            const c = document.createElement('div');
            c.className = CLS.hostChip;
            c.innerHTML = `<div><div class="text-accent">${h.ip}</div><div class="text-muted text-[0.85em]">${h.hostname || h.vendor || 'Unknown'}</div></div>
        <button class="${CLS.auditBtn}" onclick="auditHost('${h.ip}')">AUDIT</button>`;
            list.appendChild(c);
        });
    } catch (e) {
        list.innerHTML = `<div class="text-red text-[0.79em] font-mono">${e.message}</div>`;
    }
}

function auditHost(ip) { document.getElementById('target-ip').value = ip; startAudit(); }

// ── Start Audit ────────────────────────────────────────────────────────────
async function startAudit() {
    const target = document.getElementById('target-ip').value.trim();
    if (!target) { alert('Enter a target IP or subnet'); return; }
    const btn = document.getElementById('btn-audit');
    btn.disabled = true;
    try {
        const d = await (await fetch('/api/audit', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                target,
                scan_type: document.getElementById('scan-type').value,
                test_exploits: document.getElementById('opt-exploits').checked,
                vendor_url: document.getElementById('vendor-url').value.trim()
            })
        })).json();
        if (d.error) { alert(d.error); btn.disabled = false; return; }
        S.activeJob = d.job_id;
        S.jobs[d.job_id] = { job_id: d.job_id, target, status: 'queued' };
        S.socket.emit('subscribe', { job_id: d.job_id });
        showProgress(d.job_id, target);
        refreshJobs();
    } catch (e) { alert('Failed: ' + e.message); btn.disabled = false; }
}

// ── Progress panel ─────────────────────────────────────────────────────────
function showProgress(jobId, target) {
    document.getElementById('empty-state').style.display = 'none';
    document.getElementById(`progress-${jobId}`)?.remove();
    const p = document.createElement('div');
    p.className = CLS.panel;
    p.id = `progress-${jobId}`;
    p.innerHTML = `
    <div class="${CLS.panelHdr}">
      <span class="text-accent">⚡</span>
      <span class="${CLS.panelTitle}">AUDITING: ${esc(target)}</span>
      <span id="ps-${jobId}" class="ml-auto font-mono text-[0.79em] text-muted">QUEUED</span>
    </div>
    <div class="${CLS.panelBody}">
      <div class="${CLS.progWrap}">
        <div class="${CLS.progLabel}">
          <span id="pm-${jobId}">Initializing…</span>
          <span id="pp-${jobId}">0%</span>
        </div>
        <div class="${CLS.progBar}"><div class="${CLS.progFill}" id="pf-${jobId}" style="width:0%"></div></div>
      </div>
      <div class="${CLS.progLog}" id="pl-${jobId}"></div>
    </div>`;
    document.getElementById('content').insertBefore(p, document.getElementById('content').firstChild);
}

function onProgress(d) {
    if (d.job_id !== S.activeJob) return;
    const f = document.getElementById(`pf-${d.job_id}`);
    const m = document.getElementById(`pm-${d.job_id}`);
    const p = document.getElementById(`pp-${d.job_id}`);
    const l = document.getElementById(`pl-${d.job_id}`);
    const s = document.getElementById(`ps-${d.job_id}`);
    if (f) f.style.width = d.progress + '%';
    if (m) m.textContent = d.message;
    if (p) p.textContent = d.progress + '%';
    if (s) s.textContent = d.stage.toUpperCase();
    if (l) {
        const line = document.createElement('div');
        line.className = `log-line ${d.stage === 'done' ? 'ok' : 'info'}`;
        line.textContent = `[${new Date().toLocaleTimeString()}] [${d.stage.toUpperCase()}] ${d.message}`;
        l.appendChild(line); l.scrollTop = l.scrollHeight;
    }
}

function onComplete(d) {
    document.getElementById('btn-audit').disabled = false;
    if (S.jobs[d.job_id]) { S.jobs[d.job_id].status = 'completed'; S.jobs[d.job_id].results = d.results; }
    refreshJobs(); showResults(d.job_id, d.results);
}

function onError(d) {
    document.getElementById('btn-audit').disabled = false;
    if (S.jobs[d.job_id]) S.jobs[d.job_id].status = 'failed';
    const l = document.getElementById(`pl-${d.job_id}`);
    if (l) { const e = document.createElement('div'); e.className = 'log-line err'; e.textContent = '[ERROR] ' + d.error; l.appendChild(e); }
    refreshJobs();
}

// ── Show Results ───────────────────────────────────────────────────────────
function showResults(jobId, results) {
    const vulns = results.vulnerabilities || {};
    const ai = results.ai_analysis || {};
    const scan = results.scan || {};
    const exploits = results.exploits || null;
    const cls = results.cls_compliance || {};
    const hosts = scan.hosts || [];
    const findings = vulns.findings || [];
    const riskScore = ai.risk_score || 0;
    const riskColor = riskScore >= 70 ? '#ff2d55' : riskScore >= 40 ? '#ff9500' : '#00ff88';

    // ── Score cards ──
    const scoreGrid = `
    <div class="${CLS.scoreGrid}">
      <div class="${CLS.sc} total"><div class="${CLS.scNum}" style="color:${riskColor}">${riskScore}</div><div class="${CLS.scLbl}">RISK SCORE</div></div>
      <div class="${CLS.sc} critical"><div class="${CLS.scNum}" style="color:#ff2d55">${vulns.critical || 0}</div><div class="${CLS.scLbl}">CRITICAL</div></div>
      <div class="${CLS.sc} high"><div class="${CLS.scNum}" style="color:#ff9500">${vulns.high || 0}</div><div class="${CLS.scLbl}">HIGH</div></div>
      <div class="${CLS.sc} medium"><div class="${CLS.scNum}" style="color:#ffd60a">${vulns.medium || 0}</div><div class="${CLS.scLbl}">MEDIUM</div></div>
      <div class="${CLS.sc} low"><div class="${CLS.scNum}" style="color:#00ff88">${vulns.low || 0}</div><div class="${CLS.scLbl}">LOW</div></div>
      <div class="${CLS.sc} total"><div class="${CLS.scNum}" style="color:#00d4ff">${hosts.length}</div><div class="${CLS.scLbl}">HOSTS</div></div>
    </div>
    <div class="flex gap-[7px] mb-3.5 flex-wrap items-center">
      <span class="font-mono text-[0.73em] text-muted">Confidence:</span>
      <span class="${CLS.conf.CONFIRMED}">✓ CONFIRMED ${vulns.confirmed || 0}</span>
      <span class="${CLS.conf.PROBABLE}">~ PROBABLE ${vulns.probable || 0}</span>
      <span class="${CLS.conf.POSSIBLE}">? POSSIBLE ${vulns.possible || 0}</span>
      <span class="font-mono text-[0.7em] text-muted">— Click row to expand evidence · 🔥 Generate Exploit uses your GPU</span>
    </div>`;

    // ── Findings rows ──
    let findRows = '';
    if (!findings.length) {
        findRows = `<tr><td colspan="6" class="text-center text-green py-5">✅ No vulnerabilities detected</td></tr>`;
    } else {
        findings.forEach((f, i) => {
            const conf = f.confidence || 'POSSIBLE';
            const nvdLink = f.nvd_url ? `<a class="${CLS.nvdLnk}" href="${esc(f.nvd_url)}" target="_blank">↗ NVD</a>` : '';
            const rationale = f.match_rationale
                ? `<div class="${CLS.rationaleBox}">🔍 Match rationale: ${esc(f.match_rationale)}</div>` : '';
            const affected = f.affected_products
                ? `<div class="${CLS.affectedBox}">Affected: ${esc(f.affected_products)}</div>` : '';
            const rawEv = (f.raw_evidence || []).map(e => `<div class="${CLS.evRaw}">${esc(e)}</div>`).join('');
            const steps = (f.verification_steps || []).map(s => `<div class="${CLS.evStep}">${esc(s)}</div>`).join('');
            const fpNote = f.false_positive_note
                ? `<div class="${CLS.fpBox}">⚠ False positive guidance: ${esc(f.false_positive_note)}</div>` : '';

            const storeKey = `${jobId}_${i}`;
            S.findings = S.findings || {};
            S.findings[storeKey] = {
                cve_id: f.cve_id, severity: f.severity, confidence: conf,
                description: f.description, ip: f.ip,
                matched_ports: f.matched_ports || [],
                affected_products: f.affected_products || '',
                patch: f.patch || '',
                raw_evidence: f.raw_evidence || [],
                cls_provision: f.cls_provision || ''
            };

            findRows += `
        <tr class="frow" onclick="toggleDetail('fd-${jobId}-${i}')">
          <td>
            <span class="${CLS.sev[f.severity] || CLS.sev.LOW}">${f.severity}</span><br>
            <span class="${CLS.conf[conf] || CLS.conf.LOW}" style="margin-top:3px;display:inline-block">${conf}</span>
          </td>
          <td>
            <span class="${CLS.cveCode}">${esc(f.cve_id || 'MISC')}</span>${nvdLink}<br>
            <span class="font-mono text-[0.7em] text-muted">CVSS ${f.cvss || 'N/A'}</span>
          </td>
          <td class="font-mono text-[0.81em]">${esc(f.ip || '')}</td>
          <td class="text-[0.84em]">${esc(f.description || '')}</td>
          <td class="${CLS.patchTxt}">${esc(f.patch || '')}</td>
          <td>
            <button class="${CLS.actionBtn}" onclick="event.stopPropagation();toggleDetail('fd-${jobId}-${i}')" id="evbtn-${jobId}-${i}">▼ Evidence</button>
            <button class="${CLS.exploitBtn}" onclick="event.stopPropagation();genExploit('${jobId}',${i})" id="xbtn-${jobId}-${i}">🔥 Generate Exploit</button>
          </td>
        </tr>
        <tr class="fdetail hidden" id="fd-${jobId}-${i}">
          <td colspan="6">
            <div class="${CLS.evDrawer}">
              ${rationale}${affected}
              ${rawEv ? `<div class="${CLS.evSection}"><div class="${CLS.evLabel}">Raw Evidence Captured</div>${rawEv}</div>` : ''}
              ${steps ? `<div class="${CLS.evSection}"><div class="${CLS.evLabel}">Human Verification Steps</div>${steps}</div>` : ''}
              ${fpNote}
            </div>
          </td>
        </tr>`;
        });
    }

    // ── Exploit validation tests ──
    let exploitTab = '';
    if (exploits?.tests?.length) {
        const rows = exploits.tests.map(t => `
      <tr>
        <td class="font-mono">${t.confirmed ? '✅' : '❌'} ${esc(t.test)}</td>
        <td class="font-mono">${esc(t.ip)}:${t.port}</td>
        <td><span class="${CLS.sev[t.severity] || CLS.sev.LOW}">${t.severity}</span></td>
        <td class="text-[0.82em]">${esc(t.detail)}</td>
      </tr>`).join('');
        exploitTab = `<div class="tab-panel" id="tab-exploits-${jobId}">
      <table class="ftable">
        <tr><th>Test</th><th>Target</th><th>Severity</th><th>Result</th></tr>
        ${rows}
      </table></div>`;
    }

    // ── AI Analysis ──
    const attackHtml = (ai.attack_paths || []).map(p => `<div class="${CLS.attackPath}">${esc(p)}</div>`).join('')
        || `<div class="text-muted">No attack chains identified</div>`;
    const recsHtml = (ai.recommendations || []).map(r => `<li class="my-1.5 font-mono text-[0.84em]">${esc(r)}</li>`).join('');
    const compHtml = (ai.compliance_notes || []).map(c => `<li class="my-1.5 font-mono text-[0.84em]">${esc(c)}</li>`).join('');
    const aiRaw = ai.raw_response
        ? `<div class="${CLS.aiResp}">${esc(ai.raw_response)}</div>`
        : `<div class="text-muted font-mono text-[0.84em]">Install Ollama and run <code>ollama pull llama3</code> to enable AI analysis on your RTX 4060.</div>`;

    // ── Static Analysis tab ──
    const staticData = results.static_analysis || null;
    const staticTab = staticData
        ? `<div class="tab-panel" id="tab-static-${jobId}">${buildStaticResultsHTML(staticData)}</div>`
        : '';

    // ── Build panel ──
    const panel = document.createElement('div');
    panel.className = CLS.panel;
    panel.id = `results-${jobId}`;
    panel.innerHTML = `
    <div class="${CLS.panelHdr}">
      <span class="text-green">✅</span>
      <span class="${CLS.panelTitle}">RESULTS: ${esc(results.target)}</span>
      <a href="/api/report/${jobId}?format=html" target="_blank"
        class="ml-auto text-accent text-[0.79em] font-mono no-underline hover:underline">📄 FULL REPORT</a>
    </div>
    <div class="${CLS.panelBody}">
      ${scoreGrid}
      <div class="tabs">
        <div class="tab active" onclick="switchTab('${jobId}','findings')">Vulnerabilities</div>
        <div class="tab" onclick="switchTab('${jobId}','cls')">CLS Network (L4) ★</div>
        ${staticData ? `<div class="tab" onclick="switchTab('${jobId}','static')">CLS Static (8 Provisions) ★</div>` : ''}
        <div class="tab" onclick="switchTab('${jobId}','ai')">AI Analysis</div>
        ${exploits ? `<div class="tab" onclick="switchTab('${jobId}','exploits')">Exploit Tests</div>` : ''}
        <div class="tab" onclick="switchTab('${jobId}','chat')">AI Chat</div>
      </div>

      <div class="tab-panel active" id="tab-findings-${jobId}">
        <table class="ftable">
          <tr><th>Severity / Confidence</th><th>CVE / ID</th><th>Host</th><th>Description</th><th>Patch</th><th>Actions</th></tr>
          ${findRows}
        </table>
      </div>

      <div class="tab-panel" id="tab-cls-${jobId}">${buildCLSPanel(cls)}</div>

      ${staticTab}

      <div class="tab-panel" id="tab-ai-${jobId}">
        <div class="mb-3.5">
          <div class="text-accent text-[0.84em] font-mono mb-[7px]">SUMMARY</div>
          <div class="text-[0.9em] leading-[1.6]">${esc(ai.summary || 'N/A')}</div>
        </div>
        <div class="mb-3.5">
          <div class="text-red text-[0.84em] font-mono mb-[7px]">ATTACK CHAINS</div>
          ${attackHtml}
        </div>
        <div class="mb-3.5">
          <div class="text-green text-[0.84em] font-mono mb-[7px]">RECOMMENDATIONS</div>
          <ul class="pl-4">${recsHtml}</ul>
        </div>
        <div class="mb-3.5">
          <div class="text-yellow text-[0.84em] font-mono mb-[7px]">COMPLIANCE NOTES</div>
          <ul class="pl-4">${compHtml}</ul>
        </div>
        <div>
          <div class="text-accent text-[0.84em] font-mono mb-[7px]">AI ENGINE (${esc(ai.model || 'built-in')})</div>
          ${aiRaw}
        </div>
      </div>

      ${exploitTab}

      <div class="tab-panel" id="tab-chat-${jobId}">
        <div class="flex flex-col gap-2.5" id="chat-msgs-${jobId}">
          <div class="${CLS.chatAI}">Ask me anything about this audit — vulnerabilities, attack chains, remediation, or CLS compliance.</div>
        </div>
        <div class="flex gap-2 mt-[11px]">
          <input class="flex-1 bg-bg border border-border2 text-text px-[11px] py-[9px] rounded-md font-mono text-[0.84em] outline-none focus:border-accent"
            id="chat-input-${jobId}" placeholder="Ask about this audit…"
            onkeydown="if(event.key==='Enter')sendChat('${jobId}')">
          <button class="bg-accent text-bg border-none rounded-md px-[15px] py-[9px] cursor-pointer font-bold font-ui hover:opacity-80"
            onclick="sendChat('${jobId}')">SEND</button>
        </div>
      </div>
    </div>`;

    const content = document.getElementById('content');
    document.getElementById(`results-${jobId}`)?.remove();
    document.getElementById(`progress-${jobId}`)?.remove();
    content.insertBefore(panel, content.firstChild);
    document.getElementById('empty-state').style.display = 'none';
}

// ── AI Exploit Generator ───────────────────────────────────────────────────
function openExploitModal(finding) {
    const backdrop = document.getElementById('xmodal-backdrop');
    const pre = document.getElementById('xmodal-pre');
    const meta = document.getElementById('xmodal-meta');
    const spin = document.getElementById('xmodal-spin');
    const title = document.getElementById('xmodal-title');
    pre.textContent = '';
    meta.textContent = `Finding: ${finding.cve_id || 'MISC'}  |  Target: ${finding.ip || 'unknown'}  |  Severity: ${finding.severity || '?'}  |  CLS §${finding.cls_provision || '?'}`;
    title.textContent = '🔥 AI Exploit Generator — Generating…';
    spin.style.display = 'inline-block';
    backdrop.classList.remove('hidden');
    backdrop.classList.add('flex');
    document.body.style.overflow = 'hidden';
}

function closeExploitModal(event) {
    if (event && event.target !== document.getElementById('xmodal-backdrop')) return;
    const backdrop = document.getElementById('xmodal-backdrop');
    backdrop.classList.add('hidden');
    backdrop.classList.remove('flex');
    document.body.style.overflow = '';
}

function copyExploitOutput() {
    const text = document.getElementById('xmodal-pre').textContent;
    if (!text) return;
    navigator.clipboard.writeText(text).then(() => {
        const btn = document.querySelector('#xmodal .bg-accent\\/10');
        const orig = btn.textContent;
        btn.textContent = '✅ Copied!';
        setTimeout(() => btn.textContent = orig, 2000);
    }).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
    });
}

async function genExploit(jobId, idx) {
    const storeKey = `${jobId}_${idx}`;
    const finding = (S.findings || {})[storeKey];
    if (!finding) { alert('Finding data not found — please re-run the audit.'); return; }

    const btn = document.getElementById(`xbtn-${jobId}-${idx}`);
    if (btn) { btn.disabled = true; btn.textContent = '⏳ Generating…'; }

    openExploitModal(finding);

    const pre = document.getElementById('xmodal-pre');
    const spin = document.getElementById('xmodal-spin');
    const title = document.getElementById('xmodal-title');

    pre.textContent = 'Sending to local AI model on your GPU…\n\nThis takes 15–60 seconds depending on model size.\nPlease wait — do not close this window.\n\n';

    const detail = document.getElementById(`fd-${jobId}-${idx}`);
    if (detail?.classList.contains('hidden')) {
        detail.classList.remove('hidden');
        const evBtn = document.getElementById(`evbtn-${jobId}-${idx}`);
        if (evBtn) evBtn.textContent = '▲ Hide';
    }

    try {
        const resp = await fetch('/api/ai/exploit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ finding, job_id: jobId })
        });
        if (!resp.ok) {
            const errText = await resp.text();
            pre.textContent = `Server error ${resp.status}:\n${errText}\n\nCheck that python backend/app.py is running.`;
            title.textContent = '🔥 AI Exploit Generator — Error';
            return;
        }
        const d = await resp.json();
        pre.textContent = d.exploit || d.error || 'No output received from AI engine.';
        title.textContent = '🔥 AI Exploit Generator — Complete';
    } catch (e) {
        pre.textContent = [
            `Network error: ${e.message}`, '',
            'Troubleshooting:',
            '1. Confirm backend is running:  python backend/app.py',
            '2. Confirm Ollama is running:   ollama serve',
            '3. Confirm model is installed:  ollama list',
            '   If empty, run:               ollama pull llama3',
        ].join('\n');
        title.textContent = '🔥 AI Exploit Generator — Connection Error';
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = '🔥 Generate Exploit'; }
        if (spin) spin.style.display = 'none';
    }
}

// ── Tabs ───────────────────────────────────────────────────────────────────
function switchTab(jobId, name) {
    const panel = document.getElementById(`results-${jobId}`);
    if (!panel) return;
    const names = ['findings', 'cls', 'static', 'ai', 'exploits', 'chat'].filter(n => document.getElementById(`tab-${n}-${jobId}`));
    panel.querySelectorAll('.tab').forEach((t, i) => t.classList.toggle('active', names[i] === name));
    names.forEach(n => { const el = document.getElementById(`tab-${n}-${jobId}`); if (el) el.classList.toggle('active', n === name); });
}

// ── Toggle evidence drawer ─────────────────────────────────────────────────
function toggleDetail(id) {
    const el = document.getElementById(id); if (!el) return;
    el.classList.toggle('hidden');
    const idx = id.split('-').pop();
    const jid = id.split('-').slice(1, -1).join('-');
    const btn = document.getElementById(`evbtn-${jid}-${idx}`);
    if (btn) btn.textContent = el.classList.contains('hidden') ? '▼ Evidence' : '▲ Hide';
}

// ── CLS Panel ──────────────────────────────────────────────────────────────
function buildCLSPanel(cls) {
    if (!cls?.provisions) return `<div class="text-muted font-mono p-5">CLS data not available.</div>`;
    const s = cls.summary || {}, pct = s.compliance_pct || 0;
    const gc = pct >= 80 ? '#00ff88' : pct >= 50 ? '#ff9500' : '#ff2d55';
    const order = { FAIL: 0, WARNING: 1, MANUAL: 2, PASS: 3 };
    const sorted = [...cls.provisions].sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9));
    const rows = sorted.map(p => {
        const lc = p.cls_level === 1 ? '#00d4ff' : p.cls_level === 2 ? '#ff9500' : '#8b949e';
        const issues = (p.issues || []).map(i => `<div class="prov-issue">${esc(i)}</div>`).join('');
        const evs = (p.evidence || []).map(e => `<div class="prov-ev">${esc(e)}</div>`).join('');
        const rems = (p.remediation || []).map(r => `<div class="prov-rem">${esc(r)}</div>`).join('');
        return `<div class="${CLS.provRow}">
      <div class="${CLS.provHdr}" onclick="toggleProv('${p.provision}')">
        <span class="${CLS.provId}">${p.provision}</span>
        <span class="${CLS.provTitle}">${esc(p.title)}</span>
        <span class="${CLS.provLvl}" style="color:${lc}">L${p.cls_level}</span>
        <span class="${CLS.res[p.result] || CLS.res.MANUAL}">${p.result}</span>
      </div>
      <div class="${CLS.provBodyCls}" id="prov-${p.provision.replace(/\./g, '_')}">
        ${issues ? `<div class="${CLS.provLbl}">ISSUES</div>${issues}` : ''}
        ${evs ? `<div class="${CLS.provLbl}">EVIDENCE</div>${evs}` : ''}
        ${rems ? `<div class="${CLS.provLbl}">REMEDIATION</div>${rems}` : ''}
        <div class="${CLS.clsRef}">${esc(p.reference || '')}</div>
      </div></div>`;
    }).join('');
    return `<div class="${CLS.clsGrid}">
    <div class="${CLS.clsStat}"><div class="${CLS.clsStatNum}" style="color:${gc}">${pct}%</div><div class="${CLS.clsStatLbl}">COMPLIANCE</div></div>
    <div class="${CLS.clsStat}"><div class="${CLS.clsStatNum}" style="color:#00ff88">${s.passed || 0}</div><div class="${CLS.clsStatLbl}">PASSED</div></div>
    <div class="${CLS.clsStat}"><div class="${CLS.clsStatNum}" style="color:#ff2d55">${s.failed || 0}</div><div class="${CLS.clsStatLbl}">FAILED</div></div>
    <div class="${CLS.clsStat}"><div class="${CLS.clsStatNum}" style="color:#ff9500">${s.warning || 0}</div><div class="${CLS.clsStatLbl}">WARNING</div></div>
    <div class="${CLS.clsStat}"><div class="${CLS.clsStatNum}" style="color:#8b949e">${s.manual || 0}</div><div class="${CLS.clsStatLbl}">MANUAL</div></div>
  </div>
  <div class="${CLS.gaugeBar}"><div class="${CLS.gaugeFill}" style="width:${pct}%;background:${gc}"></div></div>
  <div class="font-mono text-[0.77em] text-muted mb-3.5">
    Standard: ${esc(cls.standard || 'CLS(IoT) CCC SP-151-4 v1.2')}</div>
  ${rows}`;
}

function toggleProv(id) {
    const normalized = id.replace(/\./g, '_');
    const el = document.getElementById(`prov-${normalized}`);
    if (el) el.classList.toggle('open');
}

// ── AI Chat ────────────────────────────────────────────────────────────────
async function sendChat(jobId) {
    const inp = document.getElementById(`chat-input-${jobId}`);
    const msgs = document.getElementById(`chat-msgs-${jobId}`);
    const q = inp.value.trim(); if (!q) return;
    const um = document.createElement('div'); um.className = CLS.chatUser; um.textContent = q;
    msgs.appendChild(um); inp.value = ''; msgs.scrollTop = msgs.scrollHeight;
    const tm = document.createElement('div'); tm.className = CLS.chatAI; tm.textContent = 'Thinking…';
    msgs.appendChild(tm);
    try {
        const d = await (await fetch('/api/ai/query', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ question: q, job_id: jobId })
        })).json();
        tm.textContent = d.answer || 'No response';
    } catch (e) { tm.textContent = 'Error: ' + e.message; tm.style.color = '#ff2d55'; }
    msgs.scrollTop = msgs.scrollHeight;
}

// ── Job list ───────────────────────────────────────────────────────────────
async function refreshJobs() {
    try {
        const jobs = await (await fetch('/api/jobs')).json();
        const list = document.getElementById('job-list'); list.innerHTML = '';
        jobs.slice(0, 10).forEach(j => {
            const d = document.createElement('div');
            d.className = j.job_id === S.activeJob ? CLS.jobItemAct : CLS.jobItem;
            d.onclick = () => loadJob(j.job_id);
            d.innerHTML = `<div class="text-accent font-bold">${esc(j.target)}</div>
        <div><span class="${CLS.jobSt[j.status] || CLS.jobSt.queued}">${j.status.toUpperCase()}</span>
        <span class="text-muted text-[0.79em] ml-1.5">${new Date(j.started_at).toLocaleString()}</span></div>`;
            list.appendChild(d);
        });
    } catch { }
}

async function loadJob(jobId) {
    S.activeJob = jobId;
    const job = await (await fetch(`/api/audit/${jobId}`)).json();
    if (job.status === 'completed' && job.results) showResults(jobId, job.results);
    refreshJobs();
}

// ── Static Analysis Panel ──────────────────────────────────────────────────
function openStaticPanel() {
    document.getElementById('empty-state').style.display = 'none';
    document.getElementById('static-panel').style.display = 'block';
    document.getElementById('static-panel').scrollIntoView({ behavior: 'smooth' });
}

function boolVal(id) {
    const v = document.getElementById(id)?.value;
    if (v === 'true') return true;
    if (v === 'false') return false;
    return undefined;
}

function csvList(id) {
    const v = document.getElementById(id)?.value?.trim();
    if (!v) return [];
    return v.split(',').map(s => s.trim()).filter(Boolean);
}

function strVal(id) {
    return document.getElementById(id)?.value?.trim() || '';
}

async function runStaticAnalysis() {
    const btn = document.getElementById('sa-btn');
    const out = document.getElementById('sa-results');
    btn.disabled = true;
    btn.textContent = '⏳ Analysing…';
    out.innerHTML = '<div class="font-mono text-muted text-[0.82em]">Running analysis…</div>';

    const q = {
        force_password_change_on_init: boolVal('sa-force-pw-change'),
        password_generation_method: strVal('sa-pw-gen-method'),
        password_generation_location: strVal('sa-pw-gen-location'),
        sample_passwords: csvList('sa-sample-passwords'),
        public_info_references: csvList('sa-public-info'),
        has_anti_rollback: boolVal('sa-anti-rollback'),
        rollback_mechanism: strVal('sa-rollback-mechanism'),
        rejects_modified_firmware: boolVal('sa-rejects-modified'),
        firmware_integrity_check: strVal('sa-fw-integrity'),
        manual_update_rejection_tested: boolVal('sa-manual-update-tested'),
        update_trust_relationship_type: strVal('sa-trust-type'),
        update_crypto_algorithm: strVal('sa-update-algo'),
        hub_verifies_update: boolVal('sa-hub-verifies'),
        manual_update_uses_digital_signature: boolVal('sa-manual-sig'),
        stores_admin_password: document.getElementById('sa-stores-admin-pw')?.checked || false,
        stores_device_private_key: document.getElementById('sa-stores-device-key')?.checked || false,
        stores_root_encryption_key: document.getElementById('sa-stores-root-key')?.checked || false,
        sensitive_storage_mechanism: strVal('sa-storage-mechanism'),
        password_hash_algorithm: strVal('sa-hash-algo'),
        other_sensitive_parameters: csvList('sa-other-params'),
        has_hardcoded_unique_per_device_ids: boolVal('sa-has-hc-ids'),
        hardcoded_id_types: csvList('sa-hc-id-types'),
        hardcoded_id_tamper_mechanism: strVal('sa-hc-tamper'),
        has_hardcoded_critical_security_params: boolVal('sa-has-hc-csp'),
        hardcoded_params_not_in_operational_use: boolVal('sa-hc-not-in-use'),
        critical_params_unique_per_device: boolVal('sa-unique-per-device'),
        uses_shared_class_key: boolVal('sa-shared-key'),
        critical_params_generation_method: strVal('sa-csp-gen-method'),
        sample_key_hashes: csvList('sa-key-hashes'),
        device_transmits_no_personal_data: boolVal('sa-no-personal-data'),
        personal_data_transmitted: csvList('sa-pd-types'),
        personal_data_transmission_channels: csvList('sa-pd-channels'),
        personal_data_uses_tls: boolVal('sa-pd-tls'),
        personal_data_tls_version: strVal('sa-pd-tls-version'),
        personal_data_cipher_suite: strVal('sa-pd-cipher'),
        personal_data_encryption_algorithm: strVal('sa-pd-enc-algo'),
    };

    Object.keys(q).forEach(k => { if (q[k] === undefined) delete q[k]; });

    try {
        const resp = await fetch('/api/static/analyse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                firmware_path: strVal('sa-firmware-path') || null,
                questionnaire: q,
            })
        });
        const data = await resp.json();
        out.innerHTML = buildStaticResultsHTML(data);
    } catch (e) {
        out.innerHTML = `<div class="text-red font-mono text-[0.82em]">Error: ${esc(e.message)}</div>`;
    } finally {
        btn.disabled = false;
        btn.textContent = '🧪 RUN STATIC ANALYSIS';
    }
}

function buildStaticResultsHTML(data) {
    if (!data?.provisions) return '<div class="text-muted">No results.</div>';
    const s = data.summary || {};
    const pct = s.compliance_pct || 0;
    const gc = pct >= 80 ? '#00ff88' : pct >= 50 ? '#ff9500' : '#ff2d55';
    const order = { FAIL: 0, WARNING: 1, MANUAL: 2, PASS: 3 };
    const sorted = [...data.provisions].sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9));

    let fwSection = '';
    const fwf = data.fw_findings || [];
    if (fwf.length > 0) {
        const rows = fwf.map(f => `
      <tr>
        <td><span class="${CLS.sev[f.severity] || CLS.sev.LOW}">${esc(f.severity)}</span></td>
        <td class="font-mono text-[0.78em] text-accent">${esc(f.provision)}</td>
        <td class="text-[0.8em]">${esc(f.description)}</td>
        <td class="font-mono text-[0.73em] text-muted break-all">${esc((f.evidence || '').substring(0, 80))}</td>
      </tr>`).join('');
        fwSection = `
      <div class="mb-4">
        <div class="font-mono text-[0.75em] tracking-wide text-orange mb-2">⚠ FIRMWARE BINARY FINDINGS (${fwf.length})</div>
        <table class="ftable">
          <thead><tr><th>Severity</th><th>Provision</th><th>Description</th><th>Evidence</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
    } else if (data.firmware_path !== 'Not provided') {
        fwSection = `<div class="font-mono text-[0.78em] text-green mb-3">✓ Firmware binary analysis: no hard-coded secrets or weak crypto patterns detected</div>`;
    }

    const provRows = sorted.map(p => {
        const issues = (p.issues || []).map(i => `<div class="prov-issue">${esc(i)}</div>`).join('');
        const evs = (p.evidence || []).map(e => `<div class="prov-ev">${esc(e)}</div>`).join('');
        const rems = (p.remediation || []).map(r => `<div class="prov-rem">${esc(r)}</div>`).join('');
        return `<div class="${CLS.provRow}">
      <div class="${CLS.provHdr}" onclick="toggleProv('sa-${p.provision}')">
        <span class="${CLS.provId}">${esc(p.provision)}</span>
        <span class="${CLS.provTitle}">${esc(p.title)}</span>
        <span class="${CLS.provLvl}">L${p.cls_level}</span>
        <span class="${CLS.res[p.result] || CLS.res.MANUAL}">${p.result}</span>
      </div>
      <div class="${CLS.provBodyCls}" id="prov-sa-${p.provision.replace(/\./g, '_')}">
        ${issues ? `<div class="${CLS.provLbl}">ISSUES</div>${issues}` : ''}
        ${evs ? `<div class="${CLS.provLbl}">EVIDENCE</div>${evs}` : ''}
        ${rems ? `<div class="${CLS.provLbl}">REMEDIATION</div>${rems}` : ''}
        <div class="${CLS.clsRef}">${esc(p.reference || '')}</div>
      </div>
    </div>`;
    }).join('');

    return `
    <div class="${CLS.saGrid}">
      <div class="${CLS.saStat}"><div class="${CLS.saStatNum}" style="color:${gc}">${pct}%</div><div class="${CLS.saStatLbl}">COMPLIANCE</div></div>
      <div class="${CLS.saStat}"><div class="${CLS.saStatNum}" style="color:#00ff88">${s.passed || 0}</div><div class="${CLS.saStatLbl}">PASSED</div></div>
      <div class="${CLS.saStat}"><div class="${CLS.saStatNum}" style="color:#ff2d55">${s.failed || 0}</div><div class="${CLS.saStatLbl}">FAILED</div></div>
      <div class="${CLS.saStat}"><div class="${CLS.saStatNum}" style="color:#ff9500">${s.warning || 0}</div><div class="${CLS.saStatLbl}">WARNING</div></div>
      <div class="${CLS.saStat}"><div class="${CLS.saStatNum}" style="color:#8b949e">${s.manual || 0}</div><div class="${CLS.saStatLbl}">MANUAL</div></div>
    </div>
    <div class="${CLS.gaugeBar}"><div class="${CLS.gaugeFill}" style="width:${pct}%;background:${gc}"></div></div>
    <div class="font-mono text-[0.74em] text-muted mb-3.5">
      ${esc(data.standard || '')} — ${esc(data.analysed_at?.substring(0, 19) || '')}
      ${data.firmware_path && data.firmware_path !== 'Not provided' ? ' | Firmware: ' + esc(data.firmware_path) : ''}
    </div>
    ${fwSection}
    ${provRows}`;
}

// ── Init ───────────────────────────────────────────────────────────────────
initSocket(); checkStatus();
setInterval(checkStatus, 10000); setInterval(refreshJobs, 5000);