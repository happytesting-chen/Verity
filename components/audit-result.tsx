import clsx from 'clsx'
import Link from 'next/link'
import { Fragment, useEffect, useState } from 'react'
import {
  confidenceClassName,
  esc,
  order,
  resultClassName,
  severityClassName,
  toggleProv,
} from '@/utils/helpers'
import { AuditJob, Finding, StoredFinding } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { StaticAnalysisResult } from '@/components/static-analysis-result'
import { Sp151Result } from '@/components/sp151-result'
import { Navbar, NavbarItem, NavbarSection } from '@/components/navbar'
import { Badge } from '@/components/badge'

interface AuditResultProps {
  job: AuditJob
  openExploitModal: (finding: StoredFinding) => void
  onDelete?: () => void
}

enum TAB {
  FINDINGS = 'findings',
  CLS = 'cls',
  STATIC = 'static',
  SP151 = 'sp151',
  AI = 'ai',
  EXPLOIT = 'exploits',
  CHAT = 'chat',
}

export const AuditResult = ({ job, openExploitModal, onDelete }: AuditResultProps) => {
  const [activeTab, setActiveTab] = useState<TAB>(TAB.FINDINGS)
  const [deleting, setDeleting] = useState(false)

  async function handleDelete() {
    if (!confirm(`Delete audit result for ${job.target}?`)) {
      return
    }
    setDeleting(true)
    try {
      await fetch(`/api/audit/${job.job_id}`, { method: 'DELETE' })
      onDelete?.()
    } finally {
      setDeleting(false)
    }
  }

  const jobId = job.job_id
  const vulns = job.results?.vulnerabilities || {}
  const ai = job.results?.ai_analysis || {}
  const scan = job.results?.scan || {}
  const exploits = job.results?.exploits || null
  const cls = job.results?.cls_compliance || {}
  const cls_summary = cls.summary || {}
  const pct = cls_summary.compliance_pct || 0
  const staticData = job.results?.static_analysis || null
  const hosts = scan.hosts || []
  const findings = vulns.findings || []
  const riskScore = ai.risk_score || 0
  const riskColor = riskScore >= 70 ? 'red' : riskScore >= 40 ? 'orange' : 'green'

  // SP-151-5 checks — present if the corresponding options were provided
  const sp151Keys = [
    'ps2',
    'ps3',
    'ps4',
    'fw2',
    'fw3',
    'fu1',
    'fu2',
    'fu3',
    'fu4',
    'fu5',
    'co1',
    'co2',
    'co3',
    'co4_co5',
    'cp1',
    'cp2',
    'cp3_cp4',
    'cp5',
    'cp6',
    'cp7',
    'au1',
    'au2_au3_au4',
    'au5',
    'au6',
    'ma1',
    'ma2',
    'ma3',
    'ma4',
    'ma5',
    'ma6',
    'oa1',
    'oa2',
    'oa3',
    'oa4',
    'oa5',
  ] as const
  const hasSp151 = job.results && sp151Keys.some((k) => k in job.results!)

  useEffect(() => {
    setActiveTab(TAB.FINDINGS)
  }, [job])

  // ── Tabs ───────────────────────────────────────────────────────────────────
  const switchTab = (tab: TAB) => {
    if (activeTab !== tab) {
      setActiveTab(tab)
    }
  }

  // ── Toggle evidence drawer ─────────────────────────────────────────────────
  function toggleDetail(id: string): void {
    const el = document.getElementById(id)
    if (!el) {
      return
    }
    el.classList.toggle('hidden')
    const idx = id.split('-').pop()
    const jid = id.split('-').slice(1, -1).join('-')
    const btn = document.getElementById(`evbtn-${jid}-${idx}`)
    if (btn) {
      btn.textContent = el.classList.contains('hidden') ? '▼ Evidence' : '▲ Hide'
    }
  }

  async function genExploit(finding: Finding, idx: number): Promise<void> {
    if (!finding) {
      alert('Finding data not found — please re-run the audit.')
      return
    }

    const btn = document.getElementById(
      `xbtn-${jobId}-${idx}`
    ) as HTMLButtonElement | null
    if (btn) {
      btn.disabled = true
      btn.textContent = '⏳ Generating…'
    }

    openExploitModal(finding as StoredFinding)

    const pre = document.getElementById('xmodal-pre')!
    const spin = document.getElementById('xmodal-spin') as HTMLElement | null
    const title = document.getElementById('xmodal-title')!

    pre.textContent =
      'Sending to local AI model on your GPU…\n\nThis takes 15–60 seconds depending on model size.\nPlease wait — do not close this window.\n\n'

    const detail = document.getElementById(`fd-${jobId}-${idx}`)
    if (detail?.classList.contains('hidden')) {
      detail.classList.remove('hidden')
      const evBtn = document.getElementById(`evbtn-${jobId}-${idx}`)
      if (evBtn) {
        evBtn.textContent = '▲ Hide'
      }
    }

    try {
      const resp = await fetch('/api/ai/exploit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ finding, job_id: jobId }),
      })
      if (!resp.ok) {
        const errText = await resp.text()
        pre.textContent = `Server error ${resp.status}:\n${errText}\n\nCheck that python backend/app.py is running.`
        title.textContent = '🔥 AI Exploit Generator — Error'
        return
      }
      const d: { exploit?: string; error?: string } = await resp.json()
      pre.textContent = d.exploit || d.error || 'No output received from AI engine.'
      title.textContent = '🔥 AI Exploit Generator — Complete'
    } catch (e) {
      pre.textContent = [
        `Network error: ${(e as Error).message}`,
        '',
        'Troubleshooting:',
        '1. Confirm backend is running:  python backend/app.py',
        '2. Confirm Ollama is running:   ollama serve',
        '3. Confirm model is installed:  ollama list',
        '   If empty, run:               ollama pull llama3',
      ].join('\n')
      title.textContent = '🔥 AI Exploit Generator — Connection Error'
    } finally {
      if (btn) {
        btn.disabled = false
        btn.textContent = '🔥 Generate Exploit'
      }
      if (spin) {
        spin.style.display = 'none'
      }
    }
  }

  // ── AI Chat ────────────────────────────────────────────────────────────────
  async function sendChat(jobId: string): Promise<void> {
    const inp = document.getElementById(`chat-input-${jobId}`) as HTMLInputElement
    const msgs = document.getElementById(`chat-msgs-${jobId}`)!
    const q = inp.value.trim()
    if (!q) {
      return
    }
    const um = document.createElement('div')
    um.className =
      'px-[13px] py-2.25 rounded-md font-mono text-[0.81em] leading-[1.6] bg-accent/[0.08] border border-accent/[0.15] text-accent'
    um.textContent = q
    msgs.appendChild(um)
    inp.value = ''
    msgs.scrollTop = msgs.scrollHeight
    const tm = document.createElement('div')
    tm.className =
      'px-[13px] py-2.25 rounded-md font-mono text-[0.81em] leading-[1.6] bg-surface2 border border-border'
    tm.textContent = 'Thinking…'
    msgs.appendChild(tm)
    try {
      const d: { answer?: string } = await (
        await fetch('/api/ai/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ question: q, job_id: jobId }),
        })
      ).json()
      tm.textContent = d.answer || 'No response'
    } catch (e) {
      tm.textContent = 'Error: ' + (e as Error).message
      ;(tm as HTMLElement).style.color = '#ff2d55'
    }
    msgs.scrollTop = msgs.scrollHeight
  }

  return (
    <div
      id={`results-${jobId}`}
      className="bg-surface border-border mb-5 rounded-lg border"
    >
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <span className="text-green">✅</span>
        <span className="text-base font-bold tracking-wide text-white">
          RESULTS: {esc(job.target)}
        </span>
        <Link
          href={`/api/report/${jobId}?format=html`}
          target="_blank"
          className="text-accent ml-auto font-mono text-[0.79em] no-underline hover:underline"
        >
          📄 FULL REPORT
        </Link>
        <button
          onClick={handleDelete}
          disabled={deleting}
          className="font-mono text-[0.79em] text-red-400 hover:underline disabled:opacity-50"
        >
          🗑 DELETE
        </button>
      </div>
      <div className="p-5">
        <div className="mb-3.5 grid grid-cols-[repeat(auto-fit,minmax(95px,1fr))] gap-2.75">
          <ScoreCard score={riskScore} label="RISK SCORE" color={riskColor} />
          <ScoreCard score={vulns.critical || 0} label="CRITICAL" color="red" />
          <ScoreCard score={vulns.high || 0} label="HIGH" color="orange" />
          <ScoreCard score={vulns.medium || 0} label="MEDIUM" color="yellow" />
          <ScoreCard score={vulns.low || 0} label="LOW" color="green" />
          <ScoreCard score={hosts.length} label="HOSTS" color="accent" />
        </div>
        <div className="mb-3.5 flex flex-wrap items-center gap-1.75">
          <span className="text-muted font-mono text-[0.73em]">Confidence:</span>
          <Badge className="font-semibold" color="red" outline>
            ✓ CONFIRMED {vulns.confirmed || 0}
          </Badge>
          <Badge className="font-semibold" color="orange" outline>
            ~ PROBABLE {vulns.probable || 0}
          </Badge>
          <Badge className="font-semibold" color="yellow" outline>
            ? POSSIBLE {vulns.possible || 0}
          </Badge>
          <span className="text-muted font-mono text-[0.7em]">
            — Click row to expand evidence · 🔥 Generate Exploit uses your GPU
          </span>
        </div>

        <Navbar className="border-border mb-4 border-b">
          <NavbarSection className="max-lg:hidden">
            <NavbarItem
              current={activeTab === TAB.FINDINGS}
              onClick={() => switchTab(TAB.FINDINGS)}
            >
              Vulnerabilities
            </NavbarItem>
            <NavbarItem
              current={activeTab === TAB.CLS}
              onClick={() => switchTab(TAB.CLS)}
            >
              CLS Network (L4) ★
            </NavbarItem>
            {staticData && (
              <NavbarItem
                current={activeTab === TAB.STATIC}
                onClick={() => switchTab(TAB.STATIC)}
              >
                CLS Static (8 Provisions) ★
              </NavbarItem>
            )}
            {hasSp151 && (
              <NavbarItem
                current={activeTab === TAB.SP151}
                onClick={() => switchTab(TAB.SP151)}
              >
                SP-151-5 Tests ★
              </NavbarItem>
            )}
            <NavbarItem
              current={activeTab === TAB.AI}
              onClick={() => switchTab(TAB.AI)}
            >
              AI Analysis
            </NavbarItem>
            {exploits && (
              <NavbarItem
                current={activeTab === TAB.EXPLOIT}
                onClick={() => switchTab(TAB.EXPLOIT)}
              >
                Exploit Tests
              </NavbarItem>
            )}
            <NavbarItem
              current={activeTab === TAB.CHAT}
              onClick={() => switchTab(TAB.CHAT)}
            >
              AI Chat
            </NavbarItem>
          </NavbarSection>
        </Navbar>

        {/** ── Findings Panel ────────────────────────────────────────────────────────────── */}
        <div className={clsx(activeTab === TAB.FINDINGS ? 'block' : 'hidden')}>
          <table className="ftable">
            <thead>
              <tr>
                <th>Severity / Confidence</th>
                <th>CVE / ID</th>
                <th>Host</th>
                <th>Description</th>
                <th>Patch</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {findings.length === 0 || (
                <tr>
                  <td colSpan={6} className="text-green py-5 text-center">
                    ✅ No vulnerabilities detected
                  </td>
                </tr>
              )}
              {findings &&
                findings.map((f, i) => {
                  const conf = f.confidence || 'POSSIBLE'

                  return (
                    <Fragment key={i}>
                      <tr
                        className="frow"
                        onClick={() => toggleDetail(`fd-${jobId}-${i}`)}
                      >
                        <td>
                          <span
                            className={
                              severityClassName[f.severity] || severityClassName.LOW
                            }
                          >
                            {f.severity}
                          </span>
                          <br />
                          <span
                            className={clsx(
                              'mt-0.75 inline-block',
                              confidenceClassName[conf] || confidenceClassName.LOW
                            )}
                          >
                            {conf}
                          </span>
                        </td>
                        <td>
                          <span className="bg-bg rounded px-1.5 py-0.5 font-mono text-[0.84em] whitespace-nowrap text-[#79c0ff]">
                            {esc(f.cve_id || 'MISC')}
                          </span>
                          {f.nvd_url && (
                            <a
                              className="text-accent ml-1.5 font-mono text-[0.74em] no-underline hover:underline"
                              href={esc(f.nvd_url)}
                              target="_blank"
                            >
                              ↗ NVD
                            </a>
                          )}
                          <br />
                          <span className="text-muted font-mono text-[0.7em]">
                            CVSS {f.cvss || 'N/A'}
                          </span>
                        </td>
                        <td className="font-mono text-[0.81em]">{esc(f.ip || '')}</td>
                        <td className="text-[0.84em]">{esc(f.description || '')}</td>
                        <td className="${CLS.patchTxt}">{esc(f.patch || '')}</td>
                        <td>
                          <button
                            id={`evbtn-${jobId}-${i}`}
                            className="border-border2 text-muted hover:border-accent hover:text-accent m-px cursor-pointer rounded border bg-transparent px-2.25 py-0.75 font-mono text-[0.73em] whitespace-nowrap transition-all"
                            onClick={(e) => {
                              e.stopPropagation()
                              toggleDetail(`fd-${jobId}-${i}`)
                            }}
                          >
                            ▼ Evidence
                          </button>
                          <button
                            id={`xbtn-${jobId}-${i}`}
                            className="border-red/40 text-red hover:bg-red/10 hover:border-red m-px cursor-pointer rounded border bg-transparent px-2.25 py-0.75 font-mono text-[0.73em] whitespace-nowrap transition-all disabled:cursor-not-allowed disabled:opacity-40"
                            onClick={(e) => {
                              e.stopPropagation()
                              genExploit(f, i)
                            }}
                          >
                            🔥 Generate Exploit
                          </button>
                        </td>
                      </tr>
                      <tr className="fdetail hidden" id={`fd-${jobId}-${i}`}>
                        <td colSpan={6}>
                          <div className="bg-bg border-border2 border-l-[3px] p-[14px_18px]">
                            {f.match_rationale && (
                              <div className="text-text bg-accent/5 border-accent/15 mb-2.25 rounded border px-2.75 py-1.75 font-mono text-[0.79em]">
                                🔍 Match rationale: {esc(f.match_rationale)}
                              </div>
                            )}
                            {f.affected_products && (
                              <div className="text-muted bg-surface mb-2.25 rounded px-2.25 py-1.25 font-mono text-[0.77em]">
                                Affected: {esc(f.affected_products)}
                              </div>
                            )}
                            {f.raw_evidence && (
                              <div className="mb-3">
                                <div className="text-muted mb-1.5 font-mono text-[0.66em] tracking-[2px] uppercase">
                                  Raw Evidence Captured
                                </div>
                                {f.raw_evidence.map((ev, ev_i) => (
                                  <div
                                    key={ev_i}
                                    className="bg-surface border-accent my-0.5 rounded-[3px] border-l-2 px-2 py-0.75 font-mono text-[0.77em] break-all text-[#79c0ff]"
                                  >
                                    {esc(ev)}
                                  </div>
                                ))}
                              </div>
                            )}
                            {f.verification_steps && (
                              <div className="mb-3">
                                <div className="text-muted mb-1.5 font-mono text-[0.66em] tracking-[2px] uppercase">
                                  Human Verification Steps
                                </div>
                                {f.verification_steps.map((vs, vs_i) => (
                                  <div
                                    key={vs_i}
                                    className="text-text bg-surface border-green my-0.5 rounded-[3px] border-l-2 px-2 py-0.75 font-mono text-[0.77em] break-all"
                                  >
                                    {esc(vs)}
                                  </div>
                                ))}
                              </div>
                            )}
                            {f.false_positive_note && (
                              <div className="text-orange bg-orange/5 border-orange/20 mt-1.75 rounded border px-2.25 py-1.25 font-mono text-[0.75em]">
                                ⚠ False positive guidance: {esc(f.false_positive_note)}
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    </Fragment>
                  )
                })}
            </tbody>
          </table>
        </div>

        {/** ── CLS Panel ────────────────────────────────────────────────────────────── */}
        <div className={clsx(activeTab === TAB.CLS ? 'block' : 'hidden')}>
          {!cls?.provisions && (
            <div className="text-muted p-5 font-mono">CLS data not available.</div>
          )}
          {cls?.provisions && (
            <>
              <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
                <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
                  <div
                    className={clsx(
                      'text-[1.9em] font-bold',
                      pct >= 80 ? 'text-green' : pct >= 50 ? 'text-orange' : 'text-red'
                    )}
                  >
                    {pct}%
                  </div>
                  <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                    COMPLIANCE
                  </div>
                </div>
                <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
                  <div className="text-green text-[1.9em] font-bold">
                    {cls_summary.passed || 0}
                  </div>
                  <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                    PASSED
                  </div>
                </div>
                <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
                  <div className="text-red text-[1.9em] font-bold">
                    {cls_summary.failed || 0}
                  </div>
                  <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                    FAILED
                  </div>
                </div>
                <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
                  <div className="text-orange text-[1.9em] font-bold">
                    {cls_summary.warning || 0}
                  </div>
                  <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                    WARNING
                  </div>
                </div>
                <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
                  <div className="text-muted text-[1.9em] font-bold">
                    {cls_summary.manual || 0}
                  </div>
                  <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
                    MANUAL
                  </div>
                </div>
              </div>
              <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
                <div
                  className={clsx(
                    'h-full rounded transition-[width] duration-1000',
                    `w-[${pct}]`,
                    pct >= 80 ? 'bg-green' : pct >= 50 ? 'bg-orange' : 'bg-red'
                  )}
                ></div>
              </div>
              <div className="text-muted mb-3.5 font-mono text-[0.77em]">
                Standard: {esc(cls.standard || 'CLS(IoT) CCC SP-151-4 v1.2')}
              </div>
            </>
          )}
          {cls?.provisions &&
            [...cls.provisions]
              .sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9))
              .map((_provision) => {
                return (
                  <div
                    key={_provision.provision}
                    className="border-border mb-1.75 overflow-hidden rounded-md border"
                  >
                    <div
                      className="bg-surface2 hover:bg-accent/5 flex cursor-pointer items-center gap-2.25 px-3.25 py-2.25 transition-colors"
                      onClick={() => toggleProv(_provision.provision)}
                    >
                      <span className="text-accent min-w-12.5 font-mono text-[0.84em]">
                        {_provision.provision}
                      </span>
                      <span className="flex-1 text-[0.86em] font-semibold">
                        {esc(_provision.title)}
                      </span>
                      <span
                        className={clsx(
                          'font-mono text-[0.7em]',
                          _provision.cls_level === 1
                            ? 'text-accent'
                            : _provision.cls_level === 2
                              ? 'text-orange'
                              : 'text-muted'
                        )}
                      >
                        L{_provision.cls_level}
                      </span>
                      <span
                        className={
                          resultClassName[_provision.result] || resultClassName.MANUAL
                        }
                      >
                        {_provision.result}
                      </span>
                    </div>
                    <div
                      className="border-border bg-bg prov-body border-t p-[11px_15px]"
                      id={`prov-${_provision.provision.replace(/\./g, '_')}`}
                    >
                      {_provision.issues && (
                        <>
                          <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                            ISSUES
                          </div>
                          {_provision.issues.map((_issue) => (
                            <div key={esc(_issue)} className="prov-issue">
                              {esc(_issue)}
                            </div>
                          ))}
                        </>
                      )}
                      {_provision.evidence && (
                        <>
                          <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                            EVIDENCE
                          </div>
                          {_provision.evidence.map((_evidence) => (
                            <div key={esc(_evidence)} className="prov-ev">
                              {esc(_evidence)}
                            </div>
                          ))}
                        </>
                      )}
                      {_provision.remediation && (
                        <>
                          <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
                            REMEDIATION
                          </div>
                          {_provision.remediation.map((_remediation) => (
                            <div key={esc(_remediation)} className="prov-rem">
                              {esc(_remediation)}
                            </div>
                          ))}
                        </>
                      )}
                      <div className="text-muted mt-1.5 font-mono text-[0.73em] italic">
                        {esc(_provision.reference || '')}
                      </div>
                    </div>
                  </div>
                )
              })}
        </div>

        {/* Static Analysis Tab */}
        {staticData && (
          <div className={clsx(activeTab === TAB.STATIC ? 'block' : 'hidden')}>
            {staticData?.provisions ? (
              <StaticAnalysisResult data={staticData} />
            ) : (
              <div className="text-muted">No results.</div>
            )}
          </div>
        )}

        {hasSp151 && job.results && (
          <div className={clsx(activeTab === TAB.SP151 ? 'block' : 'hidden')}>
            <Sp151Result results={job.results} />
          </div>
        )}

        <div className={clsx(activeTab === TAB.AI ? 'block' : 'hidden')}>
          <div className="mb-3.5">
            <div className="text-accent mb-1.75 font-mono text-[0.84em]">SUMMARY</div>
            <div className="text-[0.9em] leading-[1.6]">{esc(ai.summary || 'N/A')}</div>
          </div>
          <div className="mb-3.5">
            <div className="text-red mb-1.75 font-mono text-[0.84em]">
              ATTACK CHAINS
            </div>
            {ai.attack_paths ? (
              ai.attack_paths.map((p) => (
                <div
                  key={esc(p)}
                  className={clsx(
                    'before:content-["⚡ "] text-red',
                    'bg-red/5 border-red/20 attack-path my-1.5 rounded-md border px-3.75 py-2.75 font-mono text-[0.81em]'
                  )}
                >
                  {esc(p)}
                </div>
              ))
            ) : (
              <div className="text-muted">No attack chains identified</div>
            )}
          </div>
          <div className="mb-3.5">
            <div className="text-green mb-1.75 font-mono text-[0.84em]">
              RECOMMENDATIONS
            </div>
            <ul className="pl-4">
              {(ai.recommendations || []).map((r) => (
                <li key={esc(r)} className="my-1.5 font-mono text-[0.84em]">
                  {esc(r)}
                </li>
              ))}
            </ul>
          </div>
          <div className="mb-3.5">
            <div className="text-yellow mb-1.75 font-mono text-[0.84em]">
              COMPLIANCE NOTES
            </div>
            <ul className="pl-4">
              {(ai.compliance_notes || []).map((c) => (
                <li key={c} className="my-1.5 font-mono text-[0.84em]">
                  {esc(c)}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <div className="text-accent mb-1.75 font-mono text-[0.84em]">
              AI ENGINE (${esc(ai.model || 'built-in')})
            </div>
            {ai.raw_response ? (
              <div className="bg-bg border-border text-text max-h-120 overflow-y-auto rounded-md border p-3.5 font-mono text-[0.81em] leading-[1.7] wrap-break-word whitespace-pre-wrap">
                {esc(ai.raw_response)}
              </div>
            ) : (
              <div className="text-muted font-mono text-[0.84em]">
                Install Ollama and run <code>ollama pull llama3</code> to enable AI
                analysis on your RTX 4060.
              </div>
            )}
          </div>
        </div>

        {/** ── Exploit validation tests ── */}
        {exploits?.tests?.length && (
          <div className={clsx(activeTab === TAB.EXPLOIT ? 'block' : 'hidden')}>
            <table className="ftable">
              <tr>
                <th>Test</th>
                <th>Target</th>
                <th>Severity</th>
                <th>Result</th>
              </tr>
              {exploits.tests.map((t) => (
                <tr key={t.test}>
                  <td className="font-mono">
                    {t.confirmed ? '✅' : '❌'} ${esc(t.test)}
                  </td>
                  <td className="font-mono">
                    {esc(t.ip)}:${t.port}
                  </td>
                  <td>
                    <span
                      className={severityClassName[t.severity] || severityClassName.LOW}
                    >
                      {t.severity}
                    </span>
                  </td>
                  <td className="text-[0.82em]">{esc(t.detail)}</td>
                </tr>
              ))}
            </table>
          </div>
        )}

        <div className={clsx(activeTab === TAB.CHAT ? 'block' : 'hidden')}>
          <div className="flex flex-col gap-2.5" id={`chat-msgs-${jobId}`}>
            <div className="bg-surface2 border-border rounded-md border px-3.25 py-2.25 font-mono text-[0.81em] leading-[1.6]">
              Ask me anything about this audit — vulnerabilities, attack chains,
              remediation, or CLS compliance.
            </div>
          </div>
          <div className="mt-2.75 flex gap-2">
            <input
              className="bg-bg border-border2 text-text focus:border-accent flex-1 rounded-md border px-2.75 py-2.25 font-mono text-[0.84em] outline-none"
              id={`chat-input-${jobId}`}
              placeholder="Ask about this audit…"
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  sendChat(jobId)
                }
              }}
            />
            <button
              className="bg-accent text-bg cursor-pointer rounded-md border-none px-3.75 py-2.25 font-sans font-bold hover:opacity-80"
              onClick={() => sendChat(jobId)}
            >
              SEND
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
