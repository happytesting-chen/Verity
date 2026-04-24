import clsx from 'clsx'
import Link from 'next/link'
import { useEffect, useState } from 'react'
import {
  complianceColor,
  esc,
  order,
  resultClassName,
  toggleProv,
} from '@/utils/helpers'
import { AuditJob, AuditResults, RESULT, SP151Check } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { StaticAnalysisResult } from '@/components/static-analysis-result'
import { Sp151Result } from '@/components/sp151-result'
import { Navbar, NavbarDivider, NavbarItem, NavbarSection } from '@/components/navbar'

interface AuditResultProps {
  job: AuditJob
  onDelete?: () => void
}

enum TAB {
  CLS = 'cls',
  STATIC = 'static',
  SP151 = 'SP151',
  AI = 'ai',
  EXPLOIT = 'exploits',
  CHAT = 'chat',
}

export const AuditResult = ({ job, onDelete }: AuditResultProps) => {
  const [activeTab, setActiveTab] = useState<TAB>(TAB.CLS)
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
  const cls = job.results?.cls_compliance || {}
  const staticData = job.results?.static_analysis || null
  const cls_summary = cls.summary || {}
  const ai = job.results?.ai_analysis || {}

  // MTS checks — present if the corresponding options were provided
  const mtsKeys = [
    'mts_2_2_1_open_ports',
    'mts_2_2_2_known_exploits',
    'mts_2_3_1_firmware_retrieval',
    'mts_2_3_2_account_audit',
    'mts_2_3_3_process_audit',
    'mts_2_4_1_channel_security',
    'mts_2_4_2_downgrade_protection',
    'mts_2_4_3_signature_verify',
    'mts_2_4_4_tampered_firmware',
    'mts_2_4_5_firmware_encryption',
    'mts_2_5_1_secure_protocols',
    'mts_2_5_2_mgmt_encryption',
    'mts_2_5_3_tls_quality',
    'mts_2_5_4_telemetry',
    'mts_2_6_1_endpoint_discovery',
    'mts_2_6_2_auth_bypass',
    'mts_2_6_3_sql_injection',
    'mts_2_6_4_command_injection',
    'mts_2_6_5_session_security',
    'mts_2_6_6_xss',
    'mts_2_7_1_mobile_app_binary',
    'mts_2_7_2_mobile_app_data_storage',
    'mts_2_7_3_mobile_app_network_security',
    'mts_2_7_4_mobile_app_authentication',
    'mts_2_7_5_mobile_app_platform_interaction',
    'mts_2_7_6_mobile_app_code_quality',
    'mts_2_8_1_brute_force',
    'mts_2_8_3_breach_corpus',
    'mts_2_9_1_physical_tamper_resistance',
    'mts_2_9_2_sca_and_fault_injection',
    'mts_2_9_3_jtag_uart_debug_port_testing',
    'mts_2_9_4_unnecessary_exposed_physical_interfaces',
    'mts_2_9_5_usb_attack_surface_testing',
    'mts_2_10_1_wps_pin',
    'mts_2_10_2_disabled_services',
    'mts_2_10_3_password_complexity',
    'mts_2_10_4_wlan_isolation',
  ] as const
  const hasMTS = job.results && mtsKeys.some((k) => k in job.results!)

  const results = job.results
  let sp151_stats: Record<RESULT, number> = {
    PASS: 0,
    FAIL: 0,
    WARNING: 0,
    MANUAL: 0,
  }

  if (results) {
    sp151_stats = mtsKeys.reduce((acc, k) => {
      if (k in results) {
        const check = results[k as keyof AuditResults] as SP151Check
        acc[check.result] = (acc[check.result] || 0) + 1
      }
      return acc
    }, sp151_stats)
  }

  const cls_pct = cls_summary.compliance_pct || 0

  const static_summary = staticData?.summary
  const overall_stats: Record<string, number> = {
    passed:
      sp151_stats.PASS + (cls_summary.passed ?? 0) + (static_summary?.passed ?? 0),
    failed:
      sp151_stats.FAIL + (cls_summary.failed ?? 0) + (static_summary?.failed ?? 0),
    warning:
      sp151_stats.WARNING +
      (cls_summary.warning ?? 0) +
      (static_summary?.warning ?? 0) +
      0,
    manual:
      sp151_stats.MANUAL + (cls_summary.manual ?? 0) + (static_summary?.manual ?? 0),
  }
  overall_stats['total'] = Object.values(overall_stats).reduce(
    (sum, val) => sum + val,
    0
  )
  overall_stats['percentage'] =
    overall_stats.total > 0 ? (overall_stats.passed / overall_stats.total) * 100 : 0

  useEffect(() => {
    setActiveTab(TAB.CLS)
  }, [job])

  // ── Tabs ───────────────────────────────────────────────────────────────────
  const switchTab = (tab: TAB) => {
    if (activeTab !== tab) {
      setActiveTab(tab)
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
          <ScoreCard
            score={`${overall_stats.percentage.toFixed(1)}%`}
            label="COMPLIANCE"
            color={complianceColor(overall_stats.percentage)}
          />
          <ScoreCard score={overall_stats.passed} label="PASSED" color="green" />
          <ScoreCard score={overall_stats.failed} label="FAILED" color="red" />
          <ScoreCard score={overall_stats.warning} label="WARNING" color="orange" />
          <ScoreCard score={overall_stats.manual} label="MANUAL" color="muted" />
          <ScoreCard score={overall_stats.total} label="TOTAL" color="accent" />
        </div>

        <Navbar className="border-border mb-4 border-b">
          <NavbarSection className="max-lg:hidden">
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
            {hasMTS && (
              <NavbarItem
                current={activeTab === TAB.SP151}
                onClick={() => switchTab(TAB.SP151)}
              >
                CLS SP151-5 MTS Level 4 ★
              </NavbarItem>
            )}
            <NavbarDivider />
            <NavbarItem
              current={activeTab === TAB.AI}
              onClick={() => switchTab(TAB.AI)}
            >
              AI Analysis
            </NavbarItem>
            <NavbarItem
              current={activeTab === TAB.CHAT}
              onClick={() => switchTab(TAB.CHAT)}
            >
              AI Chat
            </NavbarItem>
          </NavbarSection>
        </Navbar>

        {/** ── CLS Panel ────────────────────────────────────────────────────────────── */}
        <div className={clsx(activeTab === TAB.CLS ? 'block' : 'hidden')}>
          {!cls?.provisions && (
            <div className="text-muted p-5 font-mono">CLS data not available.</div>
          )}
          {cls?.provisions && (
            <>
              <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
                <ScoreCard
                  score={`${cls_pct.toFixed(1)}%`}
                  label="COMPLIANCE"
                  color={complianceColor(cls_pct)}
                />
                <ScoreCard
                  score={cls_summary.passed || 0}
                  label="PASSED"
                  color="green"
                />
                <ScoreCard score={cls_summary.failed || 0} label="FAILED" color="red" />
                <ScoreCard
                  score={cls_summary.warning || 0}
                  label="PARTIAL"
                  color="orange"
                />
                <ScoreCard
                  score={cls_summary.manual || 0}
                  label="MANUAL"
                  color="muted"
                />
                <ScoreCard score={cls.provisions.length} label="TOTAL" color="accent" />
              </div>
              <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
                <div
                  className={clsx(
                    'h-full rounded transition-[width] duration-1000',
                    cls_pct >= 80 ? 'bg-green' : cls_pct >= 50 ? 'bg-orange' : 'bg-red'
                  )}
                  style={{ width: `${cls_pct}%` }}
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

        {hasMTS && job.results && (
          <div className={clsx(activeTab === TAB.SP151 ? 'block' : 'hidden')}>
            <Sp151Result results={job.results} />
          </div>
        )}

        <div className={clsx(activeTab === TAB.AI ? 'block' : 'hidden')}>
          <div>
            <div className="text-accent mb-1.75 font-mono text-[0.84em]">
              AI Generated Response (provider: {ai.provider || 'None'}, model:{' '}
              {esc(ai.model || 'None')})
            </div>
            {ai.raw_response ? (
              <div className="bg-bg border-border text-text max-h-120 overflow-y-auto rounded-md border p-3.5 font-mono text-[0.81em] leading-[1.7] wrap-break-word whitespace-pre-wrap">
                {esc(ai.raw_response)}
              </div>
            ) : (
              <div className="text-muted font-mono text-[0.84em]">
                AI service provider is not configured or available.
              </div>
            )}
          </div>
        </div>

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
