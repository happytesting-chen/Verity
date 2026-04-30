import clsx from 'clsx'
import Link from 'next/link'
import { useEffect, useState } from 'react'
import { complianceColor, esc, order } from '@/utils/helpers'
import { AuditRun } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { Navbar, NavbarDivider, NavbarItem, NavbarSection } from '@/components/navbar'
import { AuditCheck } from '@/components/audit-check'
import { Chat } from '@/components/chat'
import { Streamdown } from 'streamdown'
import { code } from '@streamdown/code'
import { DELETE_RUN_API, GET_RUN_REPORT_API } from '@/utils/constants'

interface AuditResultProps {
  audit: AuditRun
  onDelete?: () => void
}

enum TAB {
  CHECKS = 'checks',
  AI = 'ai',
  CHAT = 'chat',
}

export const AuditResult = ({ audit, onDelete }: AuditResultProps) => {
  const [activeTab, setActiveTab] = useState<TAB>(TAB.CHECKS)
  const [deleting, setDeleting] = useState(false)

  const runId = audit.run_id
  const context = audit.context_snapshot
  const audit_report = audit.audit_report!
  const ai = {
    provider: 'None',
    model: 'None',
    raw_response: '',
  }

  async function handleDelete() {
    if (!confirm(`Delete audit result for ${context.target}?`)) {
      return
    }
    setDeleting(true)
    try {
      await fetch(DELETE_RUN_API.replace('{RUN_ID}', audit.run_id), {
        method: 'DELETE',
      })
      onDelete?.()
    } finally {
      setDeleting(false)
    }
  }

  const overall_stats = audit_report.stats
  const overall_total = audit_report.outcomes.length
  const overall_pct = overall_total > 0 ? (overall_stats.pass / overall_total) * 100 : 0

  useEffect(() => {
    setActiveTab(TAB.CHECKS)
  }, [audit])

  // ── Tabs ───────────────────────────────────────────────────────────────────
  const switchTab = (tab: TAB) => {
    if (activeTab !== tab) {
      setActiveTab(tab)
    }
  }

  return (
    <div
      id={`results-${runId}`}
      className="bg-surface border-border mb-5 rounded-lg border"
    >
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <span className="text-green">✅</span>
        <span className="text-base font-bold tracking-wide text-white">
          RESULTS: {esc(context.target)}
        </span>
        <Link
          href={`${GET_RUN_REPORT_API.replace('{RUN_ID}', runId)}?format=html`}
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
            score={`${overall_pct.toFixed(1)}%`}
            label="COMPLIANCE"
            color={complianceColor(overall_pct)}
          />
          <ScoreCard score={overall_stats.pass} label="PASS" color="green" />
          <ScoreCard score={overall_stats.fail} label="FAIL" color="red" />
          <ScoreCard score={overall_stats.partial} label="PARTIAL" color="orange" />
          <ScoreCard score={overall_stats.manual} label="MANUAL" color="muted" />
          <ScoreCard score={overall_stats.skipped} label="SKIPPED" color="muted" />
          <ScoreCard score={overall_stats.pending} label="PENDING" color="muted" />
          <ScoreCard score={overall_total} label="TOTAL" color="accent" />
        </div>

        <Navbar className="border-border mb-4 border-b">
          <NavbarSection className="max-lg:hidden">
            <NavbarItem
              current={activeTab === TAB.CHECKS}
              onClick={() => switchTab(TAB.CHECKS)}
            >
              Audit Checks
            </NavbarItem>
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

        {/** ── Audit Checks Panel ────────────────────────────────────────────────────────────── */}
        <div className={clsx(activeTab === TAB.CHECKS ? 'block' : 'hidden')}>
          {!audit_report.outcomes && (
            <div className="text-muted p-5 font-mono">CLS data not available.</div>
          )}
          {audit_report.outcomes && (
            <>
              <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
                <ScoreCard
                  score={`${overall_pct.toFixed(1)}%`}
                  label="COMPLIANCE"
                  color={complianceColor(overall_pct)}
                />
                <ScoreCard score={overall_stats.pass || 0} label="PASS" color="green" />
                <ScoreCard score={overall_stats.fail || 0} label="FAIL" color="red" />
                <ScoreCard
                  score={overall_stats.partial || 0}
                  label="PARTIAL"
                  color="orange"
                />
                <ScoreCard
                  score={overall_stats.manual || 0}
                  label="MANUAL"
                  color="muted"
                />
                <ScoreCard
                  score={overall_stats.skipped || 0}
                  label="SKIPPED"
                  color="muted"
                />
                <ScoreCard
                  score={overall_stats.pending || 0}
                  label="PENDING"
                  color="muted"
                />
                <ScoreCard score={overall_total} label="TOTAL" color="accent" />
              </div>
              <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
                <div
                  className={clsx(
                    'h-full rounded transition-[width] duration-1000',
                    overall_pct >= 80
                      ? 'bg-green'
                      : overall_pct >= 50
                        ? 'bg-orange'
                        : 'bg-red'
                  )}
                  style={{ width: `${overall_pct}%` }}
                ></div>
              </div>
              <div className="text-muted mb-3.5 font-mono text-[0.77em]">
                {'Standard: CLS(IoT) CCC SP-151-4 v1.2'}
              </div>
            </>
          )}
          {audit_report.outcomes &&
            [...audit_report.outcomes]
              .sort((a, b) => (order[a.result] || 9) - (order[b.result] || 9))
              .map((checkOutcome) => (
                <AuditCheck
                  key={`${checkOutcome.check_id}-${checkOutcome.title}`}
                  check={checkOutcome}
                />
              ))}
        </div>

        <div className={clsx(activeTab === TAB.AI ? 'block' : 'hidden')}>
          <div>
            <div className="text-accent mb-4 font-mono text-[0.84em]">
              AI Generated Response (provider: {ai.provider || 'None'}, model:{' '}
              {esc(ai.model || 'None')})
            </div>
            {ai.raw_response ? (
              <div className="group relative">
                <div className="from-accent to-accent2 absolute -inset-1 rounded-lg bg-linear-to-r opacity-25 blur transition duration-1000 group-hover:opacity-100 group-hover:duration-200" />
                <div className="bg-bg border-border relative rounded-md border p-3.5 leading-[1.7] wrap-break-word whitespace-pre-wrap">
                  <Streamdown plugins={{ code }}>{esc(ai.raw_response)}</Streamdown>
                </div>
              </div>
            ) : (
              <div className="text-muted font-mono text-[0.84em]">
                AI service provider is not configured or available.
              </div>
            )}
          </div>
        </div>

        <div className={clsx(activeTab === TAB.CHAT ? 'block' : 'hidden')}>
          <Chat jobId={runId} />
        </div>
      </div>
    </div>
  )
}
