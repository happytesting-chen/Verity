import clsx from 'clsx'
import Link from 'next/link'
import { useEffect, useMemo, useState } from 'react'
import { complianceColor, esc, order } from '@/utils/helpers'
import { AuditRun, CheckOutcome } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { Navbar, NavbarDivider, NavbarItem, NavbarSection } from '@/components/navbar'
import { AuditCheck } from '@/components/audit-check'
import { Chat } from '@/components/chat'
import { Streamdown } from 'streamdown'
import { code } from '@streamdown/code'
import { DELETE_RUN_API, GET_RUN_REPORT_API } from '@/utils/constants'
import { Badge } from '@/components/badge'
import {
  CheckBadgeIcon,
  DocumentArrowDownIcon,
  TrashIcon,
} from '@heroicons/react/20/solid'

interface AuditResultProps {
  audit: AuditRun
  onDelete?: () => void
}

enum TAB {
  CHECKS = 'checks',
  AI = 'ai',
  CHAT = 'chat',
}

type GroupBy = 'default' | 'category' | 'cls_level' | 'result'

const GROUP_BY_OPTIONS: { value: GroupBy; label: string }[] = [
  { value: 'default', label: 'Default' },
  { value: 'category', label: 'Category' },
  { value: 'cls_level', label: 'CLS Level' },
  { value: 'result', label: 'Result' },
]

const groupTabLabel = (value: string, groupBy: GroupBy): string => {
  if (groupBy === 'cls_level') {
    return `Level ${value}`
  }
  return value.charAt(0).toUpperCase() + value.slice(1)
}

const getGroupValue = (
  o: CheckOutcome,
  groupBy: Exclude<GroupBy, 'default'>
): string => {
  return String(o[groupBy])
}

export const AuditResult = ({ audit, onDelete }: AuditResultProps) => {
  const [activeTab, setActiveTab] = useState<TAB>(TAB.CHECKS)
  const [deleting, setDeleting] = useState(false)
  const [groupBy, setGroupBy] = useState<GroupBy>('default')
  const [activeChecksGroup, setActiveChecksGroup] = useState<string>('')

  const runId = audit.run_id
  const context = audit.context_snapshot
  const audit_report = audit.audit_report!
  const analysis_result = audit.analysis_result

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

  const groupValues = useMemo(() => {
    if (groupBy === 'default') {
      return []
    }
    const outs = audit_report.outcomes || []
    const g = groupBy as Exclude<GroupBy, 'default'>
    const values = new Set(outs.map((o) => getGroupValue(o, g)))
    return [...values].sort(
      groupBy === 'cls_level'
        ? (a, b) => Number(a) - Number(b)
        : (a, b) => a.localeCompare(b)
    )
  }, [audit_report.outcomes, groupBy])

  const groupCounts = useMemo(() => {
    if (groupBy === 'default') {
      return {}
    }
    const outs = audit_report.outcomes || []
    const g = groupBy as Exclude<GroupBy, 'default'>
    const counts: Record<string, number> = {}
    for (const o of outs) {
      const key = getGroupValue(o, g)
      counts[key] = (counts[key] ?? 0) + 1
    }
    return counts
  }, [audit_report.outcomes, groupBy])

  useEffect(() => {
    setActiveTab(TAB.CHECKS)
    setGroupBy('default')
  }, [audit])

  useEffect(() => {
    if (groupBy !== 'default' && groupValues.length > 0) {
      setActiveChecksGroup(groupValues[0])
    }
  }, [groupBy, groupValues])

  const visibleOutcomes = useMemo(() => {
    const outs = audit_report.outcomes || []
    if (groupBy === 'default') {
      return outs
    }
    const g = groupBy as Exclude<GroupBy, 'default'>
    return outs.filter((o) => getGroupValue(o, g) === activeChecksGroup)
  }, [audit_report.outcomes, groupBy, activeChecksGroup])

  const visibleStats = useMemo(() => {
    if (groupBy === 'default') {
      return overall_stats
    }
    const s = { pass: 0, fail: 0, partial: 0, manual: 0, skipped: 0, pending: 0 }
    for (const o of visibleOutcomes) {
      ;(s as Record<string, number>)[o.result] =
        ((s as Record<string, number>)[o.result] ?? 0) + 1
    }
    return s
  }, [groupBy, visibleOutcomes, overall_stats])

  const visibleTotal = visibleOutcomes.length
  const visiblePct = visibleTotal > 0 ? (visibleStats.pass / visibleTotal) * 100 : 0

  const switchTab = (tab: TAB) => {
    if (activeTab !== tab) {
      setActiveTab(tab)
    }
  }

  return (
    <div className="bg-surface border-border mb-5 rounded-lg border">
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <CheckBadgeIcon className="text-green h-5 w-5" />
        <span className="text-base font-bold tracking-wide text-white">
          Audit Results for {esc(context.target)}
        </span>
        <Link
          href={`${GET_RUN_REPORT_API.replace('{RUN_ID}', runId)}`}
          target="_blank"
          className="text-accent ml-auto flex items-center gap-1 font-mono text-[0.79em] hover:text-white"
        >
          <DocumentArrowDownIcon className="h-4 w-4" />
          DOWNLOAD
        </Link>
        <button
          onClick={handleDelete}
          disabled={deleting}
          className="flex cursor-pointer items-center gap-1 font-mono text-[0.79em] text-red-400 hover:text-white disabled:opacity-50"
        >
          <TrashIcon className="h-4 w-4" />
          DELETE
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
            {groupBy === 'default' ? (
              <NavbarItem
                current={activeTab === TAB.CHECKS}
                onClick={() => switchTab(TAB.CHECKS)}
              >
                Audit Checks
                <Badge outline color={activeTab === TAB.CHECKS ? 'accent' : 'zinc'}>
                  {overall_total}
                </Badge>
              </NavbarItem>
            ) : (
              groupValues.map((value) => (
                <NavbarItem
                  key={value}
                  current={activeTab === TAB.CHECKS && activeChecksGroup === value}
                  onClick={() => {
                    switchTab(TAB.CHECKS)
                    setActiveChecksGroup(value)
                  }}
                >
                  {groupTabLabel(value, groupBy)}
                  <Badge
                    outline
                    color={
                      activeTab === TAB.CHECKS && activeChecksGroup === value
                        ? 'accent'
                        : 'zinc'
                    }
                  >
                    {groupCounts[value] ?? 0}
                  </Badge>
                </NavbarItem>
              ))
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
          <div className="ml-auto flex items-center gap-2">
            <label className="text-muted font-mono text-[0.76em]">Group by</label>
            <select
              value={groupBy}
              onChange={(e) => {
                setGroupBy(e.target.value as GroupBy)
                switchTab(TAB.CHECKS)
              }}
              className="bg-surface border-border text-muted cursor-pointer rounded border px-2 py-1 font-mono text-[0.76em] focus:outline-none"
            >
              {GROUP_BY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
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
                  score={`${visiblePct.toFixed(1)}%`}
                  label="COMPLIANCE"
                  color={complianceColor(visiblePct)}
                />
                <ScoreCard score={visibleStats.pass || 0} label="PASS" color="green" />
                <ScoreCard score={visibleStats.fail || 0} label="FAIL" color="red" />
                <ScoreCard
                  score={visibleStats.partial || 0}
                  label="PARTIAL"
                  color="orange"
                />
                <ScoreCard
                  score={visibleStats.manual || 0}
                  label="MANUAL"
                  color="muted"
                />
                <ScoreCard
                  score={visibleStats.skipped || 0}
                  label="SKIPPED"
                  color="muted"
                />
                <ScoreCard
                  score={visibleStats.pending || 0}
                  label="PENDING"
                  color="muted"
                />
                <ScoreCard score={visibleTotal} label="TOTAL" color="accent" />
              </div>
              <div className="bg-border my-2.75 h-1.75 overflow-hidden rounded">
                <div
                  className={clsx(
                    'h-full rounded transition-[width] duration-1000',
                    visiblePct >= 80
                      ? 'bg-green'
                      : visiblePct >= 50
                        ? 'bg-orange'
                        : 'bg-red'
                  )}
                  style={{ width: `${visiblePct}%` }}
                ></div>
              </div>
              <div className="text-muted mb-3.5 font-mono text-[0.77em]">
                {'Standard: CLS(IoT) CCC SP-151-4 v1.2'}
              </div>
            </>
          )}
          {audit_report.outcomes &&
            [...visibleOutcomes]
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
              AI Generated Response (provider: {analysis_result?.provider || 'None'},
              model: {esc(analysis_result?.model || 'None')})
            </div>
            {analysis_result?.response ? (
              <div className="group relative">
                <div className="from-accent to-accent2 absolute -inset-1 rounded-lg bg-linear-to-r opacity-25 blur transition duration-1000 group-hover:opacity-100 group-hover:duration-200" />
                <div className="bg-bg border-border relative rounded-md border p-3.5 leading-[1.7] wrap-break-word whitespace-pre-wrap">
                  <Streamdown plugins={{ code }}>
                    {esc(analysis_result.response)}
                  </Streamdown>
                </div>
              </div>
            ) : (
              <div className="text-muted font-mono text-[0.84em]">
                {analysis_result?.error ?? 'AI analysis is not available'}
              </div>
            )}
          </div>
        </div>

        <div className={clsx(activeTab === TAB.CHAT ? 'block' : 'hidden')}>
          <Chat runId={runId} />
        </div>
      </div>
    </div>
  )
}
