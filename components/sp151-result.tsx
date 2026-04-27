import clsx from 'clsx'
import { order, complianceColor } from '@/utils/helpers'
import { AuditResults, AuditCheckType, RESULT } from '@/types/types'
import { ScoreCard } from '@/components/score-card'
import { AuditCheck } from '@/components/audit-check'

interface Sp151ResultProps {
  results: AuditResults
}

function deriveGroups(
  results: AuditResults
): { section: string; label: string; checks: AuditCheckType[] }[] {
  const grouped = new Map<string, { label: string; checks: AuditCheckType[] }>()
  for (const value of Object.values(results)) {
    const check = value as AuditCheckType
    if (!check || typeof check !== 'object' || !('result' in check) || !check.section) {
      continue
    }
    const key = check.section
    if (!grouped.has(key)) {
      grouped.set(key, { label: check.section_label ?? key, checks: [] })
    }
    grouped.get(key)!.checks.push(check)
  }
  return [...grouped.entries()]
    .sort(([a], [b]) => {
      const [aMaj, aMin = 0] = a.split('.').map(Number)
      const [bMaj, bMin = 0] = b.split('.').map(Number)
      return aMaj - bMaj || aMin - bMin
    })
    .map(([section, { label, checks }]) => ({ section, label, checks }))
}

function resultCounts(checks: AuditCheckType[]) {
  return checks.reduce(
    (acc, c) => {
      acc[c.result] = (acc[c.result] || 0) + 1
      return acc
    },
    {} as Record<RESULT, number>
  )
}

export function Sp151Result({ results }: Sp151ResultProps) {
  const groups = deriveGroups(results)
  const allChecks = groups.flatMap((g) => g.checks)

  if (allChecks.length === 0) {
    return (
      <div className="text-muted p-5 font-mono text-[0.88em]">
        No SP-151-5 checks were run for this audit.
        <br />
        Provide a <span className="text-accent">portal_url</span> or{' '}
        <span className="text-accent">firmware_dir</span> in the audit options to enable
        additional checks.
      </div>
    )
  }

  const counts = resultCounts(allChecks)
  const total = allChecks.length
  const passed = counts.PASS || 0
  const pct = total > 0 ? (passed / total) * 100 : 0

  return (
    <div>
      {/* Summary row */}
      <div className="mb-4.5 grid grid-cols-[repeat(auto-fit,minmax(85px,1fr))] gap-2.25">
        <ScoreCard
          score={`${pct.toFixed(1)}%`}
          label="COMPLIANCE"
          color={complianceColor(pct)}
        />
        <ScoreCard score={counts.PASS || 0} label="PASSED" color="green" />
        <ScoreCard score={counts.FAIL || 0} label="FAILED" color="red" />
        <ScoreCard score={counts.WARNING || 0} label="PARTIAL" color="orange" />
        <ScoreCard score={counts.MANUAL || 0} label="MANUAL" color="muted" />
        <ScoreCard score={total} label="TOTAL" color="accent" />
      </div>

      <div className="bg-border mb-3.5 h-1.75 overflow-hidden rounded">
        <div
          className={clsx(
            'h-full rounded transition-[width] duration-1000',
            pct >= 80 ? 'bg-green' : pct >= 50 ? 'bg-orange' : 'bg-red'
          )}
          style={{ width: `${pct}%` }}
        />
      </div>

      <div className="text-muted mb-4 font-mono text-[0.77em]">
        Standard: CLS(IoT) CCC SP-151-5 v1.1 (2021) - Minimum Test Specifications and
        Methodology for Tier 4
      </div>

      {groups.map((group) => {
        const sorted = [...group.checks].sort(
          (a, b) => (order[a.result] || 9) - (order[b.result] || 9)
        )
        const groupCounts = resultCounts(group.checks)

        return (
          <div key={group.section} className="mb-5">
            <div className="border-border2 mb-2.5 flex items-center gap-2 border-b pb-1.75">
              <span className="text-muted font-mono text-[0.73em]">
                §{group.section}
              </span>
              <span className="font-mono text-[0.85em] font-semibold text-white">
                {group.label}
              </span>
              <div className="ml-auto flex gap-1.5">
                {(groupCounts.FAIL || 0) > 0 && (
                  <span className="bg-red/10 text-red rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.FAIL} FAIL
                  </span>
                )}
                {(groupCounts.PASS || 0) > 0 && (
                  <span className="bg-green/10 text-green rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.PASS} PASS
                  </span>
                )}
                {(groupCounts.MANUAL || 0) > 0 && (
                  <span className="bg-muted/10 text-muted rounded px-1.5 py-px font-mono text-[0.68em]">
                    {groupCounts.MANUAL} MANUAL
                  </span>
                )}
              </div>
            </div>
            {sorted.map((check, idx) => (
              <AuditCheck key={`${check.test_id}-${idx}`} check={check} />
            ))}
          </div>
        )
      })}
    </div>
  )
}
