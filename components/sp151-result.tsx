import clsx from 'clsx'
import { esc, resultClassName, order } from '@/utils/helpers'
import { AuditResults, SP151Check, RESULT, TestStep } from '@/types/types'

interface Sp151ResultProps {
  results: AuditResults
}

// Groups mirror SP-151-5 sections
const GROUPS: { label: string; keys: (keyof AuditResults)[]; section: string }[] = [
  {
    label: 'Port & Service Tests',
    section: '§2.2 / §2.8',
    keys: ['ps2', 'ps3', 'ps4'],
  },
  {
    label: 'Firmware Analysis',
    section: '§2.3',
    keys: ['fw2', 'fw3'],
  },
  {
    label: 'Firmware Update',
    section: '§2.4',
    keys: ['fu1', 'fu2', 'fu3', 'fu4', 'fu5'],
  },
  {
    label: 'Communications',
    section: '§2.5',
    keys: ['co1', 'co2', 'co3', 'co4_co5'],
  },
  {
    label: 'Portal / Web Interface',
    section: '§2.6',
    keys: ['cp1', 'cp2', 'cp3_cp4', 'cp5', 'cp6', 'cp7'],
  },
  {
    label: 'Authentication',
    section: '§2.8 / §2.10',
    keys: ['au1', 'au2_au3_au4', 'au5', 'au6'],
  },
  {
    label: 'Mobile Application',
    section: '§2.7',
    keys: ['ma1', 'ma2', 'ma3', 'ma4', 'ma5', 'ma6'],
  },
  {
    label: 'Other Attacks (Physical / Hardware)',
    section: '§2.9',
    keys: ['oa1', 'oa2', 'oa3', 'oa4', 'oa5'],
  },
]

function resultCounts(checks: SP151Check[]) {
  return checks.reduce(
    (acc, c) => {
      acc[c.result] = (acc[c.result] || 0) + 1
      return acc
    },
    {} as Record<RESULT, number>
  )
}

function CheckRow({ check }: { check: SP151Check }) {
  const id = `sp151-${check.test_id.replace(/[^a-z0-9]/gi, '-')}`
  return (
    <div className="border-border mb-1.75 overflow-hidden rounded-md border">
      <div
        className="bg-surface2 hover:bg-accent/5 flex cursor-pointer items-center gap-2.25 px-3.25 py-2.25 transition-colors"
        onClick={() => {
          const el = document.getElementById(id)
          if (el) {
            el.classList.toggle('open')
          }
        }}
      >
        <span className="text-accent min-w-16 shrink-0 font-mono text-[0.84em]">
          {esc(check.test_id)}
        </span>
        <span className="flex-1 text-[0.86em] font-semibold">{esc(check.title)}</span>
        {check.issues && check.issues.length > 0 && (
          <span className="text-red shrink-0 font-mono text-[0.7em]">
            {check.issues.length} issue{check.issues.length !== 1 ? 's' : ''}
          </span>
        )}
        <span className={resultClassName[check.result] || resultClassName.MANUAL}>
          {check.result}
        </span>
      </div>
      <div className="border-border bg-bg prov-body border-t p-[11px_15px]" id={id}>
        {check.issues && check.issues.length > 0 && (
          <>
            <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
              ISSUES
            </div>
            {check.issues.map((issue, i) => (
              <div key={i} className="prov-issue">
                {esc(issue)}
              </div>
            ))}
          </>
        )}
        {check.evidence && check.evidence.length > 0 && (
          <>
            <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
              EVIDENCE
            </div>
            {check.evidence.map((ev, i) => (
              <div key={i} className="prov-ev">
                {esc(ev)}
              </div>
            ))}
          </>
        )}
        {check.remediation && check.remediation.length > 0 && (
          <>
            <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
              REMEDIATION
            </div>
            {check.remediation.map((r, i) => (
              <div key={i} className="prov-rem">
                {esc(r)}
              </div>
            ))}
          </>
        )}
        {check.test_steps && check.test_steps.length > 0 && (
          <>
            <div className="text-muted mt-2 mb-1 font-mono text-[0.67em] tracking-wide">
              EVIDENCE STEPS
            </div>
            {check.test_steps.map((s: TestStep, i: number) => (
              <div
                key={i}
                className="border-border2 bg-bg mb-1.5 rounded border font-mono text-[0.76em]"
              >
                <div className="border-border2 border-b px-2.5 py-1.25 text-[#79c0ff]">
                  <span className="text-muted mr-1.5">→</span>
                  {esc(s.action)}
                </div>
                <div className="text-text px-2.5 py-1.25 break-all whitespace-pre-wrap">
                  <span className="text-muted mr-1.5">←</span>
                  {esc(s.response)}
                </div>
                {s.verdict && (
                  <div
                    className={clsx(
                      'border-border2 border-t px-2.5 py-1 text-[0.9em]',
                      s.verdict.startsWith('FAIL') || s.verdict.startsWith('WARN')
                        ? 'text-red'
                        : 'text-green'
                    )}
                  >
                    {esc(s.verdict)}
                  </div>
                )}
              </div>
            ))}
          </>
        )}
        {check.reference && (
          <div className="text-muted mt-1.5 font-mono text-[0.73em] italic">
            {esc(check.reference)}
          </div>
        )}
      </div>
    </div>
  )
}

export function Sp151Result({ results }: Sp151ResultProps) {
  // Collect all present checks for the summary row
  const allChecks = GROUPS.flatMap((g) =>
    g.keys.map((k) => results[k] as SP151Check | undefined).filter(Boolean)
  ) as SP151Check[]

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
  const pct = total > 0 ? Math.round((passed / total) * 100) : 0

  return (
    <div>
      {/* Summary row */}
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
            PASS RATE
          </div>
        </div>
        <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
          <div className="text-green text-[1.9em] font-bold">{counts.PASS || 0}</div>
          <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
            PASSED
          </div>
        </div>
        <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
          <div className="text-red text-[1.9em] font-bold">{counts.FAIL || 0}</div>
          <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
            FAILED
          </div>
        </div>
        <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
          <div className="text-orange text-[1.9em] font-bold">
            {counts.WARNING || 0}
          </div>
          <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
            WARNING
          </div>
        </div>
        <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
          <div className="text-muted text-[1.9em] font-bold">{counts.MANUAL || 0}</div>
          <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
            MANUAL
          </div>
        </div>
        <div className="bg-surface2 border-border rounded-lg border px-1.75 py-3.25 text-center">
          <div className="text-accent text-[1.9em] font-bold">{total}</div>
          <div className="text-muted mt-0.75 font-mono text-[0.66em] tracking-wide">
            TOTAL
          </div>
        </div>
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
        Standard: CCC SP-151-5 — IoT Tier 4 Penetration Test Specification
      </div>

      {GROUPS.map((group) => {
        const checks = group.keys
          .map((k) => results[k] as SP151Check | undefined)
          .filter(Boolean) as SP151Check[]
        if (checks.length === 0) {
          return null
        }

        // Sort within group: FAIL first
        const sorted = [...checks].sort(
          (a, b) => (order[a.result] || 9) - (order[b.result] || 9)
        )
        const groupCounts = resultCounts(checks)

        return (
          <div key={group.label} className="mb-5">
            <div className="border-border2 mb-2.5 flex items-center gap-2 border-b pb-1.75">
              <span className="text-muted font-mono text-[0.73em]">
                {group.section}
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
            {sorted.map((check) => (
              <CheckRow key={check.test_id} check={check} />
            ))}
          </div>
        )
      })}
    </div>
  )
}
