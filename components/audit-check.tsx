import clsx from 'clsx'
import { useState } from 'react'
import { CheckOutcome, TestStep } from '@/types/types'
import { esc, resultClassName } from '@/utils/helpers'
import { EvidenceStep } from '@/components/evidence-step'

type CheckTextType = 'issue' | 'evidence' | 'remediation'

const CheckText = ({ text, type }: { text: string; type: CheckTextType }) => {
  const prefix = type == 'issue' ? '✗' : type == 'evidence' ? '✓' : '→'
  return (
    <div
      className={clsx(
        'py-0.5 font-mono text-[0.8em]',
        type == 'issue' ? 'text-red' : type == 'evidence' ? 'text-green' : 'text-text'
      )}
    >
      {prefix} {esc(text)}
    </div>
  )
}

const CLSLevel = ({ level }: { level: number }) => {
  return (
    <div
      className={clsx(
        'flex font-mono text-[0.76em]',
        level === 1 ? 'text-accent' : level === 2 ? 'text-orange' : 'text-muted'
      )}
    >
      L{level}
    </div>
  )
}

export const AuditCheck = ({ check }: { check: CheckOutcome }) => {
  const [expand, setExpand] = useState(false)

  return (
    <div className="border-border mb-1.75 overflow-hidden rounded-md border">
      <div
        className="bg-surface2 hover:bg-accent/5 flex cursor-pointer items-center gap-2.25 px-3.25 py-2.25 transition-colors"
        onClick={() => setExpand((prev) => !prev)}
      >
        <div className="text-accent min-w-16 shrink-0 font-mono text-[0.84em]">
          {esc(check.check_id)}
        </div>
        <div className="flex grow gap-2">
          <div className="flex text-[0.86em] font-semibold">{esc(check.title)}</div>
          <CLSLevel level={check.cls_level} />
        </div>
        {check.issues && check.issues.length > 0 && (
          <div className="text-red shrink-0 font-mono text-[0.7em]">
            {check.issues.length} issue{check.issues.length !== 1 ? 's' : ''}
          </div>
        )}
        <div
          className={clsx(
            'rounded border px-2.25 py-0.5 font-mono text-[0.73em] font-bold',
            resultClassName[check.result]
          )}
        >
          {check.result.toUpperCase()}
        </div>
      </div>
      <div
        className={clsx(
          'border-border bg-bg flex flex-col gap-4 border-t p-[11px_15px]',
          expand ? 'block' : 'hidden'
        )}
      >
        {check.notes && (
          <div
            className={clsx(
              'rounded border-l-2 px-3 py-2 font-mono text-[0.8em]',
              check.result === 'fail'
                ? 'border-red bg-red/8 text-red'
                : check.result === 'partial'
                  ? 'border-orange bg-orange/8 text-orange'
                  : 'border-muted bg-muted/8 text-muted'
            )}
          >
            {esc(check.notes)}
          </div>
        )}
        {check.issues?.length > 0 && (
          <div>
            <div className="text-muted font-mono text-[0.67em] tracking-wide">
              ISSUES
            </div>
            {check.issues.map((issue, i) => (
              <CheckText key={i} text={issue} type="issue" />
            ))}
          </div>
        )}
        {check.evidence?.length > 0 && (
          <div>
            <div className="text-muted font-mono text-[0.67em] tracking-wide">
              EVIDENCE
            </div>
            {check.evidence.map((ev, i) => (
              <CheckText key={i} text={ev.value} type="evidence" />
            ))}
          </div>
        )}
        {check.remediation?.length > 0 && (
          <div>
            <div className="text-muted font-mono text-[0.67em] tracking-wide">
              REMEDIATION
            </div>
            {check.remediation.map((r, i) => (
              <CheckText key={i} text={r} type="remediation" />
            ))}
          </div>
        )}
        {check.test_steps?.length > 0 && (
          <div>
            <div className="text-muted font-mono text-[0.67em] tracking-wide">
              EVIDENCE STEPS
            </div>
            {check.test_steps.map((s: TestStep, i: number) => (
              <EvidenceStep key={i} step={s} />
            ))}
          </div>
        )}
        {check.references && (
          <div className="text-muted font-mono text-[0.73em] italic">
            References: {esc(check.references.join(', '))}
          </div>
        )}
      </div>
    </div>
  )
}
