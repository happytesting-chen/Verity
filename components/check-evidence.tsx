import clsx from 'clsx'
import { TestStep } from '@/types/types'
import { esc } from '@/utils/helpers'

export const EvidenceLine = ({ evidence }: { evidence: string }) => {
  return (
    <div className="text-green py-0.5 font-mono text-[0.8em]">✓ {esc(evidence)}</div>
  )
}

export const EvidenceStep = ({ step }: { step: TestStep }) => {
  return (
    <div className="border-border2 bg-bg mb-1.5 rounded border font-mono text-[0.76em]">
      <div className="border-border2 border-b px-2.5 py-1.25 text-[#79c0ff]">
        <span className="text-muted mr-1.5">→</span>
        {esc(step.action)}
      </div>
      <div className="text-text px-2.5 py-1.25 break-all whitespace-pre-wrap">
        <span className="text-muted mr-1.5">←</span>
        {esc(step.response)}
      </div>
      {step.verdict && (
        <div
          className={clsx(
            'border-border2 border-t px-2.5 py-1 text-[0.9em]',
            step.verdict.startsWith('FAIL') || step.verdict.startsWith('WARN')
              ? 'text-red'
              : 'text-green'
          )}
        >
          {esc(step.verdict)}
        </div>
      )}
    </div>
  )
}
