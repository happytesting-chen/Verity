import { esc } from '@/utils/helpers'

export const RemediationLine = ({ remediation }: { remediation: string }) => {
  return (
    <div className="text-text py-0.5 font-mono text-[0.8em]">→ {esc(remediation)}</div>
  )
}
