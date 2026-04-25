import { esc } from '@/utils/helpers'

export const IssueLine = ({ issue }: { issue: string }) => {
  return <div className="text-red py-0.5 font-mono text-[0.8em]">✗ {esc(issue)}</div>
}
