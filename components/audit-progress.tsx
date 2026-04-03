import { AuditJob } from '@/types/types'
import { esc } from '@/utils/helpers'

interface AuditProgressProps {
  job: AuditJob
}

export const AuditProgress = ({ job }: AuditProgressProps) => {
  return (
    <div
      id={`progress-${job.job_id}`}
      className="bg-surface border-border mb-5 rounded-lg border"
    >
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <span className="text-accent">⚡</span>
        <span className="text-base font-bold tracking-wide text-white">
          AUDITING: {esc(job.target)}
        </span>
        <span
          id="progress-stage"
          className="text-muted ml-auto font-mono text-[0.79em]"
        >
          QUEUED
        </span>
      </div>
      <div className="p-5">
        <div className="my-3">
          <div className="text-muted mb-1.5 flex justify-between font-mono text-[0.8em]">
            <span id="progress-message">Initializing…</span>
            <span id="progress-percentage">0%</span>
          </div>
          <div className="bg-border h-1 overflow-hidden rounded-sm">
            <div
              id="progress-bar"
              className="from-accent to-accent2 h-full w-[0%] rounded-sm bg-linear-to-r transition-[width] duration-400"
            />
          </div>
        </div>
        <div
          id="progress-logs"
          className="bg-bg border-border mt-2.5 max-h-45 overflow-y-auto rounded-md border p-3 font-mono text-[0.77em]"
        ></div>
      </div>
    </div>
  )
}
