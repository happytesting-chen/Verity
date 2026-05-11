import clsx from 'clsx'
import { useEffect, useState } from 'react'
import { esc } from '@/utils/helpers'
import { AuditRun, RunLog } from '@/types/types'
import { BoltIcon } from '@heroicons/react/20/solid'

interface AuditProgressProps {
  audit: AuditRun
  logEvent?: RunLog
}

export const AuditProgress = ({ audit, logEvent }: AuditProgressProps) => {
  const [logs, setLogs] = useState<RunLog[]>(audit.logs ?? [])

  useEffect(() => {
    if (logEvent) {
      if (logEvent.run_id !== audit.run_id) {
        return
      }
      const { timestamp, stage, message } = logEvent
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setLogs([...logs, logEvent])
      console.log(`[${new Date(timestamp).toISOString()}] [${stage}] ${message}`)
    }
  }, [logEvent])

  return (
    <div className="bg-surface border-border mb-5 rounded-lg border">
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <BoltIcon className="text-accent h-5 w-5" />
        <span className="text-base font-bold tracking-wide text-white">
          AUDITING: {esc(audit.context_snapshot.target)}
        </span>
        <span className="text-muted ml-auto font-mono text-[0.79em] uppercase">
          {logs.at(-1)?.stage ?? 'QUEUED'}
        </span>
      </div>
      <div className="p-5">
        <div className="my-3">
          <div className="text-muted mb-1.5 flex justify-between font-mono text-[0.8em]">
            <span>{logs.at(-1)?.message ?? 'Initializing…'}</span>
            <span>{logs.at(-1)?.progress ?? 0}%</span>
          </div>
          <div className="bg-border h-1 overflow-hidden rounded-sm">
            <div
              className="from-accent to-accent2 h-full w-[0%] rounded-sm bg-linear-to-r transition-[width] duration-400"
              style={{ width: `${logs.at(-1)?.progress ?? 0}%` }}
            />
          </div>
        </div>
        <div className="bg-bg border-border mt-2.5 rounded-md border p-3 font-mono text-[0.77em]">
          {logs.map((log) => {
            return (
              <div
                key={log.timestamp}
                className={clsx(
                  'py-0.5 font-mono text-[0.77em]',
                  log.stage === 'error'
                    ? 'text-red'
                    : log.stage === 'done'
                      ? 'text-green'
                      : 'text-accent'
                )}
              >
                [{new Date(log.timestamp).toISOString()}] [{log.stage.toUpperCase()}]{' '}
                {log.message}
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
