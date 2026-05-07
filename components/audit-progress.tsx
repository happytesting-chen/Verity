import clsx from 'clsx'
import { useEffect, useState } from 'react'
import { esc } from '@/utils/helpers'
import { RunProgressEvent } from '@/types/types'
import { BoltIcon } from '@heroicons/react/20/solid'

interface AuditProgressProps {
  target: string
  progress?: RunProgressEvent
}

interface Log {
  timestamp: string
  stage: string
  message: string
}

export const AuditProgress = ({ target, progress }: AuditProgressProps) => {
  const [logs, setLogs] = useState<Log[]>([])

  useEffect(() => {
    if (progress) {
      const { timestamp, stage, message } = progress
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setLogs([...logs, { timestamp, stage, message }])
      console.log(`[${timestamp}] [${stage}] ${message}`)
    }
  }, [progress])

  return (
    <div className="bg-surface border-border mb-5 rounded-lg border">
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <BoltIcon className="text-accent h-5 w-5" />
        <span className="text-base font-bold tracking-wide text-white">
          AUDITING: {esc(target)}
        </span>
        <span className="text-muted ml-auto font-mono text-[0.79em]">
          {progress?.stage ?? 'QUEUED'}
        </span>
      </div>
      <div className="p-5">
        <div className="my-3">
          <div className="text-muted mb-1.5 flex justify-between font-mono text-[0.8em]">
            <span>{progress?.message ?? 'Initializing…'}</span>
            <span>{progress?.progress ?? 0}%</span>
          </div>
          <div className="bg-border h-1 overflow-hidden rounded-sm">
            <div
              className="from-accent to-accent2 h-full w-[0%] rounded-sm bg-linear-to-r transition-[width] duration-400"
              style={{ width: `${progress?.progress ?? 0}%` }}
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
                [{log.timestamp}] [{log.stage.toUpperCase()}] {log.message}
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
