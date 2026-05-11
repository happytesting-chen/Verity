import clsx from 'clsx'
import { AgentStatus, HealthReadiness } from '@/types/types'
import { Dot } from '@/components/dot'
import { Logo } from '@/components/logo'

export const Header = ({
  className,
  healthStatus,
  agentStatus,
}: React.ComponentPropsWithoutRef<'div'> & {
  healthStatus: HealthReadiness | undefined
  agentStatus: AgentStatus | undefined
}) => {
  const online = healthStatus?.status === 'ok'

  return (
    <div
      className={clsx(
        className,
        'bg-surface border-border2 relative z-10 flex flex-none items-center gap-4 border-b px-6 py-3',
        "after:absolute after:right-0 after:-bottom-px after:left-0 after:h-px after:bg-[linear-gradient(90deg,transparent,#00d4ff,#7928ca,transparent)] after:content-['']"
      )}
    >
      <div className="flex items-center gap-3">
        <div title={`Version ${process.env.NEXT_PUBLIC_APP_VERSION}`}>
          <Logo />
        </div>
        <div>
          <div className="font-sans text-xl font-bold tracking-[2px] text-white">
            CELOS
          </div>
          <div className="text-muted font-mono text-[0.7em] tracking-wide">
            CLS(IoT) AUDITOR
          </div>
        </div>
      </div>
      <div className="ml-auto flex items-center gap-5">
        <div className="flex items-center gap-1.5 font-mono text-[0.8em]">
          <Dot status={online} />
          <span>
            {healthStatus == undefined
              ? 'Connecting…'
              : online
                ? 'Engine Online'
                : 'Backend Offline'}
          </span>
        </div>
        <div className="flex items-center gap-1.5 font-mono text-[0.8em]">
          <Dot status={agentStatus?.available} />
          <span>
            {'AI: '}
            {agentStatus == undefined
              ? 'Checking…'
              : agentStatus?.provider?.toUpperCase() || 'None'}
          </span>
        </div>
      </div>
    </div>
  )
}
