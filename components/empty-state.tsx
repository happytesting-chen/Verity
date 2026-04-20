import { Logo } from '@/components/logo'

export const EmptyState = () => {
  return (
    <div className="text-muted flex flex-col gap-y-5 px-5 py-15 text-center font-mono">
      <div className="text-[4em] opacity-10">
        <Logo className="h-50 w-full" primary="#ffffff" secondary="#ffffff" />
      </div>
      <div className="text-[4em] text-white opacity-30">Welcome to CELOS</div>
      <div className="text-gray-600">
        Click <strong>Conduct Audit</strong> to start
      </div>
      <div className="text-gray-600">
        Or use <strong>Scan Local Network</strong> to discover devices
      </div>
    </div>
  )
}
