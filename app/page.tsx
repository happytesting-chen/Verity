'use client'

import clsx from 'clsx'
import { useEffect, useState } from 'react'
import { io, Socket } from 'socket.io-client'
import { Button } from '@/components/button'
import { Header } from '@/components/header'
import { esc } from '@/utils/helpers'
import {
  HostDiscover,
  Host,
  ErrorResponse,
  RunLog,
  AuditRunList,
  AuditRunSummary,
  AgentStatus,
  HealthReadiness,
  AuditRun,
} from '@/types/types'
import { AuditResult } from '@/components/audit-result'
import { AuditProgress } from '@/components/audit-progress'
import { EmptyState } from '@/components/empty-state'
import { Badge } from '@/components/badge'
import { Dialog, DialogBody, DialogTitle } from '@/components/dialog'
import { AuditForm, AuditFormData } from '@/components/audit-form'
import {
  GET_AGENT_STATUS_API,
  GET_HEALTH_READINESS_API,
  GET_RUN_REPORT_API,
  GET_RUNS_API,
  POST_DISCOVER_API,
  POST_RUNS_API,
} from '@/utils/constants'
import { MagnifyingGlassIcon } from '@heroicons/react/20/solid'

export default function Home() {
  const [socket, setSocket] = useState<Socket | null>(null)
  const [agentStatus, setAgentStatus] = useState<AgentStatus>()
  const [healthStatus, setHealthStatus] = useState<HealthReadiness>()

  const [discoverMessage, setDiscoverMessage] = useState('')
  const [discoveredHosts, setDiscoveredHosts] = useState<Host[]>()

  const [targetIP, setTargetIP] = useState<string>('')
  const [auditFormIsOpen, setAuditFormIsOpen] = useState(false)
  const [audits, setAudits] = useState<Record<string, AuditRunSummary>>({})
  const [activeRunProgress, setActiveRunProgress] = useState<RunLog>()
  const [auditCompleted, setAuditCompleted] = useState('')
  const [displayAudit, setDisplayAudit] = useState<AuditRun | null>(null)

  // ── Status ─────────────────────────────────────────────────────────────────
  const checkSystemStatus = async (): Promise<void> => {
    try {
      const _agentStatus: AgentStatus = await (await fetch(GET_AGENT_STATUS_API)).json()
      setAgentStatus(_agentStatus)

      const _healthStatus: HealthReadiness = await (
        await fetch(GET_HEALTH_READINESS_API)
      ).json()
      setHealthStatus(_healthStatus)
    } catch {
      setAgentStatus(undefined)
      setHealthStatus(undefined)
    }
  }

  // ── Discover ───────────────────────────────────────────────────────────────
  const discoverHosts = async (): Promise<void> => {
    try {
      setDiscoveredHosts(undefined)
      setDiscoverMessage('Scanning…')
      const subnet = (
        document.getElementById('subnet-input') as HTMLInputElement
      ).value.trim()
      const discovered: HostDiscover = await (
        await fetch(POST_DISCOVER_API, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ subnet: subnet || undefined }),
        })
      ).json()
      setDiscoverMessage(discovered.hosts?.length == 0 ? 'No hosts found' : '')
      setDiscoveredHosts(discovered.hosts)
    } catch (e) {
      setDiscoveredHosts(undefined)
      setDiscoverMessage((e as Error).message)
    }
  }

  const auditHost = (ip: string): void => {
    setTargetIP(ip)
    setAuditFormIsOpen(true)
  }

  // ── Start Audit ────────────────────────────────────────────────────────────
  const startAudit = async (ip: string, formData: AuditFormData): Promise<void> => {
    if (!ip.trim()) {
      alert('Enter a target IP or subnet')
      return
    }

    try {
      const response: Response = await fetch(POST_RUNS_API, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: ip,
          ...formData,
        }),
      })

      if (!response.ok) {
        const data: ErrorResponse = await response.json()
        alert(data.error)
        return
      }

      const audit: AuditRun = await response.json()
      setDisplayAudit(audit)
      socket?.emit('subscribe', { run_id: audit.run_id })
      refreshAudits()
      setAuditFormIsOpen(false)
    } catch (e) {
      alert('Failed: ' + (e as Error).message)
    }
  }

  function onProgress(event: RunLog): void {
    setActiveRunProgress(event)
    refreshAudits()
  }

  function onComplete(event: RunLog): void {
    setActiveRunProgress(event)
    refreshAudits()
    setAuditCompleted(event.run_id)
  }

  function onError(event: RunLog): void {
    setActiveRunProgress(event)
    refreshAudits()
  }

  // ── Audit list ───────────────────────────────────────────────────────────────
  async function refreshAudits(): Promise<void> {
    try {
      const auditSummaries: AuditRunList = await (await fetch(GET_RUNS_API)).json()
      const { runs } = auditSummaries
      const _auditRuns = runs.reduce<Record<string, AuditRunSummary>>(
        (__auditRuns, run) => {
          __auditRuns[run.run_id] = run
          return __auditRuns
        },
        {}
      )
      setAudits(_auditRuns)
    } catch (e) {
      console.error(e)
      console.warn('Error occur while retrieving audit runs!!')
    }
  }

  async function loadAudit(runId: string): Promise<void> {
    const audit: AuditRun = await (
      await fetch(GET_RUN_REPORT_API.replace('{RUN_ID}', runId))
    ).json()
    setActiveRunProgress(undefined)
    setDisplayAudit(audit)
  }

  useEffect(() => {
    if (auditCompleted && displayAudit !== null) {
      if (displayAudit.run_id == auditCompleted) {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        loadAudit(auditCompleted)
      }
      setAuditCompleted('')
    }
  }, [auditCompleted])

  useEffect(() => {
    // 1. Initialize the socket connection
    const PORT = 8_000
    const _socket = io(`http://${process.env.NEXT_PUBLIC_API_SERVER}:${PORT}`)
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setSocket(_socket)
    _socket.on('connect', () => {
      console.log(
        `🔗 Connected to socket server: http://${process.env.NEXT_PUBLIC_API_SERVER}:${PORT}`
      )
    })

    _socket.on('progress', onProgress)
    _socket.on('run_complete', onComplete)
    _socket.on('run_error', onError)

    checkSystemStatus()
    refreshAudits()
    const checkStatusInterval = setInterval(checkSystemStatus, 10_000)
    const refreshAuditsInterval = setInterval(refreshAudits, 5_000)

    // 3. Return the cleanup function
    return () => {
      // Clear all intervals
      clearInterval(checkStatusInterval)
      clearInterval(refreshAuditsInterval)

      console.log('❌ Disconnecting socket')
      // Disconnect the socket and remove all event listeners
      _socket.off('connected')
      _socket.off('progress')
      _socket.off('run_complete')
      _socket.off('run_error')
      _socket.disconnect()
    }
  }, [])

  return (
    <>
      <div className="flex h-screen w-screen flex-col overflow-hidden">
        <Header healthStatus={healthStatus} agentStatus={agentStatus} />

        {/* Main row */}
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {/* Sidebar */}
          <div className="bg-surface border-border flex min-h-0 w-75 flex-none flex-col overflow-x-hidden overflow-y-auto border-r">
            <div className="border-border border-b p-4">
              <Button colorful onClick={() => setAuditFormIsOpen(true)}>
                CONDUCT AUDIT
              </Button>
            </div>

            <div className="border-border border-b p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Network Discovery
              </div>
              <input
                className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
                id="subnet-input"
                placeholder="Auto-detect subnet…"
              />
              <Button
                outline
                onClick={() => discoverHosts()}
                className="flex items-center justify-center gap-1"
              >
                <MagnifyingGlassIcon className="h-5 w-5" />
                SCAN LOCAL NETWORK
              </Button>
              <div className="mt-2.5">
                <div
                  className={clsx(
                    'font-mono text-[0.79em]',
                    discoverMessage || 'hidden'
                  )}
                >
                  {discoverMessage}
                </div>
                {discoveredHosts &&
                  discoveredHosts.map((host) => (
                    <div
                      key={host.ip}
                      className="bg-surface2 border-border hover:border-accent hover:bg-accent/5 mb-1.5 flex items-center justify-between rounded-md border px-2.5 py-1.75 font-mono text-[0.79em] transition-colors"
                    >
                      <div>
                        <div className="text-accent">{host.ip}</div>
                        <div className="text-muted text-[0.85em]">
                          {host.hostname || host.vendor || 'Unknown'}
                        </div>
                      </div>
                      <button
                        className="bg-accent text-bg cursor-pointer rounded border-none px-2.25 py-0.75 font-sans text-[0.8em] font-bold hover:opacity-80 disabled:transform-none disabled:cursor-not-allowed disabled:opacity-40"
                        onClick={() => auditHost(host.ip)}
                      >
                        AUDIT
                      </button>
                    </div>
                  ))}
              </div>
            </div>

            <div className="flex-1 p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Audit History
              </div>
              {audits &&
                Object.entries(audits).map(([runId, audit]) => (
                  <div
                    key={runId}
                    className={clsx(
                      'mb-1.5 cursor-pointer rounded-md border p-2.5 font-mono text-[0.77em] transition-all',
                      displayAudit?.run_id === runId
                        ? 'bg-surface2 border-accent'
                        : 'hover:bg-surface2 hover:border-border2 border-transparent'
                    )}
                    onClick={() => {
                      if (displayAudit?.run_id !== runId) {
                        loadAudit(runId)
                      } else {
                        setDisplayAudit(null)
                      }
                    }}
                  >
                    <div className="text-accent font-bold">
                      {esc(audit.context_snapshot.target)}
                      <span className="text-accent/50 ml-1.5 text-[0.79em] font-normal">
                        [Run ID: {audit.run_id.slice(0, 6)}]
                      </span>
                    </div>
                    <div>
                      <Badge
                        className="uppercase"
                        color={
                          audit.status == 'completed'
                            ? 'green'
                            : audit.status == 'running'
                              ? 'cyan'
                              : audit.status == 'failed'
                                ? 'red'
                                : 'orange'
                        }
                      >
                        {audit.status}
                      </Badge>
                      <span className="text-muted ml-1.5 text-[0.79em]">
                        {new Date(audit.created_at).toLocaleString()}
                      </span>
                    </div>
                  </div>
                ))}
            </div>
          </div>

          {/* Content area */}
          <div className="bg-bg block min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-scroll p-6">
            {displayAudit &&
              (displayAudit.status == 'completed' ? (
                <AuditResult
                  key={displayAudit.run_id}
                  audit={displayAudit}
                  onDelete={() => {
                    setDisplayAudit(null)
                    refreshAudits()
                  }}
                />
              ) : (
                <AuditProgress
                  key={displayAudit.run_id}
                  audit={displayAudit}
                  logEvent={activeRunProgress}
                />
              ))}
            {displayAudit == null && <EmptyState />}
          </div>
        </div>
      </div>

      <Dialog size="2xl" open={auditFormIsOpen} onClose={setAuditFormIsOpen}>
        <DialogTitle>New Audit</DialogTitle>
        <DialogBody>
          <AuditForm
            targetIP={targetIP}
            setTargetIP={(ip) => setTargetIP(ip)}
            startAudit={startAudit}
          />
        </DialogBody>
      </Dialog>
    </>
  )
}
