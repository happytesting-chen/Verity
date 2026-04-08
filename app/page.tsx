'use client'

import clsx from 'clsx'
import { useEffect, useState } from 'react'
import { io, Socket } from 'socket.io-client'
import { Button } from '@/components/button'
import { Header } from '@/components/header'
import { StaticAnalyser } from '@/components/static-analyser'
import { esc } from '@/utils/helpers'
import {
  DiscoverResponse,
  AuditJob,
  SystemStatus,
  StoredFinding,
  ErrorEvent,
  Host,
  ErrorResponse,
  AuditJobProgress,
} from '@/types/types'
import { AuditResult } from '@/components/audit-result'
import { AuditProgress } from '@/components/audit-progress'
import { EmptyState } from '@/components/empty-state'

export default function Home() {
  const [socket, setSocket] = useState<Socket | null>(null)
  const [systemStatus, setSystemStatus] = useState<SystemStatus>()

  const [discoverMessage, setDiscoverMessage] = useState('')
  const [discoveredHosts, setDiscoveredHosts] = useState<Host[]>()

  const [auditJobs, setAuditJobs] = useState<Record<string, AuditJob>>({})
  const [activeJob, setActiveJob] = useState<AuditJob | null>(null)
  const [jobCompleted, setJobCompleted] = useState(false)
  const [displayedJobs, setDisplayedJobs] = useState<Record<string, AuditJob>>({})

  const [staticAnalyserIsOpen, setStaticAnalyserIsOpen] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)

  useEffect(() => {
    if (jobCompleted && activeJob !== null) {
      updateDisplayedJobs(activeJob)
      setActiveJob(null)
      setJobCompleted(false)
    }
  }, [jobCompleted])

  // ── Status ─────────────────────────────────────────────────────────────────
  const checkSystemStatus = async (): Promise<void> => {
    try {
      const _systemStatus: SystemStatus = await (await fetch('/api/status')).json()
      setSystemStatus(_systemStatus)
    } catch {
      setSystemStatus({
        online: false,
        timestamp: new Date(),
      })
    }
  }

  const updateDisplayedJobs = (job: AuditJob) => {
    setDisplayedJobs({
      ...displayedJobs,
      [job.job_id]: job,
    })
  }

  const unloadDisplayedJob = (job: AuditJob) => {
    setDisplayedJobs((_prevState) => {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      const { [job.job_id]: _, ..._newState } = _prevState
      return _newState
    })
  }

  // ── Discover ───────────────────────────────────────────────────────────────
  const discoverHosts = async (): Promise<void> => {
    try {
      setDiscoveredHosts(undefined)
      setDiscoverMessage('Scanning…')
      const subnet = (
        document.getElementById('subnet-input') as HTMLInputElement
      ).value.trim()
      const d: DiscoverResponse = await (
        await fetch('/api/discover', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ subnet: subnet || undefined }),
        })
      ).json()
      setDiscoverMessage(d.hosts?.length == 0 ? 'No hosts found' : '')
      setDiscoveredHosts(d.hosts)
    } catch (e) {
      setDiscoveredHosts(undefined)
      setDiscoverMessage((e as Error).message)
    }
  }

  const auditHost = (ip: string): void => {
    ;(document.getElementById('target-ip') as HTMLInputElement).value = ip
    startAudit(socket)
  }

  // ── Start Audit ────────────────────────────────────────────────────────────
  const startAudit = async (socket: Socket | null): Promise<void> => {
    const target = (
      document.getElementById('target-ip') as HTMLInputElement
    ).value.trim()
    if (!target) {
      alert('Enter a target IP or subnet')
      return
    }

    const portalUrl = (document.getElementById('portal-url') as HTMLInputElement).value.trim()
    const portalUsername = (document.getElementById('portal-username') as HTMLInputElement).value.trim()
    const portalPassword = (document.getElementById('portal-password') as HTMLInputElement).value.trim()
    const firmwareDir = (document.getElementById('firmware-dir') as HTMLInputElement).value.trim()
    const firmwarePath = (document.getElementById('firmware-path') as HTMLInputElement).value.trim()
    const updateUrl = (document.getElementById('update-url') as HTMLInputElement).value.trim()
    const pcapPath = (document.getElementById('pcap-path') as HTMLInputElement).value.trim()

    try {
      const response: Response = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target,
          scan_type: (document.getElementById('scan-type') as HTMLSelectElement).value,
          test_exploits: (document.getElementById('opt-exploits') as HTMLInputElement).checked,
          vendor_url: (document.getElementById('vendor-url') as HTMLInputElement).value.trim(),
          portal_url: portalUrl || undefined,
          portal_username: portalUsername || undefined,
          portal_password: portalPassword || undefined,
          firmware_dir: firmwareDir || undefined,
          firmware_path: firmwarePath || undefined,
          update_url: updateUrl || undefined,
          pcap_path: pcapPath || undefined,
        }),
      })

      if (!response.ok) {
        const data: ErrorResponse = await response.json()
        alert(data.error)
        return
      }

      const job: AuditJob = await response.json()
      setActiveJob(job)
      updateDisplayedJobs(job)
      socket?.emit('subscribe', { job_id: job.job_id })
      refreshJobs()
    } catch (e) {
      alert('Failed: ' + (e as Error).message)
      setActiveJob(null)
    }
  }

  function onProgress(progress: AuditJobProgress): void {
    const _timestamp = progress.timestamp || new Date().toLocaleTimeString()
    const _stage = progress.stage.toUpperCase()
    const _message = `[${_timestamp}] [${_stage}] ${progress.message}`
    console.log(_message)

    const panel = document.getElementById(`progress-${progress.job_id}`) as HTMLElement
    if (!panel) {
      return
    }

    const stage = panel.querySelector<HTMLElement>('#progress-stage')
    if (stage) {
      stage.textContent = _stage
    }
    const percentage = panel.querySelector<HTMLElement>('#progress-percentage')
    if (percentage) {
      percentage.textContent = progress.progress + '%'
    }
    const bar = panel.querySelector<HTMLElement>('#progress-bar')
    if (bar) {
      bar.style.width = progress.progress + '%'
    }

    const message = panel.querySelector<HTMLElement>('#progress-message')
    if (message) {
      message.textContent = progress.message
    }
    const logs = panel.querySelector<HTMLElement>('#progress-logs')
    if (logs) {
      const log = document.createElement('div')
      log.className = `log-line ${progress.stage === 'done' ? 'ok' : 'info'}`
      log.textContent = _message
      logs.appendChild(log)
      logs.scrollTop = logs.scrollHeight
    }
  }

  async function onComplete(job: AuditJob): Promise<void> {
    setActiveJob(job)
    setJobCompleted(true)
    refreshJobs()
  }

  function onError(d: ErrorEvent): void {
    if (auditJobs[d.job_id]) {
      setAuditJobs({
        ...auditJobs,
        [d.job_id]: {
          ...auditJobs[d.job_id],
          status: 'failed',
          error: d.error,
        },
      })
    }

    const panel = document.getElementById(`progress-${d.job_id}`) as HTMLElement
    if (panel) {
      const logs = panel.querySelector<HTMLElement>('#progress-logs')
      if (logs) {
        const log = document.createElement('div')
        log.className = `log-line err`
        log.textContent = '[ERROR] ' + d.error
        logs.appendChild(log)
      }
    }
    refreshJobs()
  }

  // ── AI Exploit Generator ───────────────────────────────────────────────────
  function openExploitModal(finding: StoredFinding): void {
    const backdrop = document.getElementById('xmodal-backdrop')!
    const pre = document.getElementById('xmodal-pre')!
    const meta = document.getElementById('xmodal-meta')!
    const spin = document.getElementById('xmodal-spin') as HTMLElement
    const title = document.getElementById('xmodal-title')!
    pre.textContent = ''
    meta.textContent = `Finding: ${finding.cve_id || 'MISC'}  |  Target: ${finding.ip || 'unknown'}  |  Severity: ${finding.severity || '?'}  |  CLS §${finding.cls_provision || '?'}`
    title.textContent = '🔥 AI Exploit Generator — Generating…'
    spin.style.display = 'inline-block'
    backdrop.classList.remove('hidden')
    backdrop.classList.add('flex')
    document.body.style.overflow = 'hidden'
  }
  function closeExploitModal(event: React.MouseEvent): void {
    if (event && event.target !== document.getElementById('xmodal-backdrop')) {
      return
    }
    const backdrop = document.getElementById('xmodal-backdrop')!
    backdrop.classList.add('hidden')
    backdrop.classList.remove('flex')
    document.body.style.overflow = ''
  }

  function copyExploitOutput(): void {
    const text = document.getElementById('xmodal-pre')!.textContent
    if (!text) {
      return
    }
    navigator.clipboard
      .writeText(text)
      .then(() => {
        const btn = document.querySelector('#xmodal .bg-accent\\/10') as HTMLElement
        const orig = btn.textContent
        btn.textContent = '✅ Copied!'
        setTimeout(() => (btn.textContent = orig), 2000)
      })
      .catch(() => {
        const ta = document.createElement('textarea')
        ta.value = text
        document.body.appendChild(ta)
        ta.select()
        document.execCommand('copy')
        document.body.removeChild(ta)
      })
  }

  // ── Job list ───────────────────────────────────────────────────────────────
  async function refreshJobs(): Promise<void> {
    try {
      const jobs: AuditJob[] = await (await fetch('/api/jobs')).json()
      const _auditJobs = jobs.reduce<Record<string, AuditJob>>((__auditJobs, job) => {
        __auditJobs[job.job_id] = job
        return __auditJobs
      }, {})
      setAuditJobs(_auditJobs)
    } catch {
      /* TODO */
      console.error('Error occur while refreshing jobs!!')
    }
  }

  async function loadJob(jobId: string): Promise<void> {
    const job: AuditJob = await (await fetch(`/api/audit/${jobId}`)).json()
    updateDisplayedJobs(job)
  }

  // ── Firmware Upload ────────────────────────────────────────────────────────
  const uploadFirmware = async (): Promise<void> => {
    const binInput = document.getElementById('fw-upload-bin') as HTMLInputElement
    const zipInput = document.getElementById('fw-upload-zip') as HTMLInputElement
    const statusEl = document.getElementById('fw-upload-status') as HTMLElement

    const hasBin = binInput?.files?.length
    const hasZip = zipInput?.files?.length
    if (!hasBin && !hasZip) {
      statusEl.textContent = 'Select a firmware binary or ZIP first.'
      return
    }

    const fd = new FormData()
    if (hasBin && binInput.files![0]) fd.append('firmware_bin', binInput.files![0])
    if (hasZip && zipInput.files![0]) fd.append('firmware_zip', zipInput.files![0])

    statusEl.textContent = 'Uploading…'
    try {
      const resp = await fetch('/api/firmware/upload', { method: 'POST', body: fd })
      const data = await resp.json()
      if (!resp.ok) {
        statusEl.textContent = 'Error: ' + (data.error || resp.statusText)
        return
      }
      statusEl.textContent = 'Uploaded ✓'
      if (data.firmware_dir) {
        ;(document.getElementById('firmware-dir') as HTMLInputElement).value =
          data.firmware_dir
        if (!advancedOpen) setAdvancedOpen(true)
      }
      if (data.firmware_path) {
        ;(document.getElementById('firmware-path') as HTMLInputElement).value =
          data.firmware_path
        if (!advancedOpen) setAdvancedOpen(true)
      }
    } catch (e) {
      statusEl.textContent = 'Upload failed: ' + (e as Error).message
    }
  }

  // ── Static Analysis Panel ──────────────────────────────────────────────────
  const openStaticPanel = (): void => {
    const panel = document.getElementById('static-panel')!
    panel.style.display = 'block'
    panel.scrollIntoView({ behavior: 'smooth' })
    setStaticAnalyserIsOpen(true)
  }

  const closeStaticPanel = (): void => {
    const panel = document.getElementById('static-panel')!
    panel.style.display = 'none'
    setStaticAnalyserIsOpen(false)
  }

  useEffect(() => {
    // 1. Initialize the socket connection
    const _socket = io(`http://${process.env.NEXT_PUBLIC_API_SERVER}:5000`)
    setSocket(_socket)
    _socket.on('connect', () => {
      console.log(
        `🔗 Connected to socket server: http://${process.env.NEXT_PUBLIC_API_SERVER}:5000`
      )
    })

    _socket.on('progress', onProgress)
    _socket.on('audit_complete', onComplete)
    _socket.on('audit_error', onError)

    checkSystemStatus()
    refreshJobs()
    const checkStatusInterval = setInterval(checkSystemStatus, 10000)
    const refreshJobsInterval = setInterval(refreshJobs, 5000)

    // 3. Return the cleanup function
    return () => {
      // Clear all intervals
      clearInterval(checkStatusInterval)
      clearInterval(refreshJobsInterval)

      console.log('❌ Disconnecting socket')
      // Disconnect the socket and remove all event listeners
      _socket.off('progress')
      _socket.off('audit_complete')
      _socket.off('audit_error')
      _socket.disconnect()
    }
  }, [])

  return (
    <>
      <div id="app" className="flex h-screen w-screen flex-col overflow-hidden">
        <Header status={systemStatus} />

        {/* Main row */}
        <div id="main" className="flex min-h-0 flex-1 overflow-hidden">
          {/* Sidebar */}
          <div
            id="sidebar"
            className="bg-surface border-border flex min-h-0 w-75 flex-none flex-col overflow-x-hidden overflow-y-auto border-r"
          >
            <div className="border-border border-b p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Target
              </div>
              <input
                className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
                id="target-ip"
                placeholder="192.168.1.1 or 192.168.1.0/24"
              />
              <div className="text-muted mt-2.5 mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Scan Mode
              </div>
              <select
                className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
                id="scan-type"
                defaultValue={'full'}
              >
                <option value="quick">Quick — top ports</option>
                <option value="full">Full — all IoT ports</option>
                <option value="aggressive">Aggressive — OS + scripts</option>
              </select>
              <div className="mt-2.5">
                <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
                  <input type="checkbox" id="opt-exploits" className="accent-accent" />{' '}
                  Run exploit validation tests
                </label>
                <label className="text-muted hover:text-text mt-1 flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
                  <input
                    type="checkbox"
                    id="opt-cls"
                    defaultChecked
                    className="accent-accent"
                  />{' '}
                  CSA CLS(IoT) Level 4 audit
                </label>
              </div>
              <input
                className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mt-2 mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.8em] transition-colors outline-none"
                id="vendor-url"
                placeholder="Vendor URL for VDP check (optional)"
              />

              {/* Advanced / SP-151-5 options */}
              <button
                className="text-muted hover:text-text mt-2 mb-1 flex w-full cursor-pointer items-center gap-1.5 bg-transparent border-none p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
                onClick={() => setAdvancedOpen((o) => !o)}
                type="button"
              >
                <span>{advancedOpen ? '▾' : '▸'}</span>
                <span>SP-151-5 Options</span>
              </button>

              {advancedOpen && (
                <div className="border-border2 rounded-md border p-2.5 mt-0.5 mb-1.5 flex flex-col gap-1.5">
                  <div className="text-muted font-mono text-[0.66em] tracking-[1.5px] uppercase mb-0.5">
                    Portal / Web Interface
                  </div>
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="portal-url"
                    placeholder="Portal URL (e.g. http://192.168.1.1)"
                  />
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="portal-username"
                    placeholder="Admin username (optional)"
                    autoComplete="off"
                  />
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="portal-password"
                    type="password"
                    placeholder="Admin password (optional)"
                    autoComplete="new-password"
                  />
                  <div className="text-muted font-mono text-[0.66em] tracking-[1.5px] uppercase mt-1 mb-0.5">
                    Firmware
                  </div>
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="firmware-dir"
                    placeholder="Extracted firmware dir path (FW-2/FW-3)"
                  />
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="firmware-path"
                    placeholder="Raw firmware binary path (FU-5)"
                  />
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="update-url"
                    placeholder="Update channel URL (FU-1)"
                  />
                  <div className="text-muted font-mono text-[0.66em] tracking-[1.5px] uppercase mt-1 mb-0.5">
                    Traffic Capture
                  </div>
                  <input
                    className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
                    id="pcap-path"
                    placeholder="PCAP file path (CO-4/CO-5)"
                  />
                </div>
              )}

              <Button
                colorful
                disabled={activeJob !== null}
                onClick={() => startAudit(socket)}
              >
                ▶ START AUDIT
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
              <Button outline onClick={() => discoverHosts()}>
                🔍 SCAN LOCAL NETWORK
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
                        disabled={activeJob !== null}
                        onClick={() => auditHost(host.ip)}
                      >
                        AUDIT
                      </button>
                    </div>
                  ))}
              </div>
            </div>

            <div className="border-border border-b p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Firmware Upload
              </div>
              <div className="text-muted mb-2 font-mono text-[0.72em] leading-[1.7]">
                Upload firmware binary (FU-5 entropy) or extracted ZIP (FW-2/FW-3/FU-2/FU-3).
                Paths auto-fill into SP-151-5 options above.
              </div>
              <label className="text-muted mb-0.5 block font-mono text-[0.71em]">
                Raw binary (.bin / .img)
              </label>
              <input
                type="file"
                id="fw-upload-bin"
                accept=".bin,.img,.rom,.fw,.trx"
                className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] file:mr-2 file:cursor-pointer file:rounded file:border-0 file:bg-transparent file:font-mono file:text-[0.9em] file:text-accent"
              />
              <label className="text-muted mt-1.5 mb-0.5 block font-mono text-[0.71em]">
                Extracted filesystem (.zip)
              </label>
              <input
                type="file"
                id="fw-upload-zip"
                accept=".zip"
                className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] file:mr-2 file:cursor-pointer file:rounded file:border-0 file:bg-transparent file:font-mono file:text-[0.9em] file:text-accent"
              />
              <Button outline onClick={uploadFirmware} className="mt-2">
                ⬆ UPLOAD FIRMWARE
              </Button>
              <div
                id="fw-upload-status"
                className="text-muted mt-1 font-mono text-[0.73em]"
              />
            </div>

            <div className="border-border border-b p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Static / Evidence Analysis
              </div>
              <div className="text-muted mb-2 font-mono text-[0.72em] leading-[1.7]">
                Covers 8 provisions not testable via network scan (5.1-2, 5.3-2, 5.3-10,
                5.4-1/2/3/4, 5.8-2)
              </div>
              <Button
                outline
                onClick={() =>
                  staticAnalyserIsOpen ? closeStaticPanel() : openStaticPanel()
                }
              >
                🧪 {staticAnalyserIsOpen ? 'CLOSE' : 'OPEN'} STATIC ANALYSER
              </Button>
            </div>
            <div className="flex-1 p-4">
              <div className="text-muted mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
                Audit History
              </div>
              {auditJobs &&
                Object.entries(auditJobs).map(([jobId, job]) => (
                  <div
                    key={jobId}
                    className={clsx(
                      'mb-1.5 cursor-pointer rounded-md border p-2.5 font-mono text-[0.77em] transition-all',
                      jobId in displayedJobs
                        ? [
                            'bg-surface2 border-accent',
                            job.status !== 'completed' && 'hover:cursor-not-allowed',
                          ]
                        : 'hover:bg-surface2 hover:border-border2 border-transparent'
                    )}
                    onClick={() => {
                      if (!(jobId in displayedJobs)) {
                        loadJob(jobId)
                      } else if (activeJob?.job_id !== jobId) {
                        unloadDisplayedJob(job)
                      }
                    }}
                  >
                    <div className="text-accent font-bold">{esc(job.target)}</div>
                    <div>
                      <span
                        className={clsx(
                          'mt-0.75 inline-block rounded-[3px] px-1.75 py-0.5 text-[0.85em] uppercase',
                          job.status == 'completed'
                            ? 'bg-green/10 text-green'
                            : job.status == 'running'
                              ? 'bg-accent/10 text-accent'
                              : job.status == 'failed'
                                ? 'bg-red/10 text-red'
                                : 'bg-orange/10 text-orange'
                        )}
                      >
                        {job.status}
                      </span>
                      <span className="text-muted ml-1.5 text-[0.79em]">
                        {new Date(job.created_at).toLocaleString()}
                      </span>
                    </div>
                  </div>
                ))}
            </div>
          </div>

          {/* Content area */}
          <div
            id="content"
            className="bg-bg block min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-scroll p-6"
          >
            {activeJob && <AuditProgress job={activeJob} />}
            {Object.values(displayedJobs)
              .filter((_job) => _job.status === 'completed')
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .map((_job) => (
                <AuditResult
                  key={_job.created_at}
                  job={_job}
                  openExploitModal={openExploitModal}
                />
              ))}
            <StaticAnalyser />
            {activeJob == null &&
              Object.keys(displayedJobs).length == 0 &&
              !staticAnalyserIsOpen && <EmptyState />}
          </div>
        </div>
      </div>

      {/* AI Exploit Generator Modal */}
      <div
        className="fixed inset-0 z-1000 hidden items-start justify-center overflow-y-auto bg-black/85 px-5 py-10"
        id="xmodal-backdrop"
        onClick={(event) => closeExploitModal(event)}
      >
        <div
          className="bg-surface border-red/50 w-full max-w-225 shrink-0 rounded-xl border shadow-[0_0_60px_rgba(255,45,85,.2)]"
          id="xmodal"
        >
          <div className="border-red/20 flex items-center gap-3 rounded-t-xl border-b bg-[#0a0e1a] px-5 py-4">
            <span
              className="border-red/30 border-t-red hidden h-4.5 w-4.5 shrink-0 animate-spin rounded-full border-2"
              id="xmodal-spin"
            ></span>
            <span
              className="text-red flex-1 font-mono text-[0.9em] tracking-[2px] uppercase"
              id="xmodal-title"
            >
              🔥 AI Exploit Generator
            </span>
            <button
              className="bg-accent/10 border-accent/30 text-accent hover:bg-accent/20 cursor-pointer rounded border px-3 py-1 font-mono text-[0.8em] transition-all"
              onClick={() => copyExploitOutput()}
            >
              📋 Copy All
            </button>
            <button
              className="border-border2 text-muted hover:border-red hover:text-red cursor-pointer rounded border bg-transparent px-3 py-1 font-mono text-[0.8em] transition-all"
              onClick={(event) => closeExploitModal(event)}
            >
              ✕ Close
            </button>
          </div>
          <div
            className="bg-bg text-muted border-border border-b px-5 py-2.5 font-mono text-[0.75em]"
            id="xmodal-meta"
          ></div>
          <div className="bg-bg min-h-50 rounded-b-xl p-5">
            <pre
              className="text-text m-0 font-mono text-[0.82em] leading-[1.7] wrap-break-word whitespace-pre-wrap"
              id="xmodal-pre"
            ></pre>
          </div>
        </div>
      </div>
    </>
  )
}
