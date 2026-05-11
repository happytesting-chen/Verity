import { ChangeEvent, useRef, useState } from 'react'
import { ArrowDownTrayIcon, ArrowUpTrayIcon } from '@heroicons/react/20/solid'
import { Button } from '@/components/button'
import clsx from 'clsx'
import { Input } from '@/components/input'
import { Questionnaire, DeclarationForm } from '@/components/declaration-form'
import { POST_UPLOAD_API } from '@/utils/constants'

export type AuditFormData = {
  vendor_url?: string
  portal_url?: string
  portal_username?: string
  portal_password?: string
  portal_password_empty?: boolean
  firmware_bin_file_id?: string
  firmware_zip_file_id?: string
  update_url?: string
  pcap_file_id?: string
  questionnaire?: Questionnaire
}

type FileUploadState = {
  file: File | null
  uploading: boolean
  uploaded: { fileId: string; filename: string; size: number } | null
  error: string | null
}

const initUpload: FileUploadState = {
  file: null,
  uploading: false,
  uploaded: null,
  error: null,
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

interface AuditFormProps {
  targetIP: string
  setTargetIP: (ip: string) => void
  startAudit: (ip: string, formData: AuditFormData) => void
}

export const AuditForm = ({ targetIP, setTargetIP, startAudit }: AuditFormProps) => {
  const [formData, setFormData] = useState<AuditFormData>({})

  const [showQuestionnaire, setShowQuestionnaire] = useState(false)
  const [showVDPOptions, setShowVDPOptions] = useState(false)
  const [showPortalOptions, setShowPortalOptions] = useState(false)
  const [showFirmwareOptions, setShowFirmwareOptions] = useState(false)
  const [showTrafficCaptureOptions, setShowTrafficCaptureOptions] = useState(false)

  const [binUpload, setBinUpload] = useState<FileUploadState>(initUpload)
  const [zipUpload, setZipUpload] = useState<FileUploadState>(initUpload)
  const [pcapUpload, setPcapUpload] = useState<FileUploadState>(initUpload)

  const binInputRef = useRef<HTMLInputElement>(null)
  const zipInputRef = useRef<HTMLInputElement>(null)
  const pcapInputRef = useRef<HTMLInputElement>(null)
  const jsonInputRef = useRef<HTMLInputElement>(null)

  const handleCheckboxChange = (event: ChangeEvent<HTMLInputElement>) => {
    const { name, checked } = event.target
    setFormData((prevData) => ({
      ...prevData,
      [name]: checked,
    }))
  }

  const handleInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const { name, value } = event.target
    setFormData((prevData) => ({
      ...prevData,
      [name]: value,
    }))
  }

  const handleQuestionnaireChange = (questionnaire: Questionnaire) => {
    setFormData((prevData) => ({
      ...prevData,
      questionnaire: { ...questionnaire },
    }))
  }

  const handleExport = () => {
    const blob = new Blob([JSON.stringify({ targetIP, formData }, null, 2)], {
      type: 'application/json',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'audit-form.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleImport = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) {
      return
    }
    const reader = new FileReader()
    reader.onload = (evt) => {
      try {
        const parsed = JSON.parse(evt.target?.result as string)
        if (parsed.targetIP) {
          setTargetIP(parsed.targetIP)
        }
        if (parsed.formData) {
          setFormData(parsed.formData)
          if (parsed.formData.questionnaire) {
            setShowQuestionnaire(true)
          }
          if (parsed.formData.vendor_url) {
            setShowVDPOptions(true)
          }
          if (
            parsed.formData.portal_url ||
            parsed.formData.portal_username ||
            parsed.formData.portal_password
          ) {
            setShowPortalOptions(true)
          }
          if (
            parsed.formData.firmware_bin_file_id ||
            parsed.formData.firmware_zip_file_id ||
            parsed.formData.update_url
          ) {
            setShowFirmwareOptions(true)
          }
          if (parsed.formData.pcap_file_id) {
            setShowTrafficCaptureOptions(true)
          }
        }
      } catch {
        // ignore malformed JSON
      }
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  const uploadFirmwareBin = async () => {
    if (!binUpload.file) {
      return
    }
    setBinUpload((s) => ({ ...s, uploading: true, error: null }))
    try {
      const fd = new FormData()
      fd.append('upload_file', binUpload.file)
      const resp = await fetch(POST_UPLOAD_API, { method: 'POST', body: fd })
      const data = await resp.json()
      if (!resp.ok) {
        throw new Error(data.error || 'Upload failed')
      }
      setBinUpload((s) => ({
        ...s,
        uploading: false,
        uploaded: {
          fileId: data.file_id,
          filename: data.filename,
          size: data.size,
        },
      }))
      setFormData((prev) => ({ ...prev, firmware_bin_file_id: data.file_id }))
    } catch (e) {
      setBinUpload((s) => ({ ...s, uploading: false, error: (e as Error).message }))
    }
  }

  const uploadFirmwareZip = async () => {
    if (!zipUpload.file) {
      return
    }
    setZipUpload((s) => ({ ...s, uploading: true, error: null }))
    try {
      const fd = new FormData()
      fd.append('upload_file', zipUpload.file)
      const resp = await fetch(`${POST_UPLOAD_API}?auto_extract=true`, {
        method: 'POST',
        body: fd,
      })
      const data = await resp.json()
      if (!resp.ok) {
        throw new Error(data.error || 'Upload failed')
      }
      setZipUpload((s) => ({
        ...s,
        uploading: false,
        uploaded: {
          fileId: data.file_id,
          filename: data.filename,
          size: data.size,
        },
      }))
      setFormData((prev) => ({ ...prev, firmware_zip_file_id: data.file_id }))
    } catch (e) {
      setZipUpload((s) => ({ ...s, uploading: false, error: (e as Error).message }))
    }
  }

  const uploadPcap = async () => {
    if (!pcapUpload.file) {
      return
    }
    setPcapUpload((s) => ({ ...s, uploading: true, error: null }))
    try {
      const fd = new FormData()
      fd.append('upload_file', pcapUpload.file)
      const resp = await fetch(POST_UPLOAD_API, { method: 'POST', body: fd })
      const data = await resp.json()
      if (!resp.ok) {
        throw new Error(data.error || 'Upload failed')
      }
      setPcapUpload((s) => ({
        ...s,
        uploading: false,
        uploaded: {
          fileId: data.file_id,
          filename: data.filename,
          size: data.size,
        },
      }))
      setFormData((prev) => ({ ...prev, pcap_file_id: data.file_id }))
    } catch (e) {
      setPcapUpload((s) => ({ ...s, uploading: false, error: (e as Error).message }))
    }
  }

  return (
    <div>
      <div className="mb-2.5 flex items-center justify-between">
        <div className="text-accent font-mono text-[0.68em] tracking-[2px] uppercase">
          Target Host
        </div>
        <div className="flex items-center gap-0.5">
          <input
            ref={jsonInputRef}
            type="file"
            accept=".json"
            className="hidden"
            onChange={handleImport}
          />
          <button
            type="button"
            title="Import form data"
            onClick={() => jsonInputRef.current?.click()}
            className="text-muted hover:text-accent rounded p-1 transition-colors"
          >
            <ArrowDownTrayIcon className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            title="Export form data"
            onClick={handleExport}
            className="text-muted hover:text-accent rounded p-1 transition-colors"
          >
            <ArrowUpTrayIcon className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
      <Input
        className="mb-1.5"
        type="text"
        placeholder="e.g. 192.168.1.1"
        value={targetIP}
        onChange={(e) => setTargetIP(e.target.value)}
      />

      {/* ----------- Developer Declaration Questionnaire -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowQuestionnaire((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showQuestionnaire ? '▾' : '▸'}</span>
          <span>Developer Declaration Questionnaire</span>
        </button>
        <div
          className={clsx(
            'flex flex-col gap-1.5',
            showQuestionnaire ? 'block' : 'hidden'
          )}
        >
          <DeclarationForm
            data={formData.questionnaire ?? {}}
            onChange={handleQuestionnaireChange}
          />
        </div>
      </div>

      {/* ----------- Vulnerability Disclosure Policy Options -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowVDPOptions((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showVDPOptions ? '▾' : '▸'}</span>
          <span>Vulnerability Disclosure Policy (VDP) Options</span>
        </button>
        <div
          className={clsx('flex flex-col gap-1.5', showVDPOptions ? 'block' : 'hidden')}
        >
          <Input
            name="vendor_url"
            placeholder="Vendor URL for VDP check (optional)"
            value={formData.vendor_url ?? ''}
            onChange={handleInputChange}
          />
        </div>
      </div>

      {/* ----------- Portal / web interface options -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowPortalOptions((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showPortalOptions ? '▾' : '▸'}</span>
          <span>Portal / Web Interface Options</span>
        </button>
        <div
          className={clsx(
            'flex flex-col gap-1.5',
            showPortalOptions ? 'block' : 'hidden'
          )}
        >
          <Input
            name="portal_url"
            placeholder="Portal URL (e.g. http://192.168.1.1)"
            value={formData.portal_url ?? ''}
            onChange={handleInputChange}
          />
          <Input
            name="portal_username"
            placeholder="Admin username (optional)"
            autoComplete="off"
            value={formData.portal_username ?? ''}
            onChange={handleInputChange}
          />
          <Input
            name="portal_password"
            type="password"
            placeholder="Admin password (optional)"
            autoComplete="new-password"
            disabled={formData.portal_password_empty}
            value={
              formData.portal_password_empty ? '' : (formData.portal_password ?? '')
            }
            onChange={handleInputChange}
          />
          <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
            <input
              type="checkbox"
              name="portal_password_empty"
              className="accent-accent"
              checked={formData.portal_password_empty ?? false}
              onChange={handleCheckboxChange}
            />{' '}
            Use empty string as password
          </label>
        </div>
      </div>

      {/* ----------- Firmware options -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowFirmwareOptions((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showFirmwareOptions ? '▾' : '▸'}</span>
          <span>Firmware Options</span>
        </button>
        <div
          className={clsx(
            'flex flex-col gap-1.5',
            showFirmwareOptions ? 'block' : 'hidden'
          )}
        >
          <div className="text-muted mb-2 font-mono text-[0.72em] leading-[1.7]">
            Upload firmware binary (FU-5 entropy) or extracted ZIP
            (FW-2/FW-3/FU-2/FU-3).
          </div>

          {/* Binary upload */}
          <label className="text-muted mb-0.5 block font-mono text-[0.71em]">
            Raw binary (.bin / .img)
          </label>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => binInputRef.current?.click()}
              className="bg-bg border-border2 text-text hover:border-accent cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors"
            >
              {binUpload.file ? binUpload.file.name : 'Browse…'}
            </button>
            <input
              ref={binInputRef}
              type="file"
              accept=".bin,.img"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0] ?? null
                setBinUpload({ ...initUpload, file })
                setFormData((prev) => ({ ...prev, firmware_bin_file_id: undefined }))
              }}
            />
            <button
              type="button"
              disabled={!binUpload.file || binUpload.uploading || !!binUpload.uploaded}
              onClick={uploadFirmwareBin}
              className="border-border2 text-accent hover:border-accent disabled:text-muted cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors disabled:cursor-not-allowed"
            >
              {binUpload.uploading ? 'Uploading…' : 'Upload'}
            </button>
          </div>
          {binUpload.uploaded && (
            <div className="text-accent font-mono text-[0.71em]">
              ✓ {binUpload.uploaded.filename} ({formatBytes(binUpload.uploaded.size)})
            </div>
          )}
          {binUpload.error && (
            <div className="font-mono text-[0.71em] text-red-400">
              {binUpload.error}
            </div>
          )}

          {/* ZIP upload */}
          <label className="text-muted mt-1.5 mb-0.5 block font-mono text-[0.71em]">
            Extracted filesystem (.zip)
          </label>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => zipInputRef.current?.click()}
              className="bg-bg border-border2 text-text hover:border-accent cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors"
            >
              {zipUpload.file ? zipUpload.file.name : 'Browse…'}
            </button>
            <input
              ref={zipInputRef}
              type="file"
              accept=".zip"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0] ?? null
                setZipUpload({ ...initUpload, file })
                setFormData((prev) => ({ ...prev, firmware_zip_file_id: undefined }))
              }}
            />
            <button
              type="button"
              disabled={!zipUpload.file || zipUpload.uploading || !!zipUpload.uploaded}
              onClick={uploadFirmwareZip}
              className="border-border2 text-accent hover:border-accent disabled:text-muted cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors disabled:cursor-not-allowed"
            >
              {zipUpload.uploading ? 'Uploading…' : 'Upload'}
            </button>
          </div>
          {zipUpload.uploaded && (
            <div className="text-accent font-mono text-[0.71em]">
              ✓ {zipUpload.uploaded.filename} ({formatBytes(zipUpload.uploaded.size)})
            </div>
          )}
          {zipUpload.error && (
            <div className="font-mono text-[0.71em] text-red-400">
              {zipUpload.error}
            </div>
          )}
          <Input
            name="update_url"
            placeholder="Update channel URL (FU-1)"
            value={formData.update_url ?? ''}
            onChange={handleInputChange}
          />
        </div>
      </div>

      {/* ----------- Traffic Capture Options -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowTrafficCaptureOptions((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showTrafficCaptureOptions ? '▾' : '▸'}</span>
          <span>Traffic Capture Options</span>
        </button>
        <div
          className={clsx(
            'flex flex-col gap-1.5',
            showTrafficCaptureOptions ? 'block' : 'hidden'
          )}
        >
          {/* PCAP upload */}
          <label className="text-muted mb-0.5 block font-mono text-[0.71em]">
            Upload traffic capture (.pcap)
          </label>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => pcapInputRef.current?.click()}
              className="bg-bg border-border2 text-text hover:border-accent cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors"
            >
              {pcapUpload.file ? pcapUpload.file.name : 'Browse…'}
            </button>
            <input
              ref={pcapInputRef}
              type="file"
              accept=".pcap"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0] ?? null
                setPcapUpload({ ...initUpload, file })
                setFormData((prev) => ({ ...prev, pcap_file_id: undefined }))
              }}
            />
            <button
              type="button"
              disabled={
                !pcapUpload.file || pcapUpload.uploading || !!pcapUpload.uploaded
              }
              onClick={uploadPcap}
              className="border-border2 text-accent hover:border-accent disabled:text-muted cursor-pointer rounded-md border px-2 py-1.5 font-mono text-[0.76em] transition-colors disabled:cursor-not-allowed"
            >
              {pcapUpload.uploading ? 'Uploading…' : 'Upload'}
            </button>
          </div>
          {pcapUpload.uploaded && (
            <div className="text-accent font-mono text-[0.71em]">
              ✓ {pcapUpload.uploaded.filename} ({formatBytes(pcapUpload.uploaded.size)})
            </div>
          )}
          {pcapUpload.error && (
            <div className="font-mono text-[0.71em] text-red-400">
              {pcapUpload.error}
            </div>
          )}
        </div>
      </div>

      <Button colorful onClick={() => startAudit(targetIP, formData)}>
        ▶ START AUDIT
      </Button>
    </div>
  )
}
