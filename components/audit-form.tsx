import { ChangeEvent, useState } from 'react'
import { Button } from '@/components/button'
import clsx from 'clsx'
import { Input } from '@/components/input'

export type AuditFormData = {
  test_exploits?: boolean
  vendor_url?: string
  portal_url?: string
  portal_username?: string
  portal_password?: string
  portal_password_empty?: boolean
  firmware_dir?: string
  firmware_path?: string
  update_url?: string
  pcap_path?: string
}

interface AuditFormProps {
  targetIP: string
  setTargetIP: (ip: string) => void
  startAudit: (ip: string, formData: AuditFormData) => void
}

export const AuditForm = ({ targetIP, setTargetIP, startAudit }: AuditFormProps) => {
  const [formData, setFormData] = useState<AuditFormData>({})

  const [showVDPOptions, setShowVDPOptions] = useState(false)
  const [showPortalOptions, setShowPortalOptions] = useState(false)
  const [showFirmwareOptions, setShowFirmwareOptions] = useState(false)
  const [showTrafficCaptureOptions, setShowTrafficCaptureOptions] = useState(false)
  const [showMiscellaneousOptions, setShowMiscellaneousOptions] = useState(false)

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

  return (
    <div>
      <div className="text-accent mb-2.5 font-mono text-[0.68em] tracking-[2px] uppercase">
        Target Host
      </div>
      <Input
        className="mb-1.5"
        type="text"
        placeholder="e.g. 192.168.1.1"
        value={targetIP}
        onChange={(e) => setTargetIP(e.target.value)}
      />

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
            value={formData.portal_password_empty ? '' : (formData.portal_password ?? '')}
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
          <Input
            name="firmware_dir"
            placeholder="Extracted firmware dir path (FW-2/FW-3)"
            value={formData.firmware_dir ?? ''}
            onChange={handleInputChange}
          />
          <Input
            name="firmware_path"
            placeholder="Raw firmware binary path (FU-5)"
            value={formData.firmware_path ?? ''}
            onChange={handleInputChange}
          />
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
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none"
            name="pcap_path"
            placeholder="PCAP file path (CO-4/CO-5)"
            value={formData.pcap_path ?? ''}
            onChange={handleInputChange}
          />
        </div>
      </div>

      {/* ----------- Miscellaneous Options -------------------------------------------- */}
      <div className="border-border2 mt-0.5 mb-1.5 flex flex-col gap-1.5 rounded-md border p-2.5">
        <button
          className="text-accent hover:text-text mb-0.5 flex w-full cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-mono text-[0.72em] tracking-[1.5px] uppercase transition-colors"
          onClick={() => setShowMiscellaneousOptions((_prevState) => !_prevState)}
          type="button"
        >
          <span>{showMiscellaneousOptions ? '▾' : '▸'}</span>
          <span>Miscellaneous Options</span>
        </button>
        <div
          className={clsx(
            'flex flex-col gap-1.5',
            showMiscellaneousOptions ? 'block' : 'hidden'
          )}
        >
          <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
            <input
              type="checkbox"
              name="test_exploits"
              className="accent-accent"
              checked={formData.test_exploits ?? false}
              onChange={handleCheckboxChange}
            />{' '}
            Run exploit validation tests
          </label>
        </div>
      </div>

      <Button colorful onClick={() => startAudit(targetIP, formData)}>
        ▶ START AUDIT
      </Button>
    </div>
  )
}
