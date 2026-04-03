import clsx from 'clsx'
import { useState } from 'react'
import { StaticAnalysis } from '@/types/types'
import { boolVal, checkedVal, csvList, esc, strVal } from '@/utils/helpers'
import { StaticAnalysisResult } from '@/components/static-analysis-result'
import { Button } from '@/components/button'

type Questionnaire = Record<string, boolean | string | string[] | undefined>

export const StaticAnalyser = ({
  className,
}: React.ComponentPropsWithoutRef<'div'>) => {
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<StaticAnalysis | null>(null)
  const [error, setError] = useState('')

  const runStaticAnalysis = async (): Promise<void> => {
    setError('')
    setResult(null)
    setRunning(true)

    const firmwarePath = strVal('sa-firmware-path') || null
    const questionnaire: Questionnaire = {
      force_password_change_on_init: boolVal('sa-force-pw-change'),
      password_generation_method: strVal('sa-pw-gen-method'),
      password_generation_location: strVal('sa-pw-gen-location'),
      sample_passwords: csvList('sa-sample-passwords'),
      public_info_references: csvList('sa-public-info'),
      has_anti_rollback: boolVal('sa-anti-rollback'),
      rollback_mechanism: strVal('sa-rollback-mechanism'),
      rejects_modified_firmware: boolVal('sa-rejects-modified'),
      firmware_integrity_check: strVal('sa-fw-integrity'),
      manual_update_rejection_tested: boolVal('sa-manual-update-tested'),
      update_trust_relationship_type: strVal('sa-trust-type'),
      update_crypto_algorithm: strVal('sa-update-algo'),
      hub_verifies_update: boolVal('sa-hub-verifies'),
      manual_update_uses_digital_signature: boolVal('sa-manual-sig'),
      stores_admin_password: checkedVal('sa-stores-admin-pw'),
      stores_device_private_key: checkedVal('sa-stores-device-key'),
      stores_root_encryption_key: checkedVal('sa-stores-root-key'),
      sensitive_storage_mechanism: strVal('sa-storage-mechanism'),
      password_hash_algorithm: strVal('sa-hash-algo'),
      other_sensitive_parameters: csvList('sa-other-params'),
      has_hardcoded_unique_per_device_ids: boolVal('sa-has-hc-ids'),
      hardcoded_id_types: csvList('sa-hc-id-types'),
      hardcoded_id_tamper_mechanism: strVal('sa-hc-tamper'),
      has_hardcoded_critical_security_params: boolVal('sa-has-hc-csp'),
      hardcoded_params_not_in_operational_use: boolVal('sa-hc-not-in-use'),
      critical_params_unique_per_device: boolVal('sa-unique-per-device'),
      uses_shared_class_key: boolVal('sa-shared-key'),
      critical_params_generation_method: strVal('sa-csp-gen-method'),
      sample_key_hashes: csvList('sa-key-hashes'),
      device_transmits_no_personal_data: boolVal('sa-no-personal-data'),
      personal_data_transmitted: csvList('sa-pd-types'),
      personal_data_transmission_channels: csvList('sa-pd-channels'),
      personal_data_uses_tls: boolVal('sa-pd-tls'),
      personal_data_tls_version: strVal('sa-pd-tls-version'),
      personal_data_cipher_suite: strVal('sa-pd-cipher'),
      personal_data_encryption_algorithm: strVal('sa-pd-enc-algo'),
    }

    Object.keys(questionnaire).forEach((k) => {
      if (questionnaire[k] === undefined) {
        delete questionnaire[k]
      }
    })

    try {
      const resp = await fetch('/api/static/analyse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          firmware_path: firmwarePath,
          questionnaire,
        }),
      })
      const analysisResult: StaticAnalysis = await resp.json()
      setResult(analysisResult)
      setRunning(false)
    } catch (e) {
      setError((e as Error).message)
      setRunning(false)
    }
  }

  return (
    <div
      className={clsx(
        className,
        'bg-surface border-border display mb-5 hidden rounded-lg border'
      )}
      id="static-panel"
    >
      <div className="bg-surface2 border-border flex items-center gap-2.5 border-b px-5 py-3.25">
        <span className="text-accent">🧪</span>
        <span className="text-base font-bold tracking-wide text-white">
          STATIC / EVIDENCE-BASED ANALYSER
        </span>
        <span className="text-muted ml-auto font-mono text-[0.72em]">
          CCC SP-151-4 §5.1-2, 5.3-2, 5.3-10, 5.4-1/2/3/4, 5.8-2
        </span>
      </div>
      <div className="p-5">
        <div className="text-muted mb-4 font-mono text-[0.78em] leading-[1.7]">
          Complete the developer declaration questionnaire below. Where a
          firmware binary is available, provide its server-side path for
          automated string extraction. Each field maps directly to a CLS(IoT)
          provision requirement.
        </div>

        {/* Firmware path */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            🗂️ Firmware Binary (Optional)
          </div>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-firmware-path"
            placeholder="Server path to firmware .bin / extracted directory (optional)"
          />
          <div className="text-muted font-mono text-[0.7em]">
            If provided, the tool will extract strings and scan for hard-coded
            secrets, weak crypto, and plain HTTP URLs.
          </div>
        </div>

        {/* 5.1-2 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.1-2 — Password Generation Randomness
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device force user to set password on first boot?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-force-pw-change"
          >
            <option value="">— Not declared —</option>
            <option value="true">
              Yes — user must define password (provision N/A)
            </option>
            <option value="false">No — device uses pre-loaded passwords</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Password generation method
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pw-gen-method"
            placeholder="e.g. CSPRNG via /dev/urandom, hardware RNG"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Password generation location
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pw-gen-location"
            placeholder="e.g. during factory provisioning, on first boot"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            10 sample pre-loaded passwords (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-sample-passwords"
            placeholder="e.g. aX9!mK2p, zR4#nL7q, ..."
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Public info available per device (for relatability check)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-public-info"
            placeholder="e.g. MAC, serial_number, SSID (comma-separated)"
          />
        </div>

        {/* 5.3-2 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.3-2 — Anti-Rollback &amp; Modified Firmware Rejection
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device have anti-rollback protection?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-anti-rollback"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes</option>
            <option value="false">No</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Rollback mechanism
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-rollback-mechanism"
            placeholder="e.g. monotonic eFuse counter, secure boot version check"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device reject modified/unsigned firmware?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-rejects-modified"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes</option>
            <option value="false">No</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Firmware integrity check method
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-fw-integrity"
            placeholder="e.g. RSA-4096-SHA512 digital signature, ECDSA P-384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Was manual update rejection tested (older + modified firmware)?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-manual-update-tested"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes — tested and confirmed</option>
            <option value="false">No — not yet tested</option>
          </select>
        </div>

        {/* 5.3-10 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.3-10 — Update Authenticity via Trust Relationship
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Trust relationship type for update verification
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-trust-type"
            placeholder="e.g. digital signature, key-pair authentication, SSL pinning"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Cryptographic algorithm used
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-update-algo"
            placeholder="e.g. RSA-4096-SHA512, ECDSA-P384-SHA384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Is a hub responsible for verifying update integrity?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-hub-verifies"
          >
            <option value="">— Not applicable —</option>
            <option value="true">Yes — hub verifies updates</option>
            <option value="false">No — device verifies directly</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Do manual updates use digital signatures?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-manual-sig"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes</option>
            <option value="false">No</option>
          </select>
        </div>

        {/* 5.4-1 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-1 — Sensitive Security Parameters Securely Stored
          </div>
          <div className="mb-2 grid grid-cols-3 gap-2">
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                id="sa-stores-admin-pw"
                className="accent-accent"
              />{' '}
              Stores admin password
            </label>
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                id="sa-stores-device-key"
                className="accent-accent"
              />{' '}
              Stores device private key
            </label>
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                id="sa-stores-root-key"
                className="accent-accent"
              />{' '}
              Stores root encryption key
            </label>
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Storage mechanism description
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-storage-mechanism"
            placeholder="e.g. AES-256 encrypted, key in TPM; TEE; Android Keystore"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Password hash algorithm (if passwords stored)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-hash-algo"
            placeholder="e.g. bcrypt cost=12, PBKDF2-SHA256 iterations=100000, Argon2id"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Other sensitive parameters stored (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-other-params"
            placeholder="e.g. Wi-Fi PSK, OAuth token, API key"
          />
        </div>

        {/* 5.4-2 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-2 — Hard-coded Unique Identifiers Resist Tampering
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are hard-coded unique per-device identifiers used?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-has-hc-ids"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes</option>
            <option value="false">No — provision not applicable</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Types of hard-coded identifiers (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-hc-id-types"
            placeholder="e.g. device serial number, manufacturing ID, chip UID"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Tamper-resistance mechanism
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-hc-tamper"
            placeholder="e.g. stored in OTP eFuse, burned into ROM at manufacturing, secure element"
          />
        </div>

        {/* 5.4-3 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-3 — No Hard-coded Critical Security Parameters in Source
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Do hard-coded critical security parameters exist in source code?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-has-hc-csp"
          >
            <option value="">— Not declared —</option>
            <option value="false">No — none present</option>
            <option value="true">
              Yes — but replaced before operational use
            </option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are any hard-coded params confirmed inactive in production?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-hc-not-in-use"
          >
            <option value="">— Not applicable —</option>
            <option value="true">
              Yes — confirmed replaced/inactive in production firmware
            </option>
            <option value="false">No — hard-coded params still active</option>
          </select>
        </div>

        {/* 5.4-4 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-4 — Critical Security Parameters Unique Per Device
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are critical security parameters unique per device?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-unique-per-device"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes — unique per device</option>
            <option value="false">No — shared across devices</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device use a shared class-level key?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-shared-key"
          >
            <option value="">— Not declared —</option>
            <option value="false">No — all keys are unique per device</option>
            <option value="true">
              Yes — shared class key used (violation)
            </option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Generation method for critical security parameters
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-csp-gen-method"
            placeholder="e.g. PKI cert per device, HSM-generated key pair at manufacturing"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            SHA-256 hashes of public keys from 5+ different device units
            (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-key-hashes"
            placeholder="e.g. a3f2..., b8c1..., d4e9... (one hash per device unit)"
          />
        </div>

        {/* 5.8-2 */}
        <div className="border-border bg-bg mb-3.5 rounded-md border px-4 py-3.5">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.8-2 — Sensitive Personal Data Transmission Protected
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device transmit NO personal data (provision N/A)?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-no-personal-data"
          >
            <option value="">— Device transmits personal data —</option>
            <option value="true">
              Yes — no personal data transmitted (N/A)
            </option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Types of personal data transmitted (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pd-types"
            placeholder="e.g. email, location, usage telemetry, device events"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Personal data transmission channels (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pd-channels"
            placeholder="e.g. device to cloud API, companion app to cloud"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            TLS used for personal data transmission?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            id="sa-pd-tls"
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes — TLS used</option>
            <option value="false">No — TLS not used (violation)</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            TLS version
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pd-tls-version"
            placeholder="e.g. TLS 1.2, TLS 1.3"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Cipher suite
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pd-cipher"
            placeholder="e.g. ECDHE-RSA-AES256-GCM-SHA384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Encryption algorithm for personal data at rest
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            id="sa-pd-enc-algo"
            placeholder="e.g. AES-256-GCM"
          />
        </div>

        <Button colorful onClick={() => runStaticAnalysis()} disabled={running}>
          {running ? '⏳ Analysing…' : '🧪 RUN STATIC ANALYSIS'}
        </Button>
        <div id="sa-results" className="mt-4.5">
          {running && error.length === 0 && (
            <div className="text-muted font-mono text-[0.82em]">
              Running analysis…
            </div>
          )}
          {error.length !== 0 && (
            <div className="text-red font-mono text-[0.82em]">
              Error: {esc(error)}
            </div>
          )}
          {!running &&
            result &&
            (result.provisions ? (
              <StaticAnalysisResult data={result} />
            ) : (
              <div className="text-muted">No results.</div>
            ))}
        </div>
      </div>
    </div>
  )
}
