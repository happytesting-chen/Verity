import { ChangeEvent } from 'react'
import { boolToString } from '@/utils/helpers'

export type Questionnaire = {
  force_password_change_on_init?: boolean
  password_generation_method?: string
  password_generation_location?: string
  sample_passwords?: string
  public_info_references?: string
  has_anti_rollback?: boolean
  rollback_mechanism?: string
  rejects_modified_firmware?: boolean
  firmware_integrity_check?: string
  manual_update_rejection_tested?: boolean
  update_trust_relationship_type?: string
  update_crypto_algorithm?: string
  hub_verifies_update?: boolean
  manual_update_uses_digital_signature?: boolean
  stores_admin_password?: boolean
  stores_device_private_key?: boolean
  stores_root_encryption_key?: boolean
  sensitive_storage_mechanism?: string
  password_hash_algorithm?: string
  other_sensitive_parameters?: string
  has_hardcoded_unique_per_device_ids?: boolean
  hardcoded_id_types?: string
  hardcoded_id_tamper_mechanism?: string
  has_hardcoded_critical_security_params?: boolean
  hardcoded_params_not_in_operational_use?: boolean
  critical_params_unique_per_device?: boolean
  uses_shared_class_key?: boolean
  critical_params_generation_method?: string
  sample_key_hashes?: string
  device_transmits_no_personal_data?: boolean
  personal_data_transmitted?: string
  personal_data_transmission_channels?: string
  personal_data_uses_tls?: boolean
  personal_data_tls_version?: string
  personal_data_cipher_suite?: string
  personal_data_encryption_algorithm?: string
}

interface StaticAnalyserProps {
  data: Questionnaire
  onChange: (data: Questionnaire) => void
}

export const StaticAnalyser = ({ data, onChange }: StaticAnalyserProps) => {
  const handleCheckboxChange = (event: ChangeEvent<HTMLInputElement>) => {
    const { name, checked } = event.target
    onChange({
      ...data,
      [name]: checked,
    })
  }

  const handleSelectChange = (event: ChangeEvent<HTMLSelectElement>) => {
    const { name, value } = event.target
    let _value = undefined
    if (value === 'true') {
      _value = true
    } else if (value === 'false') {
      _value = false
    }
    onChange({
      ...data,
      [name]: _value,
    })
  }

  const handleInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const { name, value } = event.target
    onChange({
      ...data,
      [name]: value,
    })
  }

  return (
    <div>
      <div className="text-muted mb-4 font-mono text-[0.78em] leading-[1.7]">
        Complete the developer declaration questionnaire below. Each field maps directly
        to a CLS(IoT) provision requirement. (CCC SP-151-4 §5.1-2, 5.3-2, 5.3-10,
        5.4-1/2/3/4, 5.8-2)
      </div>

      <div className="flex flex-col gap-1">
        {/* 5.1-2 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.1-2 — Password Generation Randomness
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device force user to set password on first boot?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="force_password_change_on_init"
            value={boolToString(data.force_password_change_on_init)}
            onChange={handleSelectChange}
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
            name="password_generation_method"
            value={data.password_generation_method ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. CSPRNG via /dev/urandom, hardware RNG"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Password generation location
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="password_generation_location"
            value={data.password_generation_location ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. during factory provisioning, on first boot"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            10 sample pre-loaded passwords (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="sample_passwords"
            value={data.sample_passwords ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. aX9!mK2p, zR4#nL7q, ..."
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Public info available per device (for relatability check)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="public_info_references"
            value={data.public_info_references ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. MAC, serial_number, SSID (comma-separated)"
          />
        </div>

        {/* 5.3-2 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.3-2 — Anti-Rollback &amp; Modified Firmware Rejection
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device have anti-rollback protection?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="has_anti_rollback"
            value={boolToString(data.has_anti_rollback)}
            onChange={handleSelectChange}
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
            name="rollback_mechanism"
            value={data.rollback_mechanism ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. monotonic eFuse counter, secure boot version check"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device reject modified/unsigned firmware?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="rejects_modified_firmware"
            value={boolToString(data.rejects_modified_firmware)}
            onChange={handleSelectChange}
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
            name="firmware_integrity_check"
            value={data.firmware_integrity_check ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. RSA-4096-SHA512 digital signature, ECDSA P-384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Was manual update rejection tested (older + modified firmware)?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="manual_update_rejection_tested"
            value={boolToString(data.manual_update_rejection_tested)}
            onChange={handleSelectChange}
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes — tested and confirmed</option>
            <option value="false">No — not yet tested</option>
          </select>
        </div>

        {/* 5.3-10 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.3-10 — Update Authenticity via Trust Relationship
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Trust relationship type for update verification
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="update_trust_relationship_type"
            value={data.update_trust_relationship_type ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. digital signature, key-pair authentication, SSL pinning"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Cryptographic algorithm used
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="update_crypto_algorithm"
            value={data.update_crypto_algorithm ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. RSA-4096-SHA512, ECDSA-P384-SHA384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Is a hub responsible for verifying update integrity?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="hub_verifies_update"
            value={boolToString(data.hub_verifies_update)}
            onChange={handleSelectChange}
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
            name="manual_update_uses_digital_signature"
            value={boolToString(data.manual_update_uses_digital_signature)}
            onChange={handleSelectChange}
          >
            <option value="">— Not declared —</option>
            <option value="true">Yes</option>
            <option value="false">No</option>
          </select>
        </div>

        {/* 5.4-1 */}
        <div className="flex flex-col">
          <div className="text-accent mt-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-1 — Sensitive Security Parameters Securely Stored
          </div>
          <div className="mb-2 grid grid-cols-3 gap-2">
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                name="stores_admin_password"
                className="accent-accent"
                checked={data.stores_admin_password ?? false}
                onChange={handleCheckboxChange}
              />{' '}
              Stores admin password
            </label>
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                name="stores_device_private_key"
                className="accent-accent"
                checked={data.stores_device_private_key ?? false}
                onChange={handleCheckboxChange}
              />{' '}
              Stores device private key
            </label>
            <label className="text-muted hover:text-text flex cursor-pointer items-center gap-2 py-0.75 text-[0.84em] transition-colors">
              <input
                type="checkbox"
                name="stores_root_encryption_key"
                className="accent-accent"
                checked={data.stores_root_encryption_key ?? false}
                onChange={handleCheckboxChange}
              />{' '}
              Stores root encryption key
            </label>
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Storage mechanism description
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="sensitive_storage_mechanism"
            value={data.sensitive_storage_mechanism ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. AES-256 encrypted, key in TPM; TEE; Android Keystore"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Password hash algorithm (if passwords stored)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="password_hash_algorithm"
            value={data.password_hash_algorithm ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. bcrypt cost=12, PBKDF2-SHA256 iterations=100000, Argon2id"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Other sensitive parameters stored (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="other_sensitive_parameters"
            value={data.other_sensitive_parameters ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. Wi-Fi PSK, OAuth token, API key"
          />
        </div>

        {/* 5.4-2 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-2 — Hard-coded Unique Identifiers Resist Tampering
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are hard-coded unique per-device identifiers used?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="has_hardcoded_unique_per_device_ids"
            value={boolToString(data.has_hardcoded_unique_per_device_ids)}
            onChange={handleSelectChange}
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
            name="hardcoded_id_types"
            value={data.hardcoded_id_types ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. device serial number, manufacturing ID, chip UID"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Tamper-resistance mechanism
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="hardcoded_id_tamper_mechanism"
            value={data.hardcoded_id_tamper_mechanism ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. stored in OTP eFuse, burned into ROM at manufacturing, secure element"
          />
        </div>

        {/* 5.4-3 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-3 — No Hard-coded Critical Security Parameters in Source
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Do hard-coded critical security parameters exist in source code?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="has_hardcoded_critical_security_params"
            value={boolToString(data.has_hardcoded_critical_security_params)}
            onChange={handleSelectChange}
          >
            <option value="">— Not declared —</option>
            <option value="false">No — none present</option>
            <option value="true">Yes — but replaced before operational use</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are any hard-coded params confirmed inactive in production?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="hardcoded_params_not_in_operational_use"
            value={boolToString(data.hardcoded_params_not_in_operational_use)}
            onChange={handleSelectChange}
          >
            <option value="">— Not applicable —</option>
            <option value="true">
              Yes — confirmed replaced/inactive in production firmware
            </option>
            <option value="false">No — hard-coded params still active</option>
          </select>
        </div>

        {/* 5.4-4 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.4-4 — Critical Security Parameters Unique Per Device
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Are critical security parameters unique per device?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="critical_params_unique_per_device"
            value={boolToString(data.critical_params_unique_per_device)}
            onChange={handleSelectChange}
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
            name="uses_shared_class_key"
            value={boolToString(data.uses_shared_class_key)}
            onChange={handleSelectChange}
          >
            <option value="">— Not declared —</option>
            <option value="false">No — all keys are unique per device</option>
            <option value="true">Yes — shared class key used (violation)</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Generation method for critical security parameters
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="critical_params_generation_method"
            value={data.critical_params_generation_method ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. PKI cert per device, HSM-generated key pair at manufacturing"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            SHA-256 hashes of public keys from 5+ different device units
            (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="sample_key_hashes"
            value={data.sample_key_hashes ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. a3f2..., b8c1..., d4e9... (one hash per device unit)"
          />
        </div>

        {/* 5.8-2 */}
        <div className="flex flex-col">
          <div className="text-accent mb-2.5 font-mono text-[0.82em] font-bold tracking-[0.5px]">
            5.8-2 — Sensitive Personal Data Transmission Protected
          </div>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Does device transmit NO personal data (provision N/A)?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="device_transmits_no_personal_data"
            value={boolToString(data.device_transmits_no_personal_data)}
            onChange={handleSelectChange}
          >
            <option value="">— Device transmits personal data —</option>
            <option value="true">Yes — no personal data transmitted (N/A)</option>
          </select>
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Types of personal data transmitted (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="personal_data_transmitted"
            value={data.personal_data_transmitted ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. email, location, usage telemetry, device events"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Personal data transmission channels (comma-separated)
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="personal_data_transmission_channels"
            value={data.personal_data_transmission_channels ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. device to cloud API, companion app to cloud"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            TLS used for personal data transmission?
          </label>
          <select
            className="bg-bg border-border2 text-text w-full cursor-pointer rounded-md border px-2.5 py-2 font-mono text-[0.84em] outline-none"
            name="personal_data_uses_tls"
            value={boolToString(data.personal_data_uses_tls)}
            onChange={handleSelectChange}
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
            name="personal_data_tls_version"
            value={data.personal_data_tls_version ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. TLS 1.2, TLS 1.3"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Cipher suite
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="personal_data_cipher_suite"
            value={data.personal_data_cipher_suite ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. ECDHE-RSA-AES256-GCM-SHA384"
          />
          <label className="text-muted mt-2 mb-1 block font-mono text-[0.73em]">
            Encryption algorithm for personal data at rest
          </label>
          <input
            className="bg-bg border-border2 text-text placeholder:text-muted focus:border-accent mb-1.5 w-full rounded-md border px-2.75 py-2.25 font-mono text-[0.88em] transition-colors outline-none"
            name="personal_data_encryption_algorithm"
            value={data.personal_data_encryption_algorithm ?? ''}
            onChange={handleInputChange}
            placeholder="e.g. AES-256-GCM"
          />
        </div>
      </div>
    </div>
  )
}
