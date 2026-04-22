# Refactoring Plan: Individual Test Files

## Overview

Each test is separated into its own Python file named after its official
CLS document section. Files that are already one-test-per-file are renamed;
files containing multiple tests are split. Helper modules (exploit_tester.py,
portal_browser.py, field_classifier.py) keep their current names and receive
no metadata.

Old single-test files are deleted and replaced by the new named file.
Old multi-test files become thin wrappers that delegate to the new individual
files, so api.py and cls_checker.py require no changes.

static_analyzer.py becomes an orchestrator whose run_all() calls each
individual AM provision checker. The 16 provision files live in am_provisions/.

---

## Proposed File Tree

```
api/core/checks/
│
├── ports/
│   ├── mts_2_2_1_open_ports.py            # port classification (from service_checks.py PS-1)
│   ├── mts_2_2_2_known_exploits.py        # Routersploit/Metasploit matching (from service_checks.py PS-3)
│   ├── mts_2_8_2_default_creds_nonweb.py  # Telnet/FTP/SSH default creds (from service_checks.py PS-2) # This check still falls under 2_2_1. It is only invoked if Telnet/FTP/SSH services are found. You can still keep it as a separate file, and rename it to reflect that it is part of 2_2_1. 2_8_2 is a manual check.
│   ├── mts_2_9_3_debug_interfaces.py      # ADB/debug port detection (from disabled_services.py)
│   ├── mts_2_10_1_disabled_services.py    # WPS/HNAP/UPnP/NAT-PMP (from disabled_services.py) # This is 2_10_2
│   ├── exploit_tester.py                  # HELPER — no metadata, keeps its name
│   └── __init__.py
│
├── authentication/
│   ├── mts_2_8_1_brute_force.py           # lockout / rate-limiting (from brute_force.py)
│   ├── mts_2_8_3_default_password.py      # AU-2: default password change enforcement (from password_checks.py) # This requirement does not exist. In the document, only 2_8_1 and 2_8_3 do not require human intervention
│   ├── mts_2_8_4_password_complexity.py   # AU-3: complexity requirements (from password_checks.py) # This requirement is 2_10_3
│   ├── mts_2_8_5_password_rotation.py     # AU-4: no forced rotation (from password_checks.py) # This check should not exist
│   ├── mts_2_8_6_auth_policy.py           # AU-5: HTTPS login, MFA, HSTS (from policy_tester.py) # This should not exist
│   ├── mts_2_10_2_wps_pin.py              # AU-6: WPS PIN brute-force (from wps_tester.py) # This is 2_10_1
│   ├── portal_browser.py                  # HELPER — no metadata, keeps its name
│   └── __init__.py
│
├── communications/
│   ├── mts_2_5_1_secure_protocols.py      # CO-1: WPA2/3, MQTT/CoAP TLS defaults (from tls_checks.py)
│   ├── mts_2_5_2_mgmt_encryption.py       # CO-2: no cleartext management protocols (from tls_checks.py)
│   ├── mts_2_5_3_tls_quality.py           # CO-3: cipher suites, cert validity, Heartbleed (from tls_checks.py)
│   ├── mts_2_5_4_telemetry.py             # CO-4: unexpected telemetry exfiltration (from telemetry_monitor.py)
│   ├── mts_2_5_5_data_encryption.py       # CO-5: personal data encrypted in transit (from telemetry_monitor.py) # This should also fall under 2_5_4, and only invoked if telemetry is being sent out (therefore dependent on 2_5_4's result). Keep it as a separate file but rename accordingly
│   └── __init__.py
│
├── firmware/
│   ├── mts_2_3_1_firmware_retrieval.py    # STUB — firmware retrieval from device/vendor
│   ├── mts_2_3_2_account_audit.py         # undocumented accounts in /etc/passwd (from account_audit.py)
│   ├── mts_2_3_3_process_audit.py         # unnecessary running processes (from process_audit.py)
│   ├── mts_2_4_5_firmware_encryption.py   # entropy analysis / unencrypted firmware (from entropy_analysis.py) # Move this to /api/core/checks/firmware_update
│   └── __init__.py
│
├── firmware_update/
│   ├── mts_2_4_1_channel_security.py      # secure update channel HTTPS/TLS (from channel_security.py)
│   ├── mts_2_4_2_downgrade_protection.py  # anti-rollback patterns (from integrity_checks.py FU-2)
│   ├── mts_2_4_3_signature_verify.py      # firmware signing verification (from integrity_checks.py FU-3)
│   ├── mts_2_4_4_tampered_firmware.py     # tampered firmware rejection via portal (from upload_tests.py)
│   └── __init__.py # Add one more file. This other file will also be for 2_4_5, and is dependent on whether the firmware_encryption.py determines if the firmware binary is encrypted or not. This 2nd file is invoked when the firmware binary is encrypted, so it will try to retrieve the encryption key
│
├── portal/
│   ├── mts_2_6_1_endpoint_discovery.py    # three-phase web endpoint discovery (from endpoint_discovery.py)
│   ├── mts_2_6_2_auth_bypass.py           # auth bypass testing (from auth_bypass.py)
│   ├── mts_2_6_3_sql_injection.py         # SQL injection (from injection.py CP-3)
│   ├── mts_2_6_4_command_injection.py     # OS command injection (from injection.py CP-4)
│   ├── mts_2_6_5_session_security.py      # cookie flags, CSRF, session fixation (from session_security.py)
│   ├── mts_2_6_6_xss.py                   # reflected / stored XSS (from xss_checks.py)
│   ├── mts_2_10_4_wlan_isolation.py       # WLAN to management isolation (from wlan_isolation.py)
│   ├── field_classifier.py                # HELPER — no metadata, keeps its name
│   └── __init__.py
│
└── hub/                                    # NEW directory
    ├── mts_2_11_1_pairing_security.py     # STUB — smart home hub pairing security
    ├── mts_2_11_2_privacy_interfaces.py   # STUB — privacy interface controls
    └── __init__.py

api/core/checks/am_provisions/              # NEW directory (split from static_analyzer.py)
    ├── am_5_1_2_password_generation.py    # password randomness / brute-force resistance
    ├── am_5_1_4_password_change.py        # mechanism for user to change auth value
    ├── am_5_3_2_anti_rollback.py          # anti-rollback + modified firmware rejection
    ├── am_5_3_3_user_config.py            # updates must not modify user preferences
    ├── am_5_3_8_support_period_check.py   # device checks update support period on init
    ├── am_5_3_10_update_authenticity.py   # update authenticity via digital signature
    ├── am_5_3_13_end_of_life.py           # published end-of-life / support period
    ├── am_5_3_16_model_designation.py     # model identifier as recognisable element
    ├── am_5_4_1_encrypted_storage.py      # sensitive params encrypted in persistent storage
    ├── am_5_4_2_unique_identifiers.py     # hard-coded unique per-device identifiers
    ├── am_5_4_3_no_hardcoded_secrets.py   # no hard-coded critical security parameters
    ├── am_5_4_4_unique_per_device.py      # critical security params unique per device
    ├── am_5_5_8_lifecycle_management.py   # secure management of security params over lifecycle
    ├── am_5_8_2_sensitive_data_tx.py      # sensitive personal data transmission protected
    ├── am_5_8_3_cleartext_justification.py# cleartext data transmission justification
    ├── am_5_11_1_telemetry.py             # telemetry data necessary and proportionate
    └── __init__.py
```

---

## Inter-Test Dependencies

| Test file | Depends on | Reason |
|---|---|---|
| `mts_2_8_2_default_creds_nonweb` | `mts_2_2_2_known_exploits` | PS-3 fingerprints the device (brand/model) to select the right Routersploit credential list. Fingerprints are passed in to avoid re-probing the device. |
| `mts_2_6_3_sql_injection` | `mts_2_6_1_endpoint_discovery` | CP-1's Playwright crawl produces a form map and live login cookies. CP-3 reuses them so a second browser session is not needed. |
| `mts_2_6_4_command_injection` | `mts_2_6_1_endpoint_discovery` | Same as CP-3 — both tests consume the `prior_crawl` data from CP-1. |
| `mts_2_10_2_wps_pin` | `mts_2_10_1_disabled_services` | The `wps_detected` flag from the PS-4 result tells AU-6 whether WPS is enabled and PIN resistance testing is needed. |

---

## Open Questions

<!-- Add your comments / answers below each question -->

### 1. SQL and command injection pipeline call
Currently `injection_checker.run_2_6_3()` covers both CP-3 (SQL) and CP-4
(command injection) in a single api.py call, and returns a combined result
under the key `cp3_cp4`. After splitting into two files, should each get its
own separate call in the audit pipeline, or should they stay joined via a
shared `prior_crawl` passed to both?

They should get separate calls, but ensure that the information they require is still passed on to them

### 2. AM provision file interface
Each file in `am_provisions/` — should it expose a standalone class with a
`run()` method (same pattern as the MTS test files), or a simpler module-level
function?

For the AM provisions, we will settle those later. For now, DO NOT implement the "api/core/checks/am_provisions/" directory yet

### 3. Old multi-test file strategy
The plan is to keep old multi-test files (service_checks.py, tls_checks.py,
etc.) as thin wrappers that delegate to the new individual files, so api.py
and cls_checker.py do not need to change. Is this acceptable, or would you
prefer to update api.py to call each new test class directly and delete the
old wrapper files?

Update it so that each new test class is called. I do not want the old files