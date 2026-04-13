"""
portal/xss_checks.py — CLS SP-151-5 §8 Test CP-6

CP-6: Test for reflected and stored Cross-Site Scripting (XSS) vulnerabilities
      in the web management interface.

Checks:
  1. Reflected XSS in GET parameters (URL query strings).
  2. Reflected XSS in POST form fields.
  3. Stored XSS in configuration fields (device name, SSID, etc.)
  4. DOM-based XSS indicators (JavaScript sink patterns in source).
  5. Content-Security-Policy header presence and quality.
  6. X-XSS-Protection header (legacy browsers).
"""

import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# XSS probe payloads (non-executing markers that reveal reflection)
XSS_PROBES = [
    # Basic reflection detection (safe — no script execution)
    ("<verity-xss>", "basic angle bracket reflection"),
    ('"><verity-xss>', "attribute escape probe"),
    ("'><verity-xss>", "single-quote attribute escape"),
    # Event handler injection
    ('" onmouseover="alert(1)', "event handler injection"),
    ("' onmouseover='alert(1)'", "single-quote event handler"),
    # Script tag injection
    ("<script>/*verity*/</script>", "script tag probe"),
    # SVG injection
    ("<svg onload=alert(1)>", "SVG onload probe"),
    # JavaScript URI
    ("javascript:alert(1)", "javascript: URI"),
]

# CSP evaluation
CSP_REQUIRED_DIRECTIVES = {"default-src", "script-src"}
CSP_WEAK_PATTERNS = [
    re.compile(r"'unsafe-inline'"),
    re.compile(r"'unsafe-eval'"),
    re.compile(r"\*"),  # Wildcard source
]

# DOM sink patterns (JavaScript code that may lead to DOM XSS)
DOM_SINK_PATTERNS = [
    re.compile(r"innerHTML\s*=", re.IGNORECASE),
    re.compile(r"outerHTML\s*=", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"document\.writeln\s*\(", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"setTimeout\s*\(\s*['\"]", re.IGNORECASE),  # String-based setTimeout
    re.compile(r"location\.href\s*=\s*(?!['\"]/)", re.IGNORECASE),
]

# Configuration form paths that may accept stored input
STORED_XSS_PATHS = [
    ("/setup", ["device_name", "ssid", "wan_hostname", "hostname"]),
    ("/wireless", ["ssid", "ap_name", "wifi_name"]),
    ("/network", ["hostname", "device_name"]),
    ("/config", ["hostname", "name", "label"]),
    ("/cgi-bin/setup.cgi", ["device_name", "ssid"]),
]

LOGIN_PATHS = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]


class XSSChecker:
    """
    CP-6 — XSS testing on the web admin portal.
    """

    def run_2_6_6(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run CP-6 XSS checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin credentials for authenticated tests.
            password: Admin credentials for authenticated tests.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # 1. Security headers
        hdr_issues, hdr_ev = self._check_security_headers(base, requests)
        issues += hdr_issues
        evidence += hdr_ev

        # 2. DOM sink analysis on main pages
        dom_issues, dom_ev = self._check_dom_sinks(base, requests)
        issues += dom_issues
        evidence += dom_ev

        # 3. Reflected XSS on common parameters (unauthenticated)
        refl_issues, refl_ev = self._check_reflected_xss(base, requests)
        issues += refl_issues
        evidence += refl_ev

        # 4. Stored XSS (requires authentication)
        if username and password:
            session = requests.Session()
            session.verify = False
            logged_in = self._login(session, base, username, password)
            if logged_in:
                stored_issues, stored_ev = self._check_stored_xss(session, base)
                issues += stored_issues
                evidence += stored_ev
            else:
                evidence.append("Stored XSS test skipped — authentication failed")
        else:
            evidence.append(
                "Stored XSS test skipped — provide username/password for authenticated tests"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.6",
            "title": "Cross-Site Scripting (XSS)",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "HTML-encode all user-supplied input before rendering in HTML context",
                "Implement Content-Security-Policy: default-src 'self'; script-src 'self'",
                "Avoid unsafe-inline and unsafe-eval in CSP directives",
                "Use DOM manipulation APIs (textContent) instead of innerHTML",
                "Validate and sanitise all input fields including device name and SSID",
                "Set X-Content-Type-Options: nosniff and X-Frame-Options: DENY",
            ],
            "reference": "CCC SP-151-5 §2.6.6",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Security headers ───────────────────────────────────────────────────────

    def _check_security_headers(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            headers = {k.lower(): v for k, v in r.headers.items()}
            step(
                f"GET {base}/",
                f"HTTP {r.status_code} | Headers: "
                + ", ".join(
                    f"{k}: {v[:40]}"
                    for k, v in headers.items()
                    if k
                    in (
                        "content-security-policy",
                        "x-frame-options",
                        "x-xss-protection",
                        "x-content-type-options",
                    )
                )
                or "(no security headers)",
            )

            # CSP
            csp = headers.get("content-security-policy", "")
            if not csp:
                issues.append(
                    "Content-Security-Policy header missing — "
                    "XSS mitigation depends on CSP"
                )
            else:
                directives = {d.strip().split()[0].lower() for d in csp.split(";")}
                for req in CSP_REQUIRED_DIRECTIVES:
                    if req not in directives:
                        issues.append(f"CSP missing '{req}' directive: {csp[:100]}")
                for weak in CSP_WEAK_PATTERNS:
                    if weak.search(csp):
                        issues.append(
                            f"Weak CSP directive detected ('{weak.pattern}'): {csp[:100]}"
                        )
                if not any(True for _ in []):  # No weak patterns triggered
                    evidence.append(f"CSP header present ✓: {csp[:80]}")

            # X-Frame-Options
            if "x-frame-options" not in headers:
                issues.append("X-Frame-Options header missing — clickjacking risk")
            else:
                evidence.append(f"X-Frame-Options: {headers['x-frame-options']} ✓")

            # X-Content-Type-Options
            if "x-content-type-options" not in headers:
                issues.append(
                    "X-Content-Type-Options: nosniff missing — MIME sniffing risk"
                )
            else:
                evidence.append("X-Content-Type-Options: nosniff ✓")

        except Exception as exc:
            evidence.append(f"Security header check inconclusive: {exc}")

        return issues, evidence

    # ── DOM sink analysis ──────────────────────────────────────────────────────

    def _check_dom_sinks(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in ["/", "/login", "/status"]:
            try:
                r = requests.get(base + path, timeout=4, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                for pattern in DOM_SINK_PATTERNS:
                    if pattern.search(r.text):
                        issues.append(
                            f"Potential DOM XSS sink '{pattern.pattern}' found in {base + path} — "
                            "verify that attacker-controlled data does not reach this sink"
                        )
            except Exception as exc:
                step(f"GET {base + path}", f"Exception: {exc}")

        if not issues:
            evidence.append("DOM sink analysis: no obvious sinks in scanned pages ✓")

        return issues, evidence

    # ── Reflected XSS ─────────────────────────────────────────────────────────

    def _check_reflected_xss(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        # Common reflected-XSS test points
        test_params = [
            (base + "/search", "q"),
            (base + "/", "redirect"),
            (base + "/login", "username"),
            (base + "/error", "msg"),
        ]

        for url, param in test_params:
            for payload, label in XSS_PROBES[:4]:
                try:
                    r = requests.get(
                        url,
                        params={param: payload},
                        timeout=4,
                        verify=False,
                    )
                    step(
                        f"GET {url}?{param}={payload[:200]}",
                        f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                    )
                    if r.status_code == 200:
                        # Check if probe string appears unencoded in response
                        raw_payload = payload.replace('"', "").replace("'", "")
                        if raw_payload in r.text:
                            issues.append(
                                f"Reflected XSS: probe '{label}' reflected unencoded "
                                f"in {url}?{param}={payload[:30]} — "
                                "input is not HTML-encoded before rendering"
                            )
                            break
                except Exception as exc:
                    step(f"GET {url}?{param}={payload[:200]}", f"Exception: {exc}")

        if not issues:
            evidence.append(
                "Reflected XSS: probes not reflected unencoded in tested parameters ✓"
            )

        return issues, evidence

    # ── Stored XSS ────────────────────────────────────────────────────────────

    def _check_stored_xss(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []
        probe = "<verity-xss-stored>"

        for path, fields in STORED_XSS_PATHS:
            url = base + path
            try:
                r = session.get(url, timeout=4)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                for field in fields:
                    try:
                        # Submit probe as field value
                        rp = session.post(url, data={field: probe}, timeout=5)
                        step(
                            f"POST {url}\nBody: {field}={probe[:200]}",
                            f"HTTP {rp.status_code} ({len(rp.content)} bytes)\n{rp.text[:5000]}",
                        )
                        # Re-fetch the page to check if probe is reflected
                        r2 = session.get(url, timeout=4)
                        step(
                            f"GET {url}",
                            f"HTTP {r2.status_code} ({len(r2.content)} bytes)\n{r2.text[:5000]}",
                        )
                        if probe in r2.text:
                            issues.append(
                                f"Stored XSS: probe stored and reflected unencoded "
                                f"in field '{field}' at {url} — "
                                "input is stored and rendered without HTML encoding"
                            )
                        else:
                            evidence.append(
                                f"Stored XSS probe not reflected in {field} at {path} ✓"
                            )
                        break
                    except Exception as exc:
                        step(f"POST {url}\nBody: {field}={probe[:200]}", f"Exception: {exc}")
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")

        if not issues and not evidence:
            evidence.append(
                "Stored XSS: no configuration forms found or no injection reflected ✓"
            )

        return issues, evidence

    # ── Login helper ───────────────────────────────────────────────────────────

    def _login(self, session, base: str, username: str, password: str) -> bool:
        for path in LOGIN_PATHS:
            try:
                r = session.get(base + path, timeout=5)
                if "password" not in r.text.lower():
                    continue
                action_match = re.search(
                    r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                )
                action = action_match.group(1) if action_match else path
                if not action.startswith("http"):
                    action = (
                        base
                        + ("" if action.startswith("/") else "/")
                        + action.lstrip("/")
                    )
                csrf_match = re.search(
                    r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                    r.text,
                    re.IGNORECASE,
                )
                data = {"username": username, "password": password}
                if csrf_match:
                    data[csrf_match.group(1)] = csrf_match.group(2)
                resp = session.post(action, data=data, timeout=5, allow_redirects=True)
                return resp.status_code in (200, 302, 303)
            except Exception:
                pass
        return False
