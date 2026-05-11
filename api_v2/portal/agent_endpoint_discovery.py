"""
api_v2/portal/agent_endpoint_discovery.py
==================================================
EndpointDiscoveryAgent — uses Claude + ffuf to find endpoints on a router/IoT
admin portal that were not discovered by ExplorationAgent.

The agent receives the ExplorationReport (known pages + session cookies), uses
ffuf with SecLists wordlists (falling back to a built-in IoT list), and reports
any path that responds but was absent from the explorer's page map.

Requires: ffuf on PATH (go install github.com/ffuf/ffuf/v2@latest)
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

_FFUF_SKILL_DIR = Path(__file__).parent.parent.parent / "skills" / "ffuf-skill"

SECLISTS_ROOTS = [
    Path("/opt/SecLists"),
    Path("/usr/share/seclists"),
    Path("/usr/share/SecLists"),
    Path.home() / "SecLists",
]

PREFERRED_WORDLISTS = [
    "Discovery/Web-Content/common.txt",
    "Discovery/Web-Content/raft-large-directories.txt",
    "Discovery/Web-Content/directory-list-2.3-medium.txt",
]

IOT_EXTENSIONS = ".asp,.cgi,.html,.htm,.json"

# Fallback wordlist when SecLists is not installed.
BUILTIN_IOT_WORDLIST = [
    # Auth / login
    "login",
    "login.asp",
    "login.cgi",
    "login.html",
    "signin",
    # Admin
    "admin",
    "admin/",
    "administrator",
    "manage",
    "management",
    # Setup / config
    "setup",
    "setup.asp",
    "setup.cgi",
    "setup.html",
    "config",
    "configuration",
    "settings",
    "apply.cgi",
    # Index variants
    "index.asp",
    "index.cgi",
    "index.html",
    "home.asp",
    "home.cgi",
    # Status / info
    "status",
    "status.asp",
    "status.cgi",
    "status.html",
    "info",
    "sysinfo",
    "about",
    "version",
    "cgi-bin/sysinfo.cgi",
    "cgi-bin/status.cgi",
    "cgi-bin/info.cgi",
    # Firmware / upgrade
    "upgrade",
    "upgrade.asp",
    "upgrade.cgi",
    "firmware",
    "fwupgrade",
    "update",
    "cgi-bin/upgrade.cgi",
    "cgi-bin/firmwareupgrade.cgi",
    # Wireless / network
    "wireless",
    "wireless.asp",
    "wifi",
    "wlan",
    "wlan.asp",
    "network",
    "network.asp",
    "cgi-bin/wireless.cgi",
    # Security / firewall
    "security",
    "firewall",
    "acl",
    "access",
    # Advanced / system
    "advanced",
    "system",
    "cgi-bin/management.cgi",
    # Diagnostics
    "diagnostic",
    "diagnostics",
    "ping",
    "traceroute",
    "cgi-bin/diagnostic.cgi",
    "cgi-bin/ping.cgi",
    # Debug
    "debug",
    "debug.asp",
    "shell",
    "cgi-bin/debug.cgi",
    # API
    "api",
    "api/v1",
    "api/v2",
    "api/status",
    "api/device",
    "api/config",
    "api/login",
    # Vendor-specific
    "HNAP1/",
    "cgi-bin/HNAP1.cgi",
    "goform/",
    "cgi-bin/goform/",
    "userRpm/",
    "cgi-bin/luci/",
    "cgi-bin/cgi_main.cgi",
    # Backup / restore
    "backup",
    "restore",
    "factory_reset",
    # Logs
    "log",
    "logs",
    "syslog",
    "eventlog",
]

MAX_ITERATIONS = 20


class EndpointDiscoveryAgent:
    """
    LLM-driven endpoint discovery via ffuf.

    discover() runs ffuf with the authenticated session from an ExplorationReport,
    lets Claude pick wordlists and interpret results, and returns a list of hidden
    endpoint dicts {url, status, size, notes}.
    """

    def __init__(self, model: str = "claude-opus-4-7"):
        self.model = model

    def discover(self, portal_url: str, exploration_report, outcome=None) -> list[dict]:
        from anthropic import Anthropic

        if hasattr(exploration_report, "pages_visited"):
            pages_visited = exploration_report.pages_visited
            login_cookies = exploration_report.login_cookies
        else:
            pages_visited = exploration_report.get("pages_visited", [])
            login_cookies = exploration_report.get("login_cookies", {})

        known_paths = {urlparse(u).path.rstrip("/") or "/" for u in pages_visited}
        cookie_str = "; ".join(f"{k}={v}" for k, v in login_cookies.items())
        base = portal_url.rstrip("/")
        hidden: list[dict] = []

        client = Anthropic()
        system = self._build_system(base, known_paths, cookie_str)
        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    f"Discover hidden endpoints on {base}. "
                    f"The portal explorer already found {len(pages_visited)} pages. "
                    "Start by listing available wordlists, choose the best one, run ffuf, "
                    "and report any endpoint not in the known pages list."
                ),
            }
        ]

        try:
            for iteration in range(MAX_ITERATIONS):
                response = client.messages.create(
                    model=self.model,
                    max_tokens=4096,
                    system=system,
                    tools=DISCOVERY_TOOLS,
                    messages=messages,
                )
                messages.append({"role": "assistant", "content": response.content})

                if response.stop_reason != "tool_use":
                    logger.debug(
                        "EndpointDiscoveryAgent: finished after %d iterations",
                        iteration + 1,
                    )
                    break

                tool_results: list[dict] = []
                done = False

                for block in response.content:
                    if block.type != "tool_use":
                        continue
                    result = self._dispatch(
                        block.name,
                        block.input,
                        base,
                        cookie_str,
                        known_paths,
                        hidden,
                        outcome,
                    )
                    if block.name == "report_complete":
                        done = True
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": json.dumps(result),
                        }
                    )

                messages.append({"role": "user", "content": tool_results})
                if done:
                    break

        except Exception as exc:
            logger.warning("EndpointDiscoveryAgent: agent loop failed — %s", exc)

        logger.info("EndpointDiscoveryAgent: found %d hidden endpoint(s)", len(hidden))
        return hidden

    # ── System prompt ──────────────────────────────────────────────────────────

    def _build_system(self, base: str, known_paths: set, cookie_str: str) -> list[dict]:
        blocks: list[dict] = []

        skill_texts: list[str] = []
        if _FFUF_SKILL_DIR.is_dir():
            for f in sorted(_FFUF_SKILL_DIR.glob("*.md")):
                skill_texts.append(f.read_text())
            resources = _FFUF_SKILL_DIR / "resources"
            if resources.is_dir():
                for f in sorted(resources.glob("*.md")):
                    skill_texts.append(f.read_text())
        if skill_texts:
            blocks.append(
                {
                    "type": "text",
                    "text": "\n\n---\n\n".join(skill_texts),
                    "cache_control": {"type": "ephemeral"},
                }
            )
            logger.debug("EndpointDiscoveryAgent: loaded ffuf skill knowledge base")

        known_list = "\n".join(sorted(known_paths)) or "(none)"
        task_prompt = f"""\
You are a security auditor using ffuf to discover hidden endpoints on a router/IoT admin portal.

TARGET: {base}
SESSION COOKIES: {cookie_str or "(none — unauthenticated scan)"}

PAGES ALREADY KNOWN TO THE PORTAL EXPLORER (do NOT report these):
{known_list}

YOUR TASK:
1. Call list_available_wordlists() to see what is installed.
2. Choose the best wordlist. Prefer SecLists common.txt or raft-large-directories for IoT portals.
   If SecLists is not available, use wordlist_path="builtin".
3. Call run_ffuf() with the chosen wordlist and extensions="{IOT_EXTENSIONS}".
   ffuf will run with -ac (auto-calibration), the session cookies, and rate limiting (-rate 10 -t 10).
4. Review the results. For each URL whose path is NOT in the known pages list above, call
   report_hidden_endpoint() with the URL, status code, size, and a note explaining why it is
   significant (e.g. "admin panel not linked from explored UI", "debug endpoint", "backup file").
5. Optionally run a second pass with a CGI-specific wordlist if one is available.
6. Call report_complete() when done.

IMPORTANT: Only report endpoints that are genuinely absent from the known pages list.
Check the path carefully — strip trailing slashes before comparing.
"""
        blocks.append(
            {
                "type": "text",
                "text": task_prompt,
                "cache_control": {"type": "ephemeral"},
            }
        )
        return blocks

    # ── Tool dispatch ──────────────────────────────────────────────────────────

    def _dispatch(
        self,
        name: str,
        input_: dict,
        base: str,
        cookie_str: str,
        known_paths: set,
        hidden: list,
        outcome,
    ) -> dict:
        if name == "list_available_wordlists":
            return self._list_wordlists()

        elif name == "run_ffuf":
            result = self._run_ffuf(
                base=base,
                cookie_str=cookie_str,
                wordlist_path=input_.get("wordlist_path", "builtin"),
                extensions=input_.get("extensions", ""),
            )
            logger.debug(
                "EndpointDiscoveryAgent: ffuf returned %d results",
                result.get("result_count", 0),
            )
            return result

        elif name == "report_hidden_endpoint":
            url = input_.get("url", "")
            path = urlparse(url).path.rstrip("/") or "/"
            if path in known_paths:
                return {
                    "ok": True,
                    "recorded": False,
                    "reason": "path already in known pages",
                }
            entry = {
                "url": url,
                "status": input_.get("status_code", 0),
                "size": input_.get("size", 0),
                "notes": input_.get("notes", ""),
            }
            hidden.append(entry)
            logger.debug(
                "EndpointDiscoveryAgent: hidden endpoint — %s (HTTP %s, %s bytes)",
                url,
                entry["status"],
                entry["size"],
            )
            if outcome is not None:
                outcome.add_test_step(
                    f"GET {url} [authenticated, ffuf]",
                    f"HTTP {entry['status']}, {entry['size']} bytes. {entry['notes']}",
                    "FAIL — hidden endpoint",
                )
            return {"ok": True, "recorded": True, "total_hidden": len(hidden)}

        elif name == "report_complete":
            return {"ok": True, "total_hidden": len(hidden)}

        else:
            return {"ok": False, "error": f"Unknown tool: {name}"}

    # ── Host-side operations ───────────────────────────────────────────────────

    def _list_wordlists(self) -> dict:
        available: list[dict] = []
        for root in SECLISTS_ROOTS:
            if not root.is_dir():
                continue
            for rel in PREFERRED_WORDLISTS:
                p = root / rel
                if p.exists():
                    try:
                        line_count = sum(1 for _ in p.open())
                    except Exception:
                        line_count = -1
                    available.append(
                        {"path": str(p), "relative": rel, "lines": line_count}
                    )

        return {
            "ok": True,
            "seclists_found": bool(available),
            "wordlists": available,
            "builtin_available": True,
            "builtin_lines": len(BUILTIN_IOT_WORDLIST),
            "builtin_note": "Pass wordlist_path='builtin' — embedded IoT/router wordlist",
        }

    def _run_ffuf(
        self,
        base: str,
        cookie_str: str,
        wordlist_path: str,
        extensions: str,
    ) -> dict:
        if not shutil.which("ffuf"):
            return {
                "ok": False,
                "error": "ffuf not found — install it: go install github.com/ffuf/ffuf/v2@latest",
            }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_file = Path(tmpdir) / "results.json"

            if wordlist_path == "builtin":
                wl_file = Path(tmpdir) / "wordlist.txt"
                wl_file.write_text("\n".join(BUILTIN_IOT_WORDLIST))
                wordlist_path = str(wl_file)
            elif not Path(wordlist_path).exists():
                return {"ok": False, "error": f"Wordlist not found: {wordlist_path}"}

            cmd = [
                "ffuf",
                "-w",
                f"{wordlist_path}:FUZZ",
                "-u",
                f"{base}/FUZZ",
                "-ac",
                "-rate",
                "10",
                "-t",
                "10",
                "-mc",
                "200,204,301,302,307,401,403",
                "-o",
                str(output_file),
                "-of",
                "json",
                "-s",
                "-k",
            ]
            if cookie_str:
                cmd += ["-b", cookie_str]
            if extensions:
                cmd += ["-e", extensions]

            logger.debug("EndpointDiscoveryAgent: %s", " ".join(cmd))

            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "ffuf timed out after 180 seconds"}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

            if not output_file.exists():
                return {
                    "ok": False,
                    "error": "ffuf produced no output file",
                    "stderr": proc.stderr[:500],
                }

            try:
                data = json.loads(output_file.read_text())
            except Exception as exc:
                return {
                    "ok": False,
                    "error": f"Could not parse ffuf JSON output: {exc}",
                }

            results = [
                {
                    "url": r.get("url", ""),
                    "path": "/" + r.get("input", {}).get("FUZZ", ""),
                    "status": r.get("status", 0),
                    "size": r.get("length", 0),
                    "words": r.get("words", 0),
                    "lines": r.get("lines", 0),
                }
                for r in data.get("results", [])
            ]

            return {"ok": True, "result_count": len(results), "results": results}


# ── Tool schemas ───────────────────────────────────────────────────────────────

DISCOVERY_TOOLS: list[dict] = [
    {
        "name": "list_available_wordlists",
        "description": (
            "List SecLists wordlists available on this system for directory discovery. "
            "Also reports whether the built-in IoT wordlist is available. Call this first."
        ),
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "run_ffuf",
        "description": (
            "Run ffuf against the portal base URL using the authenticated session cookies. "
            "Auto-calibration (-ac) and rate limiting (-rate 10 -t 10) are always applied. "
            "Use wordlist_path='builtin' if SecLists is not available. "
            "Returns a list of responding URLs with status codes and sizes."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "wordlist_path": {
                    "type": "string",
                    "description": "Absolute path to a SecLists wordlist, or 'builtin' for the embedded IoT wordlist",
                },
                "extensions": {
                    "type": "string",
                    "description": f"Comma-separated extensions to try (default: {IOT_EXTENSIONS})",
                },
            },
            "required": ["wordlist_path"],
        },
    },
    {
        "name": "report_hidden_endpoint",
        "description": (
            "Record an endpoint found by ffuf that was NOT in the portal explorer's known page list. "
            "Do not report paths already in the known pages list."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full URL of the hidden endpoint",
                },
                "status_code": {
                    "type": "integer",
                    "description": "HTTP status code returned by ffuf",
                },
                "size": {
                    "type": "integer",
                    "description": "Response body size in bytes",
                },
                "notes": {
                    "type": "string",
                    "description": (
                        "Why this endpoint is significant — e.g. 'admin panel not linked from the UI', "
                        "'debug shell accessible without extra auth', 'backup file exposed'"
                    ),
                },
            },
            "required": ["url", "status_code", "size", "notes"],
        },
    },
    {
        "name": "report_complete",
        "description": "Signal that endpoint discovery is complete.",
        "input_schema": {
            "type": "object",
            "properties": {"notes": {"type": "string"}},
            "required": [],
        },
    },
]
