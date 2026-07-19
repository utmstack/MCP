"""Interactive setup for the UTMStack MCP server.

``utmstack-mcp init`` collects connection details, validates them against the
live UTMStack API, and writes them to the per-user config file. Credentials
therefore never need to appear in an MCP client's config, in a shell command,
or in shell history.
"""

from __future__ import annotations

import getpass
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any, Optional

import httpx

from . import config


def _out(msg: str = "") -> None:
    """Write to stderr — stdout belongs to the MCP stdio transport."""
    print(msg, file=sys.stderr, flush=True)


def _ask(prompt: str, default: str = "", secret: bool = False) -> str:
    suffix = f" [{default}]" if default and not secret else ""
    while True:
        try:
            if secret:
                value = getpass.getpass(f"{prompt}{suffix}: ")
            else:
                _out_prompt = f"{prompt}{suffix}: "
                print(_out_prompt, file=sys.stderr, end="", flush=True)
                value = input()
        except (EOFError, KeyboardInterrupt):
            _out("\nAborted.")
            raise SystemExit(1)
        value = value.strip() or default
        if value:
            return value
        _out("  A value is required.")


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    print(f"{prompt} [{d}]: ", file=sys.stderr, end="", flush=True)
    try:
        raw = input().strip().lower()
    except (EOFError, KeyboardInterrupt):
        _out("\nAborted.")
        raise SystemExit(1)
    if not raw:
        return default
    return raw in ("y", "yes")


def _probe(url: str, verify: Any) -> tuple[bool, str]:
    """Check that something UTMStack-shaped answers at `url`."""
    try:
        with httpx.Client(base_url=url, verify=verify, timeout=15.0) as c:
            r = c.get("/api/ping")
        return (r.status_code < 500, f"HTTP {r.status_code}")
    except ssl.SSLError as e:
        return (False, f"TLS error: {e}")
    except Exception as e:
        return (False, f"{type(e).__name__}: {e}")


def _validate_login(url: str, verify: Any, user: str, password: str) -> tuple[bool, str]:
    """Confirm the credentials actually authenticate before we store them."""
    try:
        with httpx.Client(base_url=url, verify=verify, timeout=20.0) as c:
            r = c.post("/api/authenticate",
                       json={"username": user, "password": password, "rememberMe": True})
    except Exception as e:
        return (False, f"{type(e).__name__}: {e}")
    if r.status_code >= 400:
        return (False, f"login rejected (HTTP {r.status_code})")
    try:
        data = r.json()
    except Exception:
        return (False, "login response was not JSON")
    if not (data.get("token") or data.get("id_token")):
        return (False, "login succeeded but returned no token")
    return (True, "credentials accepted")


def _validate_api_key(url: str, verify: Any, api_key: str) -> tuple[bool, str]:
    try:
        with httpx.Client(base_url=url, verify=verify, timeout=20.0) as c:
            r = c.get("/api/ping", headers={"Utm-Api-Key": api_key})
    except Exception as e:
        return (False, f"{type(e).__name__}: {e}")
    if r.status_code >= 400:
        return (False, f"API key rejected (HTTP {r.status_code})")
    return (True, "API key accepted")


def _write_config(entries: list[dict]) -> Path:
    """Write the server array to the user config file with owner-only perms."""
    path = config.config_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Create with 0600 from the outset so the credentials are never briefly
    # world-readable between write and chmod.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(entries, fh, indent=2)
        fh.write("\n")
    if os.name != "nt":
        os.chmod(path, 0o600)
    else:
        _restrict_windows_acl(path)
    return path


def _current_user_sid() -> Optional[str]:
    """The current user's SID, via `whoami /user`.

    Granting by SID rather than by name avoids the ways name lookup fails:
    a machine account under SYSTEM (``HOST$``, which icacls cannot map),
    domain accounts needing ``DOMAIN\\user``, and renamed accounts.
    """
    import subprocess
    try:
        r = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        # Output: "domain\user","S-1-5-21-..."
        parts = [p.strip().strip('"') for p in r.stdout.strip().split(",")]
        for p in parts:
            if p.startswith("S-1-"):
                return p
    except Exception:
        return None
    return None


def _restrict_windows_acl(path: Path) -> bool:
    """Restrict a file to the current user on Windows.

    Returns True only when inheritance was actually broken — the caller warns
    otherwise, because this file holds SIEM credentials and silently leaving
    it readable by Administrators is not an acceptable default.
    """
    import subprocess

    sid = _current_user_sid()
    principal = f"*{sid}" if sid else (os.environ.get("USERNAME") or getpass.getuser())
    try:
        r = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
            capture_output=True, text=True, timeout=30)
    except Exception as e:
        _out(f"  WARNING: could not restrict file permissions ({e})")
        return False

    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip().splitlines()
        _out(f"  WARNING: could not restrict permissions on {path}")
        if detail:
            _out(f"    icacls: {detail[0][:160]}")
        _out("    The file may be readable by other administrators on this machine.")
        _out(f"    Fix manually with:  icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%\":F")
        return False

    # Confirm inheritance is genuinely gone rather than trusting the exit code.
    try:
        chk = subprocess.run(["icacls", str(path)], capture_output=True,
                             text=True, timeout=15)
        if "(I)" in chk.stdout:
            _out(f"  WARNING: {path} still has inherited permissions.")
            _out("    Other administrators on this machine may be able to read it.")
            return False
    except Exception:
        pass
    return True


def _load_existing() -> list[dict]:
    path = config.config_file()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("servers", [data]) if "servers" in data else [data]
    return data if isinstance(data, list) else []


def run_init(argv: Optional[list[str]] = None) -> int:
    _out("UTMStack MCP — setup")
    _out("=" * 60)
    _out("This writes connection details to:")
    _out(f"  {config.config_file()}")
    _out("so your MCP client config stays free of credentials.")
    _out()

    existing = _load_existing()
    if existing:
        names = ", ".join(str(e.get("name", "?")) for e in existing)
        _out(f"Existing servers: {names}")
        _out("A new entry will be added alongside them.")
        _out()

    # --- connection ------------------------------------------------------- #
    url = _ask("UTMStack URL (e.g. https://utm.example.com)")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    if url.startswith("http://"):
        _out("  WARNING: http:// sends credentials in plaintext. Use https:// if at all possible.")
    url = url.rstrip("/")

    name = _ask("Name for this server", default="default")

    # --- TLS -------------------------------------------------------------- #
    _out()
    _out("TLS verification. UTMStack instances often use a self-signed certificate.")
    _out("  1) Verify normally (correct for a valid/public certificate)")
    _out("  2) Trust a specific CA bundle file (recommended for self-signed)")
    _out("  3) Disable verification (INSECURE — your password and all SIEM data")
    _out("     become readable by anyone on the network path)")
    choice = _ask("Choose 1, 2 or 3", default="1")

    ca_bundle = ""
    verify_ssl = True
    verify_arg: Any = True
    if choice == "2":
        while True:
            ca_bundle = _ask("Path to CA bundle (.pem)")
            if Path(ca_bundle).expanduser().exists():
                ca_bundle = str(Path(ca_bundle).expanduser())
                verify_arg = ca_bundle
                break
            _out("  That file does not exist.")
    elif choice == "3":
        _out()
        _out("  You are about to disable TLS verification. Anyone able to intercept")
        _out("  traffic to this server can read your SIEM administrator password.")
        if not _ask_yes_no("  Disable TLS verification anyway?", default=False):
            _out("  Keeping verification enabled.")
        else:
            verify_ssl = False
            verify_arg = False

    _out()
    _out(f"Testing connection to {url} ...")
    ok, detail = _probe(url, verify_arg)
    if not ok:
        _out(f"  Could not reach the server: {detail}")
        if "TLS" in detail or "CERTIFICATE" in detail.upper():
            _out("  This looks like a certificate problem — option 2 (CA bundle) is the")
            _out("  right fix; option 3 disables verification entirely.")
        if not _ask_yes_no("Continue anyway?", default=False):
            return 1
    else:
        _out(f"  Reachable ({detail}).")

    # --- auth ------------------------------------------------------------- #
    _out()
    _out("Authentication:")
    _out("  1) Username + password (recommended — same login as the web UI, and")
    _out("     the only method that supports running agent commands)")
    _out("  2) API key (Settings -> API keys)")
    auth_choice = _ask("Choose 1 or 2", default="1")

    entry: dict[str, Any] = {"name": name, "url": url}
    if not verify_ssl:
        entry["verifySSL"] = False
    if ca_bundle:
        entry["caBundle"] = ca_bundle

    if auth_choice == "2":
        api_key = _ask("API key", secret=True)
        _out("Validating API key ...")
        ok, detail = _validate_api_key(url, verify_arg, api_key)
        _out(f"  {detail}")
        if not ok and not _ask_yes_no("Save anyway?", default=False):
            return 1
        entry["apiKey"] = api_key
    else:
        user = _ask("Username")
        password = _ask("Password", secret=True)
        _out("Validating credentials ...")
        ok, detail = _validate_login(url, verify_arg, user, password)
        _out(f"  {detail}")
        if not ok and not _ask_yes_no("Save anyway?", default=False):
            return 1
        entry["user"] = user
        entry["pass"] = password

    # --- remote command execution ----------------------------------------- #
    _out()
    _out("Remote agent command execution (run_agent_command) lets the assistant run")
    _out("shell commands as SYSTEM/root on your endpoints. SIEM log content is partly")
    _out("written by attackers, and it reaches the assistant through search_logs and")
    _out("search_alerts — so enabling this puts a remote shell downstream of data you")
    _out("do not control. Leave it off unless you specifically need it.")
    if _ask_yes_no("Enable remote agent command execution?", default=False):
        entry["allowAgentCommands"] = True
        _out("  Enabled for this server.")
    else:
        _out("  Disabled (you can turn it on later by editing the config file).")

    # --- default ---------------------------------------------------------- #
    if existing:
        if _ask_yes_no(f"Make '{name}' the default server?", default=True):
            for e in existing:
                e.pop("default", None)
            entry["default"] = True
    else:
        entry["default"] = True

    entries = [e for e in existing if str(e.get("name", "")).lower() != name.lower()]
    entries.append(entry)
    path = _write_config(entries)

    _out()
    _out("=" * 60)
    _out(f"Saved to {path} (owner-readable only).")
    _out()
    _out("Register with your MCP client — no credentials needed in either:")
    _out()
    _out("  Claude Code:")
    _out("    claude mcp add --scope user utmstack -- utmstack-mcp")
    _out()
    _out("  OpenCode — add to ~/.config/opencode/opencode.json:")
    _out('    { "mcp": { "utmstack": {')
    _out('        "type": "local", "command": ["utmstack-mcp"], "enabled": true } } }')
    _out()
    return 0
