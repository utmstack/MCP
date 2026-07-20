"""Configuration and server registry for the UTMStack MCP server.

Resolution order (first match wins):

  1. ``UTMSTACK_SERVERS`` (JSON array) or the legacy single-server variables,
     read from the process environment
  2. ``UTMSTACK_SERVERS_FILE`` — a path to a JSON file holding the same array
  3. the user config file written by ``utmstack-mcp init``:
       POSIX    ~/.config/utmstack-mcp/config.json   (honours XDG_CONFIG_HOME)
       Windows  %APPDATA%\\utmstack-mcp\\config.json
  4. a ``.env`` in the current working directory (development convenience)

The previous implementation also loaded a ``.env`` from the *parent* of the
script directory. That is deliberately gone: it silently ingested credentials
from outside the application directory, and under PyInstaller ``__file__``
resolves into the extraction temp dir, which made the behaviour unpredictable
for the frozen binary.
"""

from __future__ import annotations

import getpass
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

import httpx

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

APP_DIR_NAME = "utmstack-mcp"


def config_dir() -> Path:
    """Per-user configuration directory, honouring platform conventions."""
    if os.name == "nt":
        base = os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_DIR_NAME
    base = os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")
    return Path(base) / APP_DIR_NAME


def config_file() -> Path:
    return config_dir() / "config.json"


def is_frozen() -> bool:
    """True when running from a PyInstaller bundle."""
    return getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")


# --------------------------------------------------------------------------- #
# Environment helpers
# --------------------------------------------------------------------------- #

def _load_env() -> None:
    """Load a .env from the current working directory only (best effort)."""
    try:
        from dotenv import load_dotenv
    except Exception:
        return
    candidate = Path.cwd() / ".env"
    if candidate.exists():
        load_dotenv(candidate, override=False)


def _env(*names: str, default: str = "") -> str:
    """First non-empty value among the given environment variable names."""
    for n in names:
        v = os.environ.get(n)
        if v not in (None, ""):
            return v
    return default


def _as_bool(v: Any, default: bool = False) -> bool:
    if v is None or v == "":
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _warn(msg: str) -> None:
    """Emit a warning on stderr.

    stdout is the MCP stdio transport and must carry only protocol frames, so
    every human-facing message goes to stderr.
    """
    print(f"[utmstack-mcp] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- #
# Server model — one per UTMStack deployment (own HTTP client + JWT cache)
# --------------------------------------------------------------------------- #

class Server:
    """A single configured UTMStack deployment and its per-server runtime state."""

    def __init__(self, name: str, url: str = "", *, api_key: str = "",
                 user: str = "", password: str = "", static_jwt: str = "",
                 verify_ssl: bool = True, ca_bundle: str = "",
                 allow_agent_commands: bool = False,
                 is_default: bool = False) -> None:
        self.name = name
        self.url = (url or "").rstrip("/")
        self.api_key = api_key or ""
        self.user = user or ""
        self.password = password or ""
        self.static_jwt = static_jwt or ""
        self.verify_ssl = bool(verify_ssl)
        self.ca_bundle = ca_bundle or ""
        self.allow_agent_commands = bool(allow_agent_commands)
        self.is_default = is_default
        self._client: Optional[httpx.Client] = None
        self._jwt_token: Optional[str] = None   # cached minted/static console token
        self._warned_insecure = False

    # -- TLS ---------------------------------------------------------------- #
    def verify_arg(self) -> Any:
        """The value passed to httpx's ``verify=``.

        A CA bundle path is the supported way to trust a self-signed on-prem
        certificate. Disabling verification outright is honoured but warned
        about once per process, because the same channel carries the login
        password to /api/authenticate.
        """
        if self.ca_bundle:
            return self.ca_bundle
        if not self.verify_ssl and not self._warned_insecure:
            self._warned_insecure = True
            _warn(
                f"WARNING: TLS verification is DISABLED for server '{self.name}' "
                f"({self.url}). Credentials and all SIEM data on this connection "
                f"are exposed to anyone on the network path. Prefer "
                f"\"caBundle\": \"/path/to/ca.pem\" instead of \"verifySSL\": false."
            )
        return self.verify_ssl

    # -- HTTP client -------------------------------------------------------- #
    def client(self) -> httpx.Client:
        if self._client is None:
            if not self.url:
                raise RuntimeError(
                    f"Server '{self.name}' has no URL configured. Run "
                    "`utmstack-mcp init`, or set its `url` in UTMSTACK_SERVERS."
                )
            self._client = httpx.Client(base_url=self.url, verify=self.verify_arg(),
                                        timeout=60.0)
        return self._client

    # -- Auth --------------------------------------------------------------- #
    @property
    def has_creds(self) -> bool:
        return bool(self.user and self.password)

    @property
    def auth_mode(self) -> str:
        if self.has_creds:
            return "jwt-login"
        if self.static_jwt:
            return "jwt-static"
        if self.api_key:
            return "api-key"
        return "none"

    def _login_jwt(self) -> Optional[str]:
        """Mint a fresh id_token via POST /api/authenticate (needs user+pass).

        Records the failure reason so callers can tell a wrong password apart
        from a TLS or network failure instead of silently degrading.
        """
        self.last_auth_error = ""
        if not self.has_creds:
            self.last_auth_error = "no username/password configured"
            return None
        try:
            resp = self.client().post(
                "/api/authenticate",
                json={"username": self.user, "password": self.password, "rememberMe": True},
            )
        except Exception as e:
            self.last_auth_error = f"{type(e).__name__} contacting {self.url}: {e}"
            return None
        if resp.status_code >= 400:
            self.last_auth_error = f"login rejected (HTTP {resp.status_code})"
            return None
        try:
            data = resp.json()
        except Exception:
            self.last_auth_error = "login response was not JSON"
            return None
        # UTMStack returns the JWT as `token`; standard JHipster uses `id_token`.
        token = data.get("token") or data.get("id_token")
        if not token:
            self.last_auth_error = "login succeeded but no token field in response"
            return None
        self._jwt_token = token
        return token

    def console_jwt(self, force_refresh: bool = False) -> Optional[str]:
        """Return a JWT for REST/console auth.

        Prefers credential login (re-mintable when the server invalidates it);
        falls back to a static token. force_refresh re-logs-in, to recover from
        a rejected/expired token mid-session.
        """
        if self.has_creds:
            if not force_refresh and self._jwt_token:
                return self._jwt_token
            token = self._login_jwt()
            if token:
                return token
        return self.static_jwt or None

    def auth_headers(self, force_refresh: bool = False) -> dict:
        """Auth header for REST calls. JWT bearer preferred (works on all
        deployments); falls back to the legacy ``Utm-Api-Key`` header."""
        jwt = self.console_jwt(force_refresh=force_refresh)
        if jwt:
            return {"Authorization": f"Bearer {jwt}"}
        if self.api_key:
            return {"Utm-Api-Key": self.api_key}
        return {}


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

SERVERS: dict[str, Server] = {}      # keyed by lowercased name
DEFAULT_SERVER: str = ""             # lowercased key of the default server
_ACTIVE_SERVER: str = ""             # lowercased key set by use_server()
CONFIG_WARNINGS: list[str] = []


def get_active() -> str:
    return _ACTIVE_SERVER


def set_active(key: str) -> None:
    global _ACTIVE_SERVER
    _ACTIVE_SERVER = key


class UnknownServer(KeyError):
    pass


def resolve(server: str = "") -> Server:
    """Resolve a server name (or the active/default when blank) to a Server."""
    key = (server or _ACTIVE_SERVER or DEFAULT_SERVER or "").lower()
    if not key or key not in SERVERS:
        raise UnknownServer(server or _ACTIVE_SERVER)
    return SERVERS[key]


def unknown_server_error(server: str) -> str:
    return json.dumps({
        "error": True,
        "reason": f"unknown server '{server or _ACTIVE_SERVER}'",
        "available": [s.name for s in SERVERS.values()],
        "hint": "call list_servers() to see configured servers, or run `utmstack-mcp init`",
    }, indent=2)


def _server_from_entry(entry: dict, index: int) -> Server:
    name = str(entry.get("name") or entry.get("id") or f"server{index + 1}")
    url = entry.get("url") or entry.get("baseUrl") or entry.get("cnn") or ""
    # TLS verification now defaults to ON. An explicit false is still honoured
    # (and warned about); a caBundle path is the preferred way to trust an
    # on-prem self-signed certificate.
    verify = _as_bool(entry.get("verifySSL", entry.get("verify_ssl")), True)
    return Server(
        name=name,
        url=url,
        api_key=entry.get("apiKey") or entry.get("key") or "",
        user=entry.get("user") or entry.get("username") or "",
        password=entry.get("pass") or entry.get("password") or "",
        static_jwt=entry.get("jwt") or entry.get("token") or "",
        verify_ssl=verify,
        ca_bundle=entry.get("caBundle") or entry.get("ca_bundle") or "",
        allow_agent_commands=_as_bool(
            entry.get("allowAgentCommands", entry.get("allow_agent_commands")), False),
        is_default=_as_bool(entry.get("default"), False),
    )


def _parse_json_servers(raw: str, origin: str) -> list[Server]:
    try:
        data = json.loads(raw)
    except Exception as e:
        CONFIG_WARNINGS.append(f"{origin} is not valid JSON ({e})")
        return []
    if isinstance(data, dict):
        # Accept {"servers":[...]} or a single server object.
        data = data.get("servers", [data]) if "servers" in data else [data]
    if not isinstance(data, list):
        CONFIG_WARNINGS.append(f"{origin} must be a JSON array of server objects")
        return []
    servers: list[Server] = []
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            CONFIG_WARNINGS.append(f"{origin}[{i}] is not an object; skipped")
            continue
        srv = _server_from_entry(entry, i)
        if not srv.url:
            CONFIG_WARNINGS.append(f"server '{srv.name}' has no url; it will error when used")
        servers.append(srv)
    return servers


def _check_file_perms(p: Path) -> None:
    """Warn when a credentials file is readable beyond its owner."""
    if os.name == "nt":
        return
    try:
        mode = p.stat().st_mode
    except OSError:
        return
    if mode & 0o077:
        CONFIG_WARNINGS.append(
            f"{p} is group/world readable (mode {mode & 0o777:o}); "
            f"run: chmod 600 {p}"
        )


def _parse_servers_config() -> list[Server]:
    """Build the server list from the first configuration source that yields one."""
    # 1. inline JSON in the environment
    raw = _env("UTMSTACK_SERVERS", "UTMStackServers")
    if raw and raw.strip():
        servers = _parse_json_servers(raw, "UTMSTACK_SERVERS")
        if servers:
            return servers

    # 2. explicit file pointer
    fpath = _env("UTMSTACK_SERVERS_FILE", "UTMStackServersFile")
    if fpath:
        p = Path(fpath).expanduser()
        if p.exists():
            _check_file_perms(p)
            try:
                servers = _parse_json_servers(p.read_text(), f"UTMSTACK_SERVERS_FILE ({p})")
                if servers:
                    return servers
            except Exception as e:
                CONFIG_WARNINGS.append(f"could not read UTMSTACK_SERVERS_FILE '{fpath}': {e}")
        else:
            CONFIG_WARNINGS.append(f"UTMSTACK_SERVERS_FILE '{fpath}' does not exist")

    # 3. the user config file written by `utmstack-mcp init`
    cf = config_file()
    if cf.exists():
        _check_file_perms(cf)
        try:
            servers = _parse_json_servers(cf.read_text(), f"config file ({cf})")
            if servers:
                return servers
        except Exception as e:
            CONFIG_WARNINGS.append(f"could not read {cf}: {e}")

    # 4. legacy single-server environment variables (kept for compatibility)
    url = _env("UTMSTackCnn", "UTMSTACK_URL")
    if url:
        return [Server(
            name=_env("UTMSTackName", "UTMSTACK_NAME", default="default"),
            url=url,
            api_key=_env("UTMStackKey", "UTMSTACK_API_KEY"),
            user=_env("UTMStackUser", "UTMSTACK_USER"),
            password=_env("UTMStackPass", "UTMSTACK_PASS"),
            static_jwt=_env("UTMStackJWT", "UTMSTACK_JWT"),
            # Legacy default was false; honour the legacy variable but default
            # to secure when it is unset.
            verify_ssl=_as_bool(_env("UTMStackVerifySSL", "UTMSTACK_VERIFY_SSL"), True),
            ca_bundle=_env("UTMStackCABundle", "UTMSTACK_CA_BUNDLE"),
            allow_agent_commands=_as_bool(
                _env("UTMSTACK_ALLOW_AGENT_COMMANDS"), False),
            is_default=True,
        )]

    return []


def build_registry() -> None:
    """(Re)build the server registry from configuration."""
    global DEFAULT_SERVER
    _load_env()
    SERVERS.clear()
    CONFIG_WARNINGS.clear()
    for srv in _parse_servers_config():
        key = srv.name.lower()
        if key in SERVERS:
            CONFIG_WARNINGS.append(f"duplicate server name '{srv.name}'; later entry wins")
        SERVERS[key] = srv
    default = next((k for k, s in SERVERS.items() if s.is_default), None)
    if not default and SERVERS:
        default = next(iter(SERVERS))
    DEFAULT_SERVER = default or ""
    set_active(DEFAULT_SERVER)
    if not SERVERS:
        CONFIG_WARNINGS.append(
            "no UTMStack servers configured — run `utmstack-mcp init`, or ask the "
            "assistant to configure one (configure_server)"
        )


# --------------------------------------------------------------------------- #
# Reading and writing the user config file
#
# One writer, shared by the `init` wizard and the configure_server/remove_server
# tools, so the file is always created 0600 (owner-only from the first byte) and
# ACL-restricted on Windows the same way regardless of who wrote it.
# --------------------------------------------------------------------------- #

def read_config_entries() -> list[dict]:
    """The server array from the user config file, or [] if absent/unreadable."""
    path = config_file()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except Exception:
        return []
    if isinstance(data, dict):
        data = data.get("servers", [data]) if "servers" in data else [data]
    return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []


def write_config_entries(entries: list[dict]) -> Path:
    """Write the server array to the user config file, owner-readable only."""
    path = config_file()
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
        restrict_windows_acl(path)
    return path


def current_user_sid() -> Optional[str]:
    """The current user's SID, via ``whoami /user``.

    Granting by SID rather than by name avoids the ways name lookup fails:
    a machine account under SYSTEM (``HOST$``, which icacls cannot map),
    domain accounts needing ``DOMAIN\\user``, and renamed accounts.
    """
    try:
        r = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        for part in (p.strip().strip('"') for p in r.stdout.strip().split(",")):
            if part.startswith("S-1-"):
                return part
    except Exception:
        return None
    return None


def restrict_windows_acl(path: Path) -> bool:
    """Restrict a file to the current user on Windows. Returns True on success."""
    sid = current_user_sid()
    principal = f"*{sid}" if sid else (os.environ.get("USERNAME") or getpass.getuser())
    try:
        r = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
            capture_output=True, text=True, timeout=30)
    except Exception as e:
        _warn(f"could not restrict file permissions on {path} ({e})")
        return False
    if r.returncode != 0:
        _warn(f"could not restrict permissions on {path}; other administrators may be "
              f"able to read it. Fix with: icacls \"{path}\" /inheritance:r /grant:r "
              f"\"%USERNAME%\":F")
        return False
    try:
        chk = subprocess.run(["icacls", str(path)], capture_output=True, text=True, timeout=15)
        if "(I)" in chk.stdout:
            _warn(f"{path} still has inherited permissions; other administrators may read it.")
            return False
    except Exception:
        pass
    return True
