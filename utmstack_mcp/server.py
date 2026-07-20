#!/usr/bin/env python3
"""
UTMStack MCP Server — tool surface
==================================

Exposes the UTMStack SIEM/XDR platform to MCP clients (Claude Code, OpenCode,
Claude Desktop, ...). Covers the public UTMStack API — alerts, Log Explorer,
incidents, data sources, agents — plus correlation rules, Logstash data
filters, and agent remote command execution over the interactive console.

Configuration lives in ``utmstack_mcp.config``; run ``utmstack-mcp init`` to
create it interactively. Every tool accepts an optional ``server`` argument
naming which configured deployment to hit; omit it to use the active/default.

Run:  utmstack-mcp            (stdio transport)
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

import httpx
from mcp.server.fastmcp import FastMCP

from . import config
from .config import SERVERS, UnknownServer
from .config import resolve as _resolve
from .config import unknown_server_error as _unknown_server_error

# Build the registry from configuration at import time.
config.build_registry()

mcp = FastMCP("utmstack")


# --------------------------------------------------------------------------- #
# Request plumbing
# --------------------------------------------------------------------------- #



# Roughly 15k tokens. A blind slice at this boundary used to cut mid-JSON and
# hand the model unparseable output, so oversized results are replaced with an
# explicit marker instead of a truncated fragment.
_MAX_RESULT_CHARS = 60000

# Largest page a single tool call may request. The API accepts far more, and an
# unbounded `size` can exhaust the model's context in one call.
_MAX_PAGE_SIZE = 1000

# Largest number of alert ids a single write may touch.
_MAX_BULK_IDS = 100


def _truncate(text: str) -> str:
    """Cap a rendered result, failing loudly rather than emitting broken JSON."""
    if len(text) <= _MAX_RESULT_CHARS:
        return text
    return json.dumps({
        "truncated": True,
        "reason": (f"response was {len(text)} characters, over the "
                   f"{_MAX_RESULT_CHARS} limit"),
        "hint": "narrow the query — reduce `size`, tighten the time range, or add filters",
        "preview": text[:2000],
    }, indent=2)


def _clamp_size(size: int) -> int:
    """Clamp a caller-supplied page size into a sane range."""
    try:
        size = int(size)
    except (TypeError, ValueError):
        return 100
    return max(1, min(size, _MAX_PAGE_SIZE))


def _check_bulk_ids(alert_ids: list) -> Optional[str]:
    """Reject oversized bulk writes. Returns an error payload, or None if OK."""
    if not isinstance(alert_ids, list) or not alert_ids:
        return json.dumps({"error": True, "reason": "alert_ids must be a non-empty list"},
                          indent=2)
    if len(alert_ids) > _MAX_BULK_IDS:
        return json.dumps({
            "error": True,
            "reason": f"refusing to modify {len(alert_ids)} alerts in one call "
                      f"(limit {_MAX_BULK_IDS})",
            "hint": "batch deliberately in smaller groups so the change stays reviewable",
        }, indent=2)
    return None


def _result(resp: httpx.Response, include_headers: tuple[str, ...] = ()) -> str:
    """Render an HTTP response as a compact text result for the model."""
    meta: dict[str, Any] = {"status": resp.status_code}
    for h in include_headers:
        if h in resp.headers:
            meta[h] = resp.headers[h]
    body: Any
    text = resp.text
    try:
        body = resp.json()
    except Exception:
        body = text if text else "(empty body)"
    if resp.status_code >= 400:
        return _truncate(json.dumps({"error": True, **meta, "body": body}, indent=2))
    out = {**meta, "data": body} if include_headers else body
    return _truncate(json.dumps(out, indent=2, default=str))


def _req(method: str, path: str, *, params: dict | None = None,
         json_body: Any = None, include_headers: tuple[str, ...] = (),
         server: str = "") -> str:
    try:
        srv = _resolve(server)
    except UnknownServer:
        return _unknown_server_error(server)
    try:
        client = srv.client()
    except Exception as e:  # unconfigured URL, etc.
        return json.dumps({"error": True, "exception": str(e)})
    try:
        resp = client.request(method, path, params=params, json=json_body,
                              headers=srv.auth_headers())
        # JWTs expire / get invalidated server-side; re-mint once and retry on auth failure.
        if resp.status_code in (401, 403):
            retry_headers = srv.auth_headers(force_refresh=True)
            if "Authorization" in retry_headers:
                resp = client.request(method, path, params=params, json=json_body,
                                      headers=retry_headers)
    except Exception as e:  # network / config error
        return json.dumps({"error": True, "exception": str(e)})
    return _result(resp, include_headers=include_headers)


# Common relative-time / filter helpers ------------------------------------- #

def _time_filter(start: str = "now-24h", end: str = "now") -> dict:
    return {"field": "@timestamp", "operator": "IS_BETWEEN", "value": [start, end]}


# --------------------------------------------------------------------------- #
# 0. Server management / connectivity / meta
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_servers() -> str:
    """List all configured UTMStack servers (name, base URL, auth mode) and show
    which is the active and default one. Use the `server` argument on any tool, or
    use_server(), to target a specific one. Does not reveal secrets."""
    out = []
    for key, s in SERVERS.items():
        out.append({
            "name": s.name,
            "baseUrl": s.url or "(unset)",
            "authMode": s.auth_mode,
            "verifySSL": s.verify_ssl,
            "default": key == config.DEFAULT_SERVER,
            "active": key == config.get_active(),
        })
    res: dict[str, Any] = {
        "servers": out,
        "activeServer": SERVERS[config.get_active()].name if config.get_active() in SERVERS else None,
        "defaultServer": SERVERS[config.DEFAULT_SERVER].name if config.DEFAULT_SERVER in SERVERS else None,
    }
    if config.CONFIG_WARNINGS:
        res["configWarnings"] = config.CONFIG_WARNINGS
    return json.dumps(res, indent=2)


@mcp.tool()
def use_server(name: str) -> str:
    """Set the active UTMStack server for subsequent tool calls (until changed).
    A per-call `server=` argument still overrides this. See list_servers() for names."""
    key = (name or "").lower()
    if key not in SERVERS:
        return _unknown_server_error(name)
    config.set_active(key)
    s = SERVERS[key]
    return json.dumps({"activeServer": s.name, "baseUrl": s.url or "(unset)",
                       "authMode": s.auth_mode}, indent=2)


@mcp.tool()
def configure_server(url: str = "", api_key: str = "", username: str = "",
                     password: str = "", name: str = "default",
                     verify_ssl: bool = True, ca_bundle: str = "",
                     make_default: bool = True, validate: bool = True) -> str:
    """Add or update a UTMStack server connection (URL + credentials) and save it.

    Use this when the user asks to connect the assistant to their UTMStack, or to
    change the URL or credentials of an existing connection. The connection is
    written to the owner-only config file and takes effect immediately — the user
    does not need to run `utmstack-mcp init` or restart anything.

    Updating an existing server (same `name`) merges: fields you leave blank keep
    their current values, so "change the URL to X" updates only the URL.

    Args:
        url:       UTMStack base URL, e.g. https://utm.example.com (required for a
                   brand-new server).
        api_key:   UTMStack API key (Settings -> API keys). Provide this OR
                   username+password.
        username:  console login username. Recommended — it is the same login as
                   the web UI and the only auth that supports run_agent_command.
        password:  console login password.
        name:      identifier for this connection (default "default").
        verify_ssl: verify the server's TLS certificate. Defaults to true; set a
                   ca_bundle to trust a self-signed certificate rather than
                   turning this off.
        ca_bundle: path to a CA certificate (.pem) that signs the server's cert.
        make_default: make this the default server for later calls.
        validate:  test the connection before saving (recommended). If it fails,
                   nothing is written.

    Does not enable remote agent command execution — that stays a deliberate
    edit to the config file (or `utmstack-mcp init`), never something set from a
    conversation. Never returns the stored secret.
    """
    name = (name or "default").strip()
    if not name:
        return json.dumps({"error": True, "reason": "name cannot be empty"}, indent=2)

    entries = config.read_config_entries()
    existing = next((e for e in entries if str(e.get("name", "")).lower() == name.lower()), None)

    if existing is None and not url:
        return json.dumps({"error": True,
                           "reason": f"'{name}' is a new server, so a url is required"},
                          indent=2)

    entry: dict[str, Any] = dict(existing) if existing else {"name": name}
    if url:
        u = url.strip()
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        entry["url"] = u.rstrip("/")
    # Auth: apply whatever was provided. Setting one method does not wipe another
    # already on file, so a partial update stays non-destructive.
    if api_key:
        entry["apiKey"] = api_key
    if username:
        entry["user"] = username
    if password:
        entry["pass"] = password
    if ca_bundle:
        entry["caBundle"] = ca_bundle
    entry["verifySSL"] = bool(verify_ssl)
    # allowAgentCommands is intentionally NOT settable here — see the docstring.

    if not (entry.get("user") and entry.get("pass")) and not entry.get("apiKey") \
            and not entry.get("jwt"):
        return json.dumps({"error": True,
                           "reason": "no credentials — provide api_key, or username and password"},
                          indent=2)

    # Validate against the live API before persisting anything.
    if validate:
        verify_arg: Any = entry.get("caBundle") or bool(entry.get("verifySSL", True))
        base = entry["url"]
        try:
            with httpx.Client(base_url=base, verify=verify_arg, timeout=20.0) as c:
                if entry.get("user") and entry.get("pass"):
                    r = c.post("/api/authenticate",
                               json={"username": entry["user"], "password": entry["pass"],
                                     "rememberMe": True})
                    ok = r.status_code < 400 and bool(
                        (r.json() or {}).get("token") or (r.json() or {}).get("id_token"))
                    detail = "credentials accepted" if ok else f"login rejected (HTTP {r.status_code})"
                else:
                    r = c.get("/api/ping", headers={"Utm-Api-Key": entry["apiKey"]})
                    ok = r.status_code < 400
                    detail = "API key accepted" if ok else f"API key rejected (HTTP {r.status_code})"
        except Exception as e:
            return json.dumps({"error": True, "reason": "could not reach the server",
                               "detail": f"{type(e).__name__}: {e}",
                               "hint": "check the URL; for a self-signed cert set ca_bundle, "
                                       "or pass verify_ssl=false to test"}, indent=2)
        if not ok:
            return json.dumps({"error": True, "reason": detail,
                               "hint": "nothing was saved"}, indent=2)

    if make_default:
        for e in entries:
            e.pop("default", None)
        entry["default"] = True

    entries = [e for e in entries if str(e.get("name", "")).lower() != name.lower()]
    entries.append(entry)
    path = config.write_config_entries(entries)
    config.build_registry()  # reload so the change applies to this session immediately

    return json.dumps({
        "ok": True,
        "action": "updated" if existing else "added",
        "server": name,
        "url": entry["url"],
        "authMode": config.resolve(name).auth_mode,
        "isDefault": bool(entry.get("default")),
        "savedTo": str(path),
        "note": "connection is live now; secrets were stored but are not shown here",
    }, indent=2)


@mcp.tool()
def remove_server(name: str) -> str:
    """Remove a configured UTMStack server connection by name and save.

    Deletes the connection (including its stored credentials) from the config
    file and applies the change to this session immediately."""
    name = (name or "").strip()
    if not name:
        return json.dumps({"error": True, "reason": "name is required"}, indent=2)
    entries = config.read_config_entries()
    remaining = [e for e in entries if str(e.get("name", "")).lower() != name.lower()]
    if len(remaining) == len(entries):
        return _unknown_server_error(name)
    # If we removed the default, promote the first remaining server.
    if not any(e.get("default") for e in remaining) and remaining:
        remaining[0]["default"] = True
    path = config.write_config_entries(remaining)
    config.build_registry()
    return json.dumps({"ok": True, "removed": name,
                       "remaining": [e.get("name") for e in remaining],
                       "savedTo": str(path)}, indent=2)


@mcp.tool()
def ping(server: str = "") -> str:
    """Health-check the UTMStack server and confirm auth is valid.
    Returns the server's /api/ping response (should be "OK").
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/ping", server=server)


@mcp.tool()
def whoami(server: str = "") -> str:
    """Show how a configured server is set up (base URL and auth mode) — the
    active/default server, or the one named in `server`. Does not reveal secrets.
    Use list_servers() to see every configured server."""
    try:
        s = _resolve(server)
    except UnknownServer:
        return _unknown_server_error(server)
    return json.dumps({
        "server": s.name,
        "baseUrl": s.url or "(unset)",
        "authMode": s.auth_mode,
        "apiKeyConfigured": bool(s.api_key),
        "verifySSL": s.verify_ssl,
        "isDefault": s.name.lower() == config.DEFAULT_SERVER,
        "isActive": s.name.lower() == config.get_active(),
    }, indent=2)


# --------------------------------------------------------------------------- #
# 1. Alerts
# --------------------------------------------------------------------------- #

@mcp.tool()
def count_open_alerts(server: str = "") -> str:
    """Return the integer count of currently open alerts.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-alerts/count-open-alerts", server=server)


@mcp.tool()
def search_alerts(filters: Optional[list] = None, page: int = 0, size: int = 10,
                  sort: str = "@timestamp,desc", start: str = "now-24h",
                  end: str = "now", server: str = "") -> str:
    """Search alerts in the v11-alert-* index.

    filters: optional list of filter objects, each {"field","operator","value"}.
             Operators: IS, IS_NOT, IS_ONE_OF, CONTAIN, START_WITH, ENDS_WITH,
             EXIST, IS_BETWEEN, IS_GREATER_THAN, IS_LESS_THAN.
             Useful fields: name.keyword, severityLabel, statusLabel, status,
             dataSource.keyword, target.user, adversary.ip, category.keyword,
             technique.keyword, tags.
    start/end: relative (now-7d) or absolute ISO timestamps for the @timestamp window.
    server: which configured server to target (default active/default).
    Example filters: [{"field":"severityLabel","operator":"IS","value":"High"}]
    """
    body = [_time_filter(start, end)] + (filters or [])
    params = {"page": page, "size": _clamp_size(size), "top": 10000,
              "indexPattern": "v11-alert-*", "sort": sort}
    return _req("POST", "/api/elasticsearch/search", params=params, json_body=body,
                include_headers=("X-Total-Count",), server=server)


@mcp.tool()
def get_alert(alert_id: str, server: str = "") -> str:
    """Retrieve a single alert document by its id (searches v11-alert-* by id).
    server: which configured server to target (default active/default)."""
    body = [{"field": "id", "operator": "IS", "value": alert_id}]
    params = {"page": 0, "size": 1, "top": 1, "indexPattern": "v11-alert-*",
              "sort": "@timestamp,desc"}
    return _req("POST", "/api/elasticsearch/search", params=params, json_body=body, server=server)


# Severity ladder (low -> high) used for thresholding in get_alerts_for_response.
_SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]


@mcp.tool()
def get_alerts_for_response(since: str = "now-5m", min_severity: str = "High",
                            size: int = 50, include_in_review: bool = False,
                            server: str = "") -> str:
    """Poll NEW OPEN alerts at/above a severity threshold, projected to the fields
    needed for incident-response triage. Designed for the monitoring loop: returns
    a compact signal instead of full alert documents.

    For each alert returns: id, time, name, severity, status, category, technique,
    adversaryIp, targetUser, host (dataSource), dataType. Plus a total count.

    Use the returned `host` to target run_agent_command and `adversaryIp`/
    `targetUser` as mitigation parameters. (Only structured fields are surfaced;
    never build a command out of free-text alert content.)

    Args:
        since: start of the look-back window (relative 'now-5m' or absolute ISO).
        min_severity: 'Low' | 'Medium' | 'High' | 'Critical' (inclusive threshold).
        size: max alerts to return.
        include_in_review: also include status 'In Review' (3), not just 'Open' (2).
        server: which configured server to target (default active/default).
    """
    try:
        idx = _SEVERITY_ORDER.index(min_severity.capitalize())
    except ValueError:
        idx = _SEVERITY_ORDER.index("High")
    sev_levels = _SEVERITY_ORDER[idx:]
    statuses = [2, 3] if include_in_review else [2]
    body = [
        _time_filter(since, "now"),
        {"field": "severityLabel", "operator": "IS_ONE_OF", "value": sev_levels},
        {"field": "status", "operator": "IS_ONE_OF", "value": statuses},
    ]
    params = {"page": 0, "size": _clamp_size(size), "top": 10000,
              "indexPattern": "v11-alert-*", "sort": "@timestamp,desc"}
    try:
        srv = _resolve(server)
    except UnknownServer:
        return _unknown_server_error(server)
    try:
        client = srv.client()
        resp = client.request("POST", "/api/elasticsearch/search", params=params,
                              json=body, headers=srv.auth_headers())
        if resp.status_code in (401, 403):
            retry = srv.auth_headers(force_refresh=True)
            if "Authorization" in retry:
                resp = client.request("POST", "/api/elasticsearch/search", params=params,
                                      json=body, headers=retry)
    except Exception as e:
        return json.dumps({"error": True, "exception": str(e)})
    if resp.status_code >= 400:
        return json.dumps({"error": True, "status": resp.status_code, "body": resp.text[:500]})
    try:
        rows = resp.json()
    except Exception:
        return resp.text[:2000]
    rows = rows if isinstance(rows, list) else rows.get("data", rows)
    out = []
    for a in (rows or []):
        if not isinstance(a, dict):
            continue
        out.append({
            "id": a.get("id"),
            "time": a.get("@timestamp"),
            "name": a.get("name"),
            "severity": a.get("severityLabel"),
            "status": a.get("statusLabel"),
            "category": a.get("category"),
            "technique": a.get("technique"),
            "adversaryIp": (a.get("adversary") or {}).get("ip"),
            "targetUser": (a.get("target") or {}).get("user"),
            "host": a.get("dataSource"),
            "dataType": a.get("dataType"),
        })
    return json.dumps({"count": len(out), "total": resp.headers.get("X-Total-Count"),
                       "alerts": out}, indent=2, default=str)


@mcp.tool()
def change_alert_status(alert_ids: list[str], status: int, observation: str = "",
                        server: str = "") -> str:
    """Change the status of one or more alerts.
    status codes: 2=Open, 3=In Review, 5=Completed.
    (To mark a false positive use mark_alert_false_positive.)
    server: which configured server to target (default active/default)."""
    bad = _check_bulk_ids(alert_ids)
    if bad:
        return bad
    body = {"alertIds": alert_ids, "status": status, "statusObservation": observation}
    return _req("POST", "/api/utm-alerts/status", json_body=body, server=server)


@mcp.tool()
def mark_alert_false_positive(alert_ids: list[str], observation: str = "Confirmed false positive",
                             server: str = "") -> str:
    """Mark one or more alerts as a false positive (sets status=Completed and adds a 'False positive' tag).
    server: which configured server to target (default active/default)."""
    bad = _check_bulk_ids(alert_ids)
    if bad:
        return bad
    body = {"alertIds": alert_ids, "status": 5, "statusObservation": observation,
            "addFalsePositiveTag": True}
    return _req("POST", "/api/utm-alerts/status", json_body=body, server=server)


@mcp.tool()
def add_alert_notes(alert_id: str, notes: str, server: str = "") -> str:
    """Add (overwrite) the analyst notes on an alert. Pass an empty string to clear notes.
    server: which configured server to target (default active/default)."""
    return _req("POST", "/api/utm-alerts/notes", params={"alertId": alert_id},
                json_body=notes, server=server)


@mcp.tool()
def add_alert_tags(alert_ids: list[str], tags: list[str], create_rule: bool = False,
                   server: str = "") -> str:
    """Add tags to one or more alerts. If create_rule=true, future matching alerts are auto-tagged.
    Pass tags=[] to remove all tags.
    server: which configured server to target (default active/default)."""
    bad = _check_bulk_ids(alert_ids)
    if bad:
        return bad
    body = {"alertIds": alert_ids, "tags": tags, "createRule": create_rule}
    return _req("POST", "/api/utm-alerts/tags", json_body=body, server=server)


# --------------------------------------------------------------------------- #
# 2. Log Explorer
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_index_patterns(server: str = "") -> str:
    """List available index patterns (e.g. v11-log-wineventlog-*, v11-log-linux-*).
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-index-patterns",
                params={"isActive.equals": "true", "page": 0, "size": 200}, server=server)


@mcp.tool()
def list_indices(page: int = 0, size: int = 100, server: str = "") -> str:
    """List all OpenSearch indices with health, doc counts and sizes.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/elasticsearch/index/all",
                params={"page": page, "size": _clamp_size(size)}, server=server)


@mcp.tool()
def get_index_properties(index_pattern: str = "v11-log-wineventlog-*", server: str = "") -> str:
    """List the field names and types available in an index pattern.
    Use this to discover which fields you can filter on (text fields have a .keyword twin).
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/elasticsearch/index/properties",
                params={"indexPattern": index_pattern}, server=server)


@mcp.tool()
def search_logs(index_pattern: str = "v11-log-*", filters: Optional[list] = None,
                page: int = 0, size: int = 10, sort: str = "@timestamp,desc",
                start: str = "now-24h", end: str = "now", server: str = "") -> str:
    """Search raw logs in any index pattern.

    index_pattern: e.g. v11-log-wineventlog-*, v11-log-linux-*, v11-log-*.
    filters: list of {"field","operator","value"}. Common windows fields:
             log.eventCode, dataSource.keyword, target.user, origin.ip,
             log.eventDataScriptBlockText, log.message. Linux: log.message, action.
    start/end: relative or absolute @timestamp window.
    server: which configured server to target (default active/default).
    """
    body = [_time_filter(start, end)] + (filters or [])
    params = {"page": page, "size": _clamp_size(size), "top": 10000,
              "indexPattern": index_pattern, "sort": sort}
    return _req("POST", "/api/elasticsearch/search", params=params, json_body=body,
                include_headers=("X-Total-Count",), server=server)


@mcp.tool()
def count_events(index_pattern: str = "v11-log-*", filters: Optional[list] = None,
                 start: str = "now-24h", end: str = "now", server: str = "") -> str:
    """Return true/false whether any events match the given filters and time window.
    server: which configured server to target (default active/default)."""
    body = [_time_filter(start, end)] + (filters or [])
    return _req("POST", "/api/elasticsearch/count",
                params={"indexPattern": index_pattern}, json_body=body, server=server)


@mcp.tool()
def get_field_values(index_pattern: str, field: str, server: str = "") -> str:
    """Return the distinct values for a field (use the .keyword suffix for text fields).
    Example: field='dataSource.keyword', index_pattern='v11-log-wineventlog-*'.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/elasticsearch/property/values",
                params={"keyword": field, "indexPattern": index_pattern}, server=server)


@mcp.tool()
def get_field_values_with_count(index: str, field: str, top: int = 20,
                                filters: Optional[list] = None,
                                start: str = "now-24h", end: str = "now",
                                order_by_count: bool = True, server: str = "") -> str:
    """Return distinct field values together with their occurrence counts (terms aggregation).
    Great for 'top event codes', 'events per host', 'users seen', etc.
    Example: index='v11-log-wineventlog-*', field='log.eventCode'.
    server: which configured server to target (default active/default)."""
    body = {"index": index, "field": field, "top": top,
            "orderByCount": order_by_count,
            "filters": [_time_filter(start, end)] + (filters or [])}
    return _req("POST", "/api/elasticsearch/property/values-with-count",
                json_body=body, server=server)


@mcp.tool()
def run_sql(query: str, page: int = 1, size: int = 50, server: str = "") -> str:
    """Run a SQL query against the log/alert data (UTMStack SQL editor).
    Index names are used UNQUOTED as table names. Example:
      SELECT dataType, COUNT(*) FROM v11-log-* WHERE @timestamp BETWEEN
      DATE_SUB(NOW(), INTERVAL 1 DAY) AND NOW() GROUP BY dataType;
    server: which configured server to target (default active/default)."""
    return _req("POST", "/api/elasticsearch/search/sql",
                params={"page": page, "size": _clamp_size(size)},
                json_body={"query": query, "fetchSize": 10000}, server=server)


# --------------------------------------------------------------------------- #
# 3. Incidents
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_incidents(page: int = 0, size: int = 20, sort: str = "id,desc", server: str = "") -> str:
    """List incidents.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-incidents",
                params={"page": page, "size": _clamp_size(size), "sort": sort}, server=server)


@mcp.tool()
def get_incident(incident_id: int, server: str = "") -> str:
    """Get a single incident by id.
    server: which configured server to target (default active/default)."""
    return _req("GET", f"/api/utm-incidents/{incident_id}", server=server)


@mcp.tool()
def create_incident(name: str, alert_ids: list[str], source: str = "MCP",
                    incident_id: int = 0, server: str = "") -> str:
    """Create an incident from a list of alert ids (or add them to an existing one).
    incident_id=0 creates a new incident; set an existing id to append alerts to it.
    server: which configured server to target (default active/default)."""
    body = {"eventIds": alert_ids, "incidentName": name,
            "incidentId": incident_id, "incidentSource": source}
    return _req("POST", "/api/utm-alerts/convert-to-incident", json_body=body, server=server)


@mcp.tool()
def change_incident_status(incident_id: int, status: str, server: str = "") -> str:
    """Change an incident's status. status: OPEN, REVIEW, COMPLETED.
    server: which configured server to target (default active/default)."""
    return _req("PUT", "/api/utm-incidents/change-status",
                json_body={"id": incident_id, "status": status}, server=server)


# --------------------------------------------------------------------------- #
# 4. Data sources & Agents
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_agents(page: int = 0, size: int = 100, search: str = "", server: str = "") -> str:
    """List UTMStack agents (endpoints). Shows hostname, ip, os, status, version, id.
    server: which configured server to target (default active/default)."""
    params: dict[str, Any] = {"page": page, "size": _clamp_size(size)}
    if search:
        params["searchQuery"] = search
    return _req("GET", "/api/agent-manager/agents", params=params, server=server)


@mcp.tool()
def get_agent_by_hostname(hostname: str, server: str = "") -> str:
    """Look up a single agent by hostname.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/agent-manager/agent-by-hostname",
                params={"hostname": hostname}, server=server)


@mcp.tool()
def list_data_input_statuses(page: int = 0, size: int = 100, server: str = "") -> str:
    """List data-input connection statuses (which sources are sending data).
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-data-input-statuses",
                params={"page": page, "size": _clamp_size(size)}, server=server)


@mcp.tool()
def list_supported_data_types(server: str = "") -> str:
    """List the data types UTMStack supports (wineventlog, linux, suricata, ...).
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/data-types", server=server)


@mcp.tool()
def get_version(server: str = "") -> str:
    """Get the UTMStack API/server version.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/info/version", server=server)


# --------------------------------------------------------------------------- #
# 5. Correlation rules (detection rules)   [beyond the public API doc]
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_correlation_rules(search: str = "", data_types: str = "", active: str = "",
                           page: int = 0, size: int = 30, server: str = "") -> str:
    """List/search correlation (detection) rules.
    search: free text on rule name. data_types: e.g. 'wineventlog' or 'linux'.
    active: 'true' or 'false' to filter by activation state.
    Returns id, name, definition (the matching expression), ruleActive, category.
    server: which configured server to target (default active/default)."""
    params: dict[str, Any] = {"page": page, "size": _clamp_size(size)}
    if search:
        params["search"] = search
    if data_types:
        params["dataTypes"] = data_types
    if active:
        params["active"] = active
    return _req("GET", "/api/correlation-rule/search-by-filters", params=params,
                include_headers=("X-Total-Count",), server=server)


@mcp.tool()
def get_correlation_rule(rule_id: int, server: str = "") -> str:
    """Get the full definition of a correlation rule by id (where/afterEvents/groupBy/...).
    server: which configured server to target (default active/default)."""
    return _req("GET", f"/api/correlation-rule/{rule_id}", server=server)


@mcp.tool()
def create_correlation_rule(name: str, definition: str, data_type: str = "wineventlog",
                            category: str = "Execution", technique: str = "",
                            description: str = "", confidentiality: int = 1,
                            integrity: int = 1, availability: int = 1,
                            adversary: str = "origin",
                            group_by: Optional[list[str]] = None,
                            after_events: Optional[list] = None,
                            references: Optional[list[str]] = None,
                            active: bool = True, server: str = "") -> str:
    """Create a new correlation (detection) rule.

    definition: the matching expression (the rule's `where`). Use ONLY normalized
      fields, e.g. equals("log.eventCode", 4720),
      equals("log.eventCode","4104") && contains("log.eventDataScriptBlockText","mimikatz").
      Functions: equals, oneOf, contains, startsWith, endsWith, regexMatch, exists, &&, ||, !.
    data_type: 'wineventlog' (id 1) or 'linux' (id 26).
    after_events: optional threshold correlation, list of SearchRequest objects with
      {indexPattern, with:[{field,operator,value}], within:"now-5m", count:N}.
    server: which configured server to target (default active/default).

    NOTE: a newly created rule takes ~5 minutes to load into the correlation engine
    before it will fire. Trigger the matching event after that delay.
    """
    dt_id = {"wineventlog": 1, "linux": 26}.get(data_type, 1)
    body = {
        "name": name,
        "confidentiality": confidentiality, "integrity": integrity, "availability": availability,
        "category": category, "adversary": adversary, "technique": technique,
        "description": description, "references": references or [],
        "dataTypes": [{"id": dt_id, "dataType": data_type, "included": True, "systemOwner": True}],
        "definition": definition,
        "systemOwner": False, "ruleActive": active,
        "afterEvents": after_events, "deduplicateBy": [], "groupBy": group_by or [],
    }
    return _req("POST", "/api/correlation-rule", json_body=body, server=server)


@mcp.tool()
def set_correlation_rule_active(rule_id: int, active: bool, server: str = "") -> str:
    """Activate or deactivate a correlation rule by id.
    server: which configured server to target (default active/default)."""
    # The endpoint expects id & active as QUERY params with an empty body
    # (a JSON body 400s with "Required request parameter 'id' is not present").
    return _req("PUT", "/api/correlation-rule/activate-deactivate",
                params={"id": rule_id, "active": str(bool(active)).lower()}, server=server)


@mcp.tool()
def delete_correlation_rule(rule_id: int, confirm: bool = False, server: str = "") -> str:
    """Delete a correlation rule by id. Irreversible — deleting a rule silently
    removes detection coverage, so this requires confirm=True.
    confirm: must be True to actually delete.
    server: which configured server to target (default active/default)."""
    if not confirm:
        return json.dumps({"error": True, "reason": "refusing to delete without confirm=True",
                           "rule_id": rule_id,
                           "hint": "deleting a correlation rule removes detection coverage; "
                                   "re-issue with confirm=True if that is intended"}, indent=2)
    return _req("DELETE", f"/api/correlation-rule/{rule_id}", server=server)


# --------------------------------------------------------------------------- #
# 6. Data filters (Logstash pipeline filters)   [beyond the public API doc]
# --------------------------------------------------------------------------- #

@mcp.tool()
def list_filters(page: int = 0, size: int = 100, server: str = "") -> str:
    """List data filters (Logstash pipeline filters that normalize/transform incoming logs).
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-filters", params={"page": page, "size": _clamp_size(size)}, server=server)


@mcp.tool()
def get_filters_by_pipeline(pipeline_id: int, server: str = "") -> str:
    """List the filters attached to a given pipeline id.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/utm-filters/by-pipelineid",
                params={"pipelineId": pipeline_id}, server=server)


@mcp.tool()
def create_filter(pipeline_id: int, filter_name: str, logstash_filter: str,
                  data_type_id: int, data_type: str, active: bool = True,
                  server: str = "") -> str:
    """Create a new data filter on a pipeline.

    logstash_filter: the YAML pipeline text. Steps include rename, add (with `where`),
      grok, json, kv, delete. Example to standardize a username value:

        pipeline:
          - dataTypes: [generic]
            steps:
              - add:
                  function: "string"
                  params: {key: target.user, value: "standard.name"}
                  where: equals("target.user", "legacy_name")

    NOTE: user filters can only be created on module/integration pipelines; the built-in
    Windows/Linux agent 'system' filters are edited in the web UI, not via this API.
    server: which configured server to target (default active/default).
    """
    body = {
        "filterName": filter_name,
        "logstashFilter": logstash_filter,
        "datatype": {"id": data_type_id, "dataType": data_type, "included": True, "systemOwner": True},
        "systemOwner": False, "active": active,
    }
    return _req("POST", "/api/utm-filters", params={"pipelineId": pipeline_id},
                json_body=body, server=server)


@mcp.tool()
def delete_filter(filter_id: int, confirm: bool = False, server: str = "") -> str:
    """Delete a data filter by id. Irreversible — this changes log ingestion.
    confirm: must be True to actually delete.
    server: which configured server to target (default active/default)."""
    if not confirm:
        return json.dumps({"error": True, "reason": "refusing to delete without confirm=True",
                           "filter_id": filter_id,
                           "hint": "deleting a filter changes the ingestion pipeline; "
                                   "re-issue with confirm=True if that is intended"}, indent=2)
    return _req("DELETE", f"/api/utm-filters/{filter_id}", server=server)


# --------------------------------------------------------------------------- #
# 7. Agent remote command execution (interactive console)
#    [beyond the public API doc]
#
#    Read side: can-run status, agents-with-commands, and the agent-manager
#    command history (with output; originType USER_EXECUTION / SOAR-CONSOLE).
#
#    Write side (running a command): the web "interactive console" sends commands
#    over STOMP-on-SockJS at /ws (NOT a REST endpoint). Reverse-engineered from a
#    live capture and verified end-to-end against UTMStack v11:
#
#      auth   : ?access_token=<JWT>  (a JHipster id_token; the Utm-Api-Key does
#               NOT work here -> the server closes the session with
#               c[3000,"Go away!"]. Get a JWT from POST /api/authenticate.)
#      open   : POST /ws/{srv}/{sess}/xhr                      -> "o\n"
#      connect: POST .../xhr_send  ["CONNECT\naccept-version:1.1,1.0\n
#               heart-beat:10000,10000\n\n<NUL>"]             -> poll: CONNECTED
#      sub    : POST .../xhr_send  ["SUBSCRIBE\nid:sub-0\n
#               destination:/user/topic/{hostname}\n\n<NUL>"]
#      send   : POST .../xhr_send  ["SEND\ndestination:/app/command/{hostname}\n
#               content-length:N\n\n{json}<NUL>"]  where {json} =
#               {"command","originId":"<agentId>","originType":"SOAR-CONSOLE",
#                "reason":"Interactive console command","shell":"cmd"|"bash"}
#      output : poll POST .../xhr -> a["MESSAGE\ndestination:/user/topic/{host}\n
#               ...\n\n<output><NUL>"]   (e.g. whoami -> "nt authority\system")
#
#    SockJS frames are JSON arrays of STOMP frame strings; STOMP frames end in a
#    NUL (<NUL>). We use the xhr-polling transport so no websocket lib is needed.
#
#    Auth: each server's console JWT (server.console_jwt()) — from its user+pass
#    (preferred, re-mintable) or a static jwt. The Utm-Api-Key does NOT work here.
# --------------------------------------------------------------------------- #

# SOAR action id for the generic "Run shell command" action (RUN_CMD).
RUN_CMD_ACTION_ID = 8


# A hostname is interpolated into STOMP header lines, which are newline
# delimited. Anything outside this character set could smuggle extra headers or
# a whole extra frame into the session — see _stomp_frame's guard below.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


def _valid_hostname(hostname: str) -> bool:
    return bool(_HOSTNAME_RE.match(hostname or ""))


def _stomp_frame(*header_lines: str, body: str = "") -> str:
    """Build a NUL-terminated STOMP frame from header lines and an optional body.

    Header values are rejected if they contain a frame delimiter. Without this,
    a caller-supplied value containing a newline could append headers or emit a
    second frame aimed at a different destination than the one the caller's
    permission check covered.
    """
    for line in header_lines:
        if any(ch in line for ch in ("\r", "\n", "\x00")):
            raise ValueError("illegal control character in STOMP header")
    return "\n".join(header_lines) + "\n\n" + body + "\x00"


def _sockjs_unwrap(text: str) -> list[str]:
    """Extract STOMP frame strings from a SockJS xhr response (a[...] array frame)."""
    text = (text or "").strip()
    if not text or text[0] != "a":
        return []
    try:
        return json.loads(text[1:])
    except Exception:
        return []


def _can_run_ok(text: str) -> bool:
    """Whether a /can-run-command response is an affirmative permit.

    The endpoint answers with a bare JSON boolean (`true` / `false`). This
    parses it and hard-denies on anything else — a parse failure, an error
    envelope, or an unexpected shape. Denying by default matters because every
    failure path in _req returns {"error": true, ...}, so any check looser than
    this one treats an outage as permission.
    """
    try:
        value = json.loads(text)
    except Exception:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        if value.get("error"):
            return False
        for key in ("canRunCommand", "canRun", "result", "value"):
            if isinstance(value.get(key), bool):
                return value[key]
    return False


@mcp.tool()
def can_run_command(hostname: str, server: str = "") -> str:
    """Check whether remote commands can currently be run on an agent (by hostname).
    server: which configured server to target (default active/default)."""
    if not _valid_hostname(hostname):
        return json.dumps({"error": True, "reason": "invalid hostname",
                           "hostname": hostname}, indent=2)
    return _req("GET", "/api/agent-manager/can-run-command",
                params={"hostname": hostname}, server=server)


@mcp.tool()
def run_agent_command(hostname: str, command: str, shell: str = "",
                      timeout_seconds: int = 60, server: str = "") -> str:
    """Run a shell command on an agent via the interactive console and return its output.

    DANGER: this executes the command for real on the live endpoint identified by
    `hostname` (same capability as the UTMStack web "interactive console"). Treat
    it like a remote shell — only run commands you are authorized to run there.

    Mechanism: opens a STOMP-over-SockJS session at /ws (xhr-polling transport),
    SUBSCRIBEs to /user/topic/{hostname}, SENDs the command to
    /app/command/{hostname}, and returns the MESSAGE output. Requires a JWT
    (the target server's user+pass or static jwt) — the Utm-Api-Key alone is
    rejected by the console endpoint.

    Args:
        hostname: target agent hostname (must support remote commands).
        command:  the shell command line to execute.
        shell:    "cmd" (Windows) or "bash" (Linux). Auto-detected from the agent
                  OS when left blank.
        timeout_seconds: max time to wait for command output.
        server: which configured server to target (default active/default).

    Returns a JSON blob with the command output (or an error/diagnostic).
    """
    import time
    import random as _random
    import string as _string

    try:
        srv = _resolve(server)
    except UnknownServer:
        return _unknown_server_error(server)

    # Remote command execution is opt-in per server. Without this, any context
    # that can reach this tool holds a root/SYSTEM shell on the endpoint — and
    # SIEM log content, which is partly written by adversaries, flows into that
    # same context via search_logs/search_alerts.
    if not srv.allow_agent_commands:
        return json.dumps({
            "error": True,
            "reason": "remote command execution is disabled for this server",
            "server": srv.name,
            "hint": ('set "allowAgentCommands": true for this server in the config '
                     "file (or UTMSTACK_ALLOW_AGENT_COMMANDS=true for the legacy "
                     "single-server setup) to enable it"),
        }, indent=2)

    if not _valid_hostname(hostname):
        return json.dumps({
            "error": True,
            "reason": "invalid hostname",
            "hostname": hostname,
            "hint": "hostname must match ^[A-Za-z0-9._-]{1,253}$",
        }, indent=2)

    timeout_seconds = max(2, min(int(timeout_seconds), 300))

    # Fail fast if the agent can't currently accept commands.
    #
    # This must parse the response rather than substring-match it: every error
    # path returns {"error": true, ...}, and a naive `"true" in text` check
    # therefore treats an unknown server, a DNS failure, or an expired session
    # as permission to proceed.
    can = _req("GET", "/api/agent-manager/can-run-command",
               params={"hostname": hostname}, server=server)
    if not _can_run_ok(can):
        return json.dumps({"error": True, "reason": "agent cannot run commands right now",
                           "hostname": hostname, "server": srv.name,
                           "can_run_command": can}, indent=2)

    # Resolve the agent to get its numeric id (originId) and OS (shell default).
    agent_raw = _req("GET", "/api/agent-manager/agent-by-hostname",
                     params={"hostname": hostname}, server=server)
    try:
        agent = json.loads(agent_raw)
    except Exception:
        agent = {}
    if not isinstance(agent, dict) or "id" not in agent:
        return json.dumps({"error": True, "reason": "could not resolve agent",
                           "hostname": hostname, "server": srv.name,
                           "response": agent_raw}, indent=2)
    agent_id = agent.get("id")
    if not shell:
        shell = "cmd" if str(agent.get("os", "")).lower().startswith("win") else "bash"

    def _exchange(token: str) -> dict:
        """Run the full STOMP exchange with `token`. Returns a result dict; the
        special key '_auth_failed' signals the token was rejected (retryable)."""
        srv_id = str(_random.randint(100, 999))
        sess = "".join(_random.choices(_string.ascii_lowercase + _string.digits, k=8))
        cl = httpx.Client(base_url=srv.url, verify=srv.verify_ssl, timeout=30.0)
        hdrs = {"content-type": "text/plain;charset=UTF-8"}
        _u = lambda suffix: f"/ws/{srv_id}/{sess}/{suffix}?access_token={token}"

        def _send(frame: str) -> None:
            cl.post(_u("xhr_send"), content=json.dumps([frame]), headers=hdrs)

        try:
            opened = cl.post(_u("xhr"))
            if not opened.text.startswith("o"):
                return {"error": True, "reason": "SockJS open failed",
                        "status": opened.status_code, "body": opened.text[:200]}
            # STOMP CONNECT (this is where JWT auth is enforced).
            _send(_stomp_frame("CONNECT", "accept-version:1.1,1.0", "heart-beat:10000,10000"))
            connected = cl.post(_u("xhr"))
            if "CONNECTED" not in connected.text:
                return {"_auth_failed": True, "body": connected.text[:200]}
            # SUBSCRIBE to the per-agent reply topic, then SEND the command.
            _send(_stomp_frame("SUBSCRIBE", "id:sub-0", f"destination:/user/topic/{hostname}"))
            payload = json.dumps({"command": command, "originId": str(agent_id),
                                  "originType": "SOAR-CONSOLE",
                                  "reason": "Interactive console command", "shell": shell})
            _send(_stomp_frame("SEND", f"destination:/app/command/{hostname}",
                               f"content-length:{len(payload.encode())}", body=payload))

            # Poll for the MESSAGE reply carrying the command output.
            deadline = time.monotonic() + max(2, timeout_seconds)
            output = None
            while time.monotonic() < deadline:
                polled = cl.post(_u("xhr"))
                if polled.text.startswith("c["):
                    return {"error": True, "reason": "session closed by server",
                            "body": polled.text[:200]}
                for frame in _sockjs_unwrap(polled.text):
                    if frame.startswith("MESSAGE"):
                        output = (frame.split("\n\n", 1)[1] if "\n\n" in frame else "").rstrip("\x00")
                        break
                if output is not None:
                    break
                time.sleep(1)

            try:  # best-effort tidy up
                _send("DISCONNECT\n\n\x00")
            except Exception:
                pass

            if output is None:
                return {"executed": False, "hostname": hostname, "command": command,
                        "warning": "No output received before timeout."}
            return {"executed": True, "hostname": hostname, "server": srv.name,
                    "command": command, "shell": shell, "output": output}
        except Exception as e:
            return {"error": True, "exception": str(e)}
        finally:
            cl.close()

    jwt = srv.console_jwt()
    if not jwt:
        return json.dumps({"error": True, "reason": "no console JWT available",
                           "server": srv.name,
                           "hint": f"give server '{srv.name}' user+pass (preferred) or a static jwt "
                                   "in UTMSTACK_SERVERS (the Utm-Api-Key does not work for /ws)."}, indent=2)

    result = _exchange(jwt)
    if result.get("_auth_failed"):
        # Token stale/invalidated — mint a fresh one and retry once (needs creds).
        new_jwt = srv.console_jwt(force_refresh=True)
        if new_jwt and new_jwt != jwt:
            result = _exchange(new_jwt)
        if result.get("_auth_failed"):
            return json.dumps({"error": True, "reason": "STOMP CONNECT/auth failed",
                               "server": srv.name, "body": result.get("body"),
                               "hint": "Token invalid/expired and no working credentials to "
                                       f"refresh it. Set user+pass for server '{srv.name}' in "
                                       "UTMSTACK_SERVERS (the Utm-Api-Key and captured JWTs do not work)."}, indent=2)
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def list_agent_commands(page: int = 0, size: int = 20, search: str = "",
                        sort_by: str = "", server: str = "") -> str:
    """List the history of remote commands sent to agents, with their status and output.
    server: which configured server to target (default active/default)."""
    params: dict[str, Any] = {"pageNumber": page, "pageSize": size}
    if search:
        params["searchQuery"] = search
    if sort_by:
        params["sortBy"] = sort_by
    return _req("GET", "/api/agent-manager/agent-commands", params=params, server=server)


@mcp.tool()
def list_agents_with_commands(server: str = "") -> str:
    """List agents that support remote command execution.
    server: which configured server to target (default active/default)."""
    return _req("GET", "/api/agent-manager/agents-with-commands", server=server)


if __name__ == "__main__":
    mcp.run()
