"""Command-line entry point for the UTMStack MCP server.

Bare invocation runs the MCP server on stdio — that is what MCP clients spawn.
Subcommands are for humans setting the thing up.
"""

from __future__ import annotations

import sys

from . import __version__


def _usage() -> str:
    return (
        "utmstack-mcp — MCP server for the UTMStack SIEM/XDR platform\n"
        "\n"
        "Usage:\n"
        "  utmstack-mcp              Run the MCP server on stdio (what MCP clients call)\n"
        "  utmstack-mcp init         Interactive setup — writes the config file\n"
        "  utmstack-mcp check        Verify configuration and connectivity\n"
        "  utmstack-mcp config-path  Print the config file location\n"
        "  utmstack-mcp --version    Print the version\n"
        "\n"
        "Register with a client after `init`:\n"
        "  claude mcp add --scope user utmstack -- utmstack-mcp\n"
    )


def _check() -> int:
    """Report configuration state and probe every configured server."""
    from . import config

    config.build_registry()
    if not config.SERVERS:
        print("No servers configured. Run: utmstack-mcp init", file=sys.stderr)
        for w in config.CONFIG_WARNINGS:
            print(f"  - {w}", file=sys.stderr)
        return 1

    print(f"Config file: {config.config_file()}", file=sys.stderr)
    for w in config.CONFIG_WARNINGS:
        print(f"warning: {w}", file=sys.stderr)

    failures = 0
    for key, srv in config.SERVERS.items():
        marks = []
        if key == config.DEFAULT_SERVER:
            marks.append("default")
        if not srv.verify_ssl and not srv.ca_bundle:
            marks.append("TLS VERIFICATION OFF")
        if srv.allow_agent_commands:
            marks.append("agent commands enabled")
        suffix = f"  [{', '.join(marks)}]" if marks else ""
        print(f"\n{srv.name} -> {srv.url}  (auth: {srv.auth_mode}){suffix}", file=sys.stderr)
        try:
            resp = srv.client().get("/api/ping", headers=srv.auth_headers())
            if resp.status_code < 400:
                print(f"  OK (HTTP {resp.status_code})", file=sys.stderr)
            else:
                print(f"  FAILED (HTTP {resp.status_code})", file=sys.stderr)
                err = getattr(srv, "last_auth_error", "")
                if err:
                    print(f"  auth: {err}", file=sys.stderr)
                failures += 1
        except Exception as e:
            print(f"  FAILED: {type(e).__name__}: {e}", file=sys.stderr)
            failures += 1
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv:
        cmd = argv[0]
        if cmd in ("-h", "--help", "help"):
            print(_usage(), file=sys.stderr)
            return 0
        if cmd in ("-V", "--version", "version"):
            print(f"utmstack-mcp {__version__}")
            return 0
        if cmd == "init":
            from .wizard import run_init
            return run_init(argv[1:])
        if cmd == "check":
            return _check()
        if cmd == "config-path":
            from . import config
            print(config.config_file())
            return 0
        print(f"Unknown command: {cmd}\n", file=sys.stderr)
        print(_usage(), file=sys.stderr)
        return 2

    # No arguments: run the MCP server on stdio.
    from .server import mcp, config as _cfg
    if not _cfg.SERVERS:
        # Surface this on stderr; the client shows it when tools fail. Exiting
        # here instead would make the client report an opaque startup crash.
        print("[utmstack-mcp] No UTMStack servers configured. "
              "Run `utmstack-mcp init` to set one up.", file=sys.stderr, flush=True)
    mcp.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
