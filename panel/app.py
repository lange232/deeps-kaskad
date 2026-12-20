#!/usr/bin/env python3
"""Client management panel for awg0.

Started by the kaskad-panel systemd unit. The source of truth for peers is
the SQLite database at /var/lib/kaskad/panel.db; awg0.conf is rendered from
it and applied with `awg syncconf`, so active tunnels are not interrupted.

CLI:
    app.py serve                 — web interface
    app.py sync                  — re-render awg0.conf and apply it
    app.py seed <file.json>      — import clients and exits (once)
    app.py conf <name>           — print a client config (for tests)
"""
from __future__ import annotations

import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from urllib.parse import quote, urlparse

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

import apkmeta
import auth
import awgconf
import presets
import routing
import traffic

BASE = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("KASKAD_CONFIG", "/etc/kaskad/panel.json"))
DB_PATH = Path(os.environ.get("KASKAD_DB", "/var/lib/kaskad/panel.db"))
ANDROID_APK = Path(os.environ.get("KASKAD_ANDROID_APK", "/var/lib/kaskad/app.apk"))
WINDOWS_MSI = Path(os.environ.get("KASKAD_WINDOWS_MSI", "/var/lib/kaskad/app.msi"))
COOKIE = "kaskad_session"
SESSION_TTL = auth.SESSION_TTL
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$")
# The app's device identifier: an Android id or a uuid, never shown as a name.
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
# Configurations per account unless the administrator sets a personal value.
DEFAULT_MAX_CONFIGS = 5
# A configuration counts as online while its handshake is younger than this.
ONLINE_WINDOW = 180
# A check is run through every exit the account may use; three is enough to
# describe the destinations that matter without turning the failover loop
# into a scanner.
MAX_ACCOUNT_CHECKS = 3
# A name that does not resolve quickly is treated as invalid: the request
# handler must not hang on a slow resolver.
RESOLVE_TIMEOUT = 3
# Forms are a few kilobytes at most. FastAPI parses a form fully before the
# handler runs, so an unbounded body on the public login is a memory DoS.
MAX_BODY_BYTES = 64 * 1024
# The two preset forms carry an icon upload; everything else keeps the small
# limit.
MAX_UPLOAD_BYTES = 320 * 1024
UPLOAD_PATH = re.compile(r"^/(?:me/)?presets(?:/|$)")


def human_ts(value) -> str:
    if not value:
        return "never"
    text = str(value).replace("T", " ").replace("+00:00", "")
    return text[:16] + " UTC"


def human_ago(value, now: int | None = None) -> str:
    """Relative time like the live ticker: '5m ago', 'no data' when empty."""
    if not value:
        return "no data"
    now = int(time.time()) if now is None else now
    try:
        delta = now - int(value)
    except (TypeError, ValueError):
        return "no data"
    if delta < 0:
        delta = 0
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        return f"{delta // 3600}h ago"
    return f"{delta // 86400}d ago"


AUDIT_LABELS = {
    "login": "Panel sign-in",
    "login_failed": "Panel sign-in failed",
    "api_login": "App sign-in",
    "api_login_failed": "App sign-in failed",
    "exit_added": "Exit added",
    "exit_node_reissued": "Exit node key replaced",
    "exit_renamed": "Exit renamed",
    "exit_details": "Exit details updated",
    "exit_nat": "Exit NAT updated",
    "exit_toggle": "Exit availability changed",
    "exit_deleted": "Exit deleted",
    "exit_pinned": "Global exit pinned",
    "exit_auto": "Automatic global routing restored",
    "exit_failover": "Global exit switched automatically",
    "exit_imported": "Exit imported",
    "preset_create": "Route preset created",
    "preset_edit": "Route preset updated",
    "preset_delete": "Route preset deleted",
    "preset_toggle": "Route preset distribution changed",
    "presets_refresh": "Route presets refreshed",
    "client_imported": "Configuration imported",
    "config_added": "Configuration added",
    "config_renamed": "Configuration renamed",
    "config_routed": "Configuration subnet access changed",
    "config_toggle": "Configuration availability changed",
    "config_assigned": "Configuration assigned to account",
    "config_deleted": "Configuration deleted",
    "config_downloaded": "Configuration downloaded",
    "config_key_reissued": "Configuration key reissued",
    "config_exit_order": "Configuration exit order changed",
    "config_exit_order_reset": "Configuration exit order reset",
    "config_socks": "Configuration SOCKS proxy changed",
    "user_config_socks": "Configuration SOCKS proxy changed by the account",
    "account_created": "Account created",
    "account_exits": "Account exit access changed",
    "account_exit_order": "Account default exit order changed",
    "account_exit_order_applied": "Account exit order applied to configurations",
    "account_password_reset": "Account password reset",
    "account_toggle": "Account sign-in access changed",
    "account_deleted": "Account deleted",
    "user_check_added": "Personal check added",
    "user_check_toggled": "Personal check availability changed",
    "user_check_deleted": "Personal check deleted",
    "user_config_added": "Configuration added by user",
    "user_config_renamed": "Configuration renamed by user",
    "user_config_routed": "Configuration subnet access changed by user",
    "user_config_reused": "Existing configuration reused by app",
    "user_config_toggle": "Configuration availability changed by user",
    "user_config_deleted": "Configuration deleted by user",
    "user_key_reissued": "Configuration key reissued by user",
    "user_exit_order": "Configuration exit order changed by user",
    "user_exit_order_reset": "Configuration exit order reset by user",
    "user_exit_pin": "Configuration exit pinned by user",
    "user_exit_pin_cleared": "Configuration exit pin cleared by user",
    "user_password_changed": "Password changed by user",
    "user_sessions_revoked": "Sessions revoked by user",
    "settings_max_configs": "Default configuration limit changed",
    "settings_login_anonymous": "Sign-in page visibility changed",
}


def audit_label(action: str) -> str:
    return AUDIT_LABELS.get(action, action.replace("_", " ").capitalize())


templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.filters["ts"] = human_ts
templates.env.filters["audit_label"] = audit_label
templates.env.filters["cidr_lines"] = lambda value: (value or "").replace(",", "\n")
templates.env.filters["rel"] = human_ago
# Lists show the artwork of built-in presets too, which lives in the repository
# rather than in the row.
templates.env.filters["preset_icon"] = lambda item: (
    item["icon"] or presets.ICONS.get(item["slug"], "")
)
app = FastAPI(title="panel", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
# Trailing-slash redirects are a framework fingerprint and buy nothing: the
# panel links never end with a slash.
app.router.redirect_slashes = False


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    """Empty bodies for web errors; the mobile API keeps its JSON detail.

    FastAPI's defaults answer ``{"detail": ...}`` to every browser, which
    tells a stranger both the framework and that an API lives here.
    """
    headers = exc.headers or {}
    location = headers.get("location") or headers.get("Location")
    if location and exc.status_code in (301, 302, 303, 307, 308):
        return RedirectResponse(location, status_code=exc.status_code)
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"detail": exc.detail}, status_code=exc.status_code, headers=headers or None
        )
    return Response(status_code=exc.status_code, headers=headers or None)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    """A malformed browser form gets an empty 422, not a schema dump."""
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"detail": jsonable_encoder(exc.errors())}, status_code=422
        )
    return Response(status_code=422)


class LimitBodyMiddleware:
    """Reject oversized bodies before they are read into memory.

    A plain ASGI middleware, not BaseHTTPMiddleware: it wraps `receive` so a
    chunked body without Content-Length is counted too. The raised
    HTTPException is turned into a 413 by FastAPI's own exception handling.
    Registered first so it ends up innermost, right against the router: a
    BaseHTTPMiddleware between it and the endpoint would swallow the raise.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = (MAX_UPLOAD_BYTES if UPLOAD_PATH.match(scope.get("path", ""))
                 else MAX_BODY_BYTES)
        length = next(
            (v for k, v in scope.get("headers", []) if k == b"content-length"), None
        )
        if length and length.isdigit() and int(length) > limit:
            await JSONResponse(
                {"detail": "request body too large"}, status_code=413
            )(scope, receive, send)
            return
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, limited_receive, send)


app.add_middleware(LimitBodyMiddleware)


@app.middleware("http")
async def hide_static_when_anonymous(request, call_next):
    """With the anonymous sign-in page on, assets stop being public.

    That page carries its own inline styles, so a signed-out visitor has no
    reason to fetch the panel's stylesheets; after signing in the browser
    sends the session cookie with every asset request.
    """
    if request.url.path.startswith("/static/") \
            and not request.url.path.startswith("/static/presets/"):
        # Route preset icons stay public: the mobile client fetches them with
        # its bearer token, and a 404 here would leave it without an icon.
        try:
            anonymous = setting("login_anonymous") == "1"
            if anonymous:
                data = session_data(request.cookies.get(COOKIE))
                if not data or not session_alive(data):
                    return Response(status_code=404)
        except Exception:
            pass
    return await call_next(request)


# A page must never come from the browser cache: the panel changes on deploy,
# the pages no longer reload themselves, and a stale copy looks like the
# change never arrived.
@app.middleware("http")
async def no_store_pages(request, call_next):
    response = await call_next(request)
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------- config / db

def cfg() -> dict:
    return json.loads(CONFIG_PATH.read_text())


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        existing = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        conn.executescript(
            """
            -- A row is one configuration (one WireGuard peer), not a device
            -- or an account: an account can own several of them.
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY,
                account_id INTEGER,
                name TEXT UNIQUE NOT NULL,
                device_id TEXT,
                ip TEXT UNIQUE NOT NULL,
                public_key TEXT NOT NULL,
                private_key TEXT NOT NULL,
                preshared_key TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                internet INTEGER NOT NULL DEFAULT 1,
                table_num INTEGER NOT NULL DEFAULT 0,
                socks INTEGER NOT NULL DEFAULT 0
            );
            -- The account is the email. It owns configurations and the access
            -- to exits; a configuration only keeps its own order.
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                token_version INTEGER NOT NULL DEFAULT 1,
                max_configs INTEGER,
                last_login TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS account_exits (
                account_id INTEGER NOT NULL,
                exit_id INTEGER NOT NULL,
                priority INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account_id, exit_id)
            );
            CREATE TABLE IF NOT EXISTS account_checks (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS account_checks_account
                ON account_checks(account_id);
            CREATE TABLE IF NOT EXISTS client_exits (
                client_id INTEGER NOT NULL,
                exit_id INTEGER NOT NULL,
                PRIMARY KEY (client_id, exit_id)
            );
            CREATE TABLE IF NOT EXISTS client_internet_exits (
                client_id INTEGER NOT NULL,
                exit_id INTEGER NOT NULL,
                priority INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (client_id, exit_id)
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS exits (
                id INTEGER PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                iface TEXT UNIQUE NOT NULL,
                priority INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                conf TEXT NOT NULL,
                created_at TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'internet',
                routes TEXT NOT NULL DEFAULT '',
                dns TEXT NOT NULL DEFAULT '',
                comment TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                table_num INTEGER NOT NULL DEFAULT 0,
                nat INTEGER NOT NULL DEFAULT 1,
                direction TEXT NOT NULL DEFAULT 'dial'
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT
            );
            CREATE TABLE IF NOT EXISTS sessions (
                jti TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                uid INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS table_numbers (
                table_num INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                owner_id INTEGER NOT NULL
            );
            """
        )
        # The sampler shares the definition: it can fire while the panel is
        # restarting and must not depend on this process having run yet.
        conn.executescript(traffic.SCHEMA)
        presets.ensure_schema(conn)
        migrate(conn, existing)


def migrate(conn: sqlite3.Connection, existing: set[str]) -> None:
    """Brings the schema up to date for databases created by older versions."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(exits)")}
    for name, ddl in (
        ("mode", "ALTER TABLE exits ADD COLUMN mode TEXT NOT NULL DEFAULT 'internet'"),
        ("routes", "ALTER TABLE exits ADD COLUMN routes TEXT NOT NULL DEFAULT ''"),
        ("dns", "ALTER TABLE exits ADD COLUMN dns TEXT NOT NULL DEFAULT ''"),
        ("comment", "ALTER TABLE exits ADD COLUMN comment TEXT NOT NULL DEFAULT ''"),
        # Where the exit is hosted, in plain words: the cabinet shows it
        # instead of the comment, so a client sees "Netherlands" rather than
        # an internal name.
        ("country", "ALTER TABLE exits ADD COLUMN country TEXT NOT NULL DEFAULT ''"),
        ("table_num", "ALTER TABLE exits ADD COLUMN table_num INTEGER NOT NULL DEFAULT 0"),
        ("nat", "ALTER TABLE exits ADD COLUMN nat INTEGER NOT NULL DEFAULT 1"),
        # dial: S1 is the client and the peer has an Endpoint. accept: S1 is
        # the server for a node behind NAT, the peer connects to us.
        ("direction", "ALTER TABLE exits ADD COLUMN direction TEXT NOT NULL DEFAULT 'dial'"),
    ):
        if name not in cols:
            conn.execute(ddl)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(clients)")}
    if "internet" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN internet INTEGER NOT NULL DEFAULT 1")
    if "table_num" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN table_num INTEGER NOT NULL DEFAULT 0")
    # Configurations created before accounts existed belong to nobody: the
    # administrator re-creates the accounts and their configurations by hand.
    if "account_id" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN account_id INTEGER")
    # The device identifier the app sends on login: kept apart from the name,
    # which is meant for people. One account cannot hold the same device twice.
    if "device_id" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN device_id TEXT")
    # An account can pin its configuration to one exit even when that exit is
    # marked degraded: sometimes a slow-but-working tunnel beats a healthy one
    # that does not reach what the user needs.
    if "pinned_iface" not in cols:
        conn.execute(
            "ALTER TABLE clients ADD COLUMN pinned_iface TEXT NOT NULL DEFAULT ''"
        )
    # The SOCKS5 proxy is opt-in per configuration: the client asks for it on
    # its own page, and the proxy checks this flag on every connection.
    if "socks" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN socks INTEGER NOT NULL DEFAULT 0")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS clients_device ON clients "
        "(account_id, device_id) WHERE device_id IS NOT NULL"
    )
    # First start on an old database: accounts replace users and account ids
    # can collide with old users ids, so a session from before the upgrade
    # must not sign in as a freshly created account.
    if "accounts" not in existing:
        conn.execute("DELETE FROM sessions")
    if setting("default_max_configs", conn) is None:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('default_max_configs', ?)",
            (str(DEFAULT_MAX_CONFIGS),),
        )

    # Table numbers are allocated once and stored: ids are reused after a
    # delete, and computing 1000 + id would eventually collide with the
    # client tables.
    for row in conn.execute(
        "SELECT id FROM exits WHERE table_num = 0 AND mode = 'routes'"
    ).fetchall():
        conn.execute(
            "UPDATE exits SET table_num = ? WHERE id = ?",
            (routing.allocate_table(conn), row["id"]),
        )
    for row in conn.execute("SELECT id FROM clients WHERE table_num = 0").fetchall():
        conn.execute(
            "UPDATE clients SET table_num = ? WHERE id = ?",
            (routing.allocate_table(conn), row["id"]),
        )
    # SQLite reuses the freed id of a deleted row, so links pointing at a
    # deleted client or exit would grant access to the next object created.
    for table in ("client_exits", "client_internet_exits"):
        conn.execute(
            f"DELETE FROM {table} WHERE client_id NOT IN (SELECT id FROM clients) "
            "OR exit_id NOT IN (SELECT id FROM exits)"
        )
    conn.execute(
        "DELETE FROM account_exits WHERE account_id NOT IN (SELECT id FROM accounts) "
        "OR exit_id NOT IN (SELECT id FROM exits)"
    )
    conn.execute(
        "DELETE FROM account_checks WHERE account_id NOT IN (SELECT id FROM accounts)"
    )
    # The subnets a configuration uses are now an explicit choice. The first
    # start on an older database writes the old default — everything the
    # account grants — once; the marker keeps a later opt-out from being
    # undone on every start.
    if setting("routed_selection", conn) is None:
        conn.execute(
            "INSERT INTO client_exits (client_id, exit_id) "
            "SELECT c.id, ae.exit_id FROM clients c "
            "JOIN account_exits ae ON ae.account_id = c.account_id "
            "JOIN exits e ON e.id = ae.exit_id AND e.mode = 'routes' "
            "WHERE c.account_id IS NOT NULL AND NOT EXISTS ("
            "  SELECT 1 FROM client_exits ce "
            "  WHERE ce.client_id = c.id AND ce.exit_id = ae.exit_id)"
        )
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('routed_selection', '1')"
        )

    # One table per object across both kinds: duplicates would make a client
    # and a routed exit fight over the same routes. The registry is rebuilt
    # from the live rows and repairs leftovers of an older database.
    routing.sync_registry(conn)
    for table in ("exits", "clients"):
        conn.execute(
            f"CREATE UNIQUE INDEX IF NOT EXISTS {table}_table_num "
            f"ON {table}(table_num) WHERE table_num > 0"
        )


def audit(action: str, detail: str = "") -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO audit (ts, action, detail) VALUES (?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), action, detail),
        )


def setting(key: str, conn: sqlite3.Connection | None = None) -> str | None:
    if conn is not None:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None
    with db() as own:
        row = own.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_setting(key: str, value: str, conn: sqlite3.Connection | None = None) -> None:
    owner = conn if conn is not None else db()
    if conn is not None:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        return
    with owner as own:
        own.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


# ---------------------------------------------------------------- wireguard

def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def genkey() -> str:
    return run(["awg", "genkey"]).stdout.strip()


def genpsk() -> str:
    return run(["awg", "genpsk"]).stdout.strip()


def pubkey(private: str) -> str:
    return run(["awg", "pubkey"], input=private + "\n").stdout.strip()


def server_key(c: dict, conn: sqlite3.Connection | None = None) -> str:
    key = setting("awg0_private_key", conn)
    if key:
        return key
    path = Path(c["awg_dir"]) / "awg0.key"
    if path.exists():
        key = path.read_text().strip()
    else:
        key = genkey()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(key + "\n")
        os.chmod(path, 0o600)
    set_setting("awg0_private_key", key, conn)
    return key


def render_conf(c: dict, conn: sqlite3.Connection | None = None) -> str:
    """Renders awg0.conf.

    With a connection the uncommitted rows of the current transaction are
    rendered, so the tunnel is configured from exactly the state that will
    be committed.
    """
    if conn is None:
        with db() as own:
            clients = own.execute(
                "SELECT * FROM clients WHERE enabled = 1 ORDER BY ip"
            ).fetchall()
    else:
        clients = conn.execute(
            "SELECT * FROM clients WHERE enabled = 1 ORDER BY ip"
        ).fetchall()
    return render_conf_rows(c, clients, conn)


def render_conf_rows(c: dict, clients, conn: sqlite3.Connection | None = None) -> str:
    lines = [
        "# Generated by kaskad-panel. Manual edits will be lost.",
        "[Interface]",
        f"PrivateKey = {server_key(c, conn)}",
        f"Address = {c['address']}/{c['net'].split('/')[1]}",
        f"ListenPort = {c['port']}",
        f"MTU = {c['mtu']}",
        "Table = off",
    ]
    for key, value in c["params"].items():
        lines.append(f"{key} = {value}")
    for cl in clients:
        lines += [
            "",
            "[Peer]",
            f"# {cl['name']}",
            f"PublicKey = {cl['public_key']}",
            f"PresharedKey = {cl['preshared_key']}",
            f"AllowedIPs = {cl['ip']}/32",
        ]
    return "\n".join(lines) + "\n"


def expected_peers(conn: sqlite3.Connection | None = None) -> set[str]:
    if conn is None:
        with db() as own:
            return {r[0] for r in own.execute(
                "SELECT public_key FROM clients WHERE enabled = 1"
            )}
    return {r[0] for r in conn.execute(
        "SELECT public_key FROM clients WHERE enabled = 1"
    )}


def applied_peers(iface: str) -> set[str]:
    dump = iface_dump(iface)
    if not dump.get("ok"):
        raise RuntimeError(f"awg show {iface}: the interface does not report")
    return set(dump["peers"])


def verify_conf(c: dict, conn: sqlite3.Connection | None = None) -> None:
    """Checks that the tunnel really carries the peers we just wrote.

    `syncconf` can succeed while the device keeps an old state; only the
    device dump proves the change landed.
    """
    expected = expected_peers(conn)
    actual = applied_peers(c["iface"])
    if expected != actual:
        missing = len(expected - actual)
        extra = len(actual - expected)
        raise RuntimeError(
            f"peers after apply: missing {missing}, unexpected {extra}"
        )


def iface_up(c: dict) -> bool:
    return Path(f"/sys/class/net/{c['iface']}").exists()


def conf_peers(text: str) -> set[str]:
    """Public keys of the peers in a rendered config."""
    return {
        line.split("=", 1)[1].strip()
        for line in text.splitlines()
        if line.strip().startswith("PublicKey = ")
    }


def syncconf(c: dict) -> None:
    res = run(
        ["bash", "-c", f"awg syncconf {c['iface']} <(awg-quick strip {c['iface']})"]
    )
    if res.returncode != 0:
        raise RuntimeError(f"syncconf: {res.stderr.strip()}")


def syncconf_file(c: dict, config_path: Path) -> None:
    """Applies a config file that is not the interface's own awg0.conf."""
    res = run(
        ["bash", "-c",
         f"awg syncconf {c['iface']} "
         f"<(awg-quick strip {shlex.quote(str(config_path))})"]
    )
    if res.returncode != 0:
        raise RuntimeError(f"syncconf {config_path.name}: {res.stderr.strip()}")


class RollbackFailed(RuntimeError):
    """The database change was cancelled, but the live tunnel could not be."""


def showconf(c: dict) -> bytes:
    """The live device configuration, used when there is no file to restore."""
    res = run(["awg", "showconf", c["iface"]])
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(
            f"awg showconf {c['iface']}: "
            f"{res.stderr.strip() or 'empty output'}"
        )
    return res.stdout.encode()


def rollback_conf(c: dict, previous: bytes | None, snapshot: bytes | None,
                  had_iface: bool, path: Path) -> None:
    """Puts the file and the interface back to the previous configuration.

    Called after a failed apply. Raises when the live state cannot be
    restored, so the caller can report that instead of pretending the change
    did not happen.
    """
    if not had_iface:
        if previous is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(previous)
            os.chmod(path, 0o600)
        if iface_up(c):
            run(["systemctl", "stop", f"awg-quick@{c['iface']}"])
            for _ in range(10):
                if not iface_up(c):
                    break
                time.sleep(0.3)
            if iface_up(c):
                raise RuntimeError(f"awg-quick@{c['iface']} is still running")
        return

    temp: Path | None = None
    if previous is not None:
        path.write_bytes(previous)
        os.chmod(path, 0o600)
        syncconf(c)
        expected = conf_peers(previous.decode())
    else:
        if snapshot is None:
            raise RuntimeError("no configuration to roll back to")
        # The device dump lacks Address/MTU/Table, so it must not replace
        # awg0.conf; apply it from a temporary file. The file is kept when
        # the restore fails: without it there is nothing to recover from.
        path.unlink(missing_ok=True)
        temp = path.with_name(f"{c['iface']}-rollback.conf")
        temp.write_bytes(snapshot)
        os.chmod(temp, 0o600)
        try:
            syncconf_file(c, temp)
        except Exception as exc:
            raise RuntimeError(
                f"{exc}; snapshot kept at {temp}"
            ) from exc
        expected = conf_peers(snapshot.decode())

    actual = applied_peers(c["iface"])
    if actual != expected:
        kept = f"; snapshot kept at {temp}" if temp is not None else ""
        raise RuntimeError(
            f"device still has {len(actual - expected)} unexpected peers{kept}"
        )
    if temp is not None:
        temp.unlink(missing_ok=True)


def apply_error_message(exc: Exception, action: str) -> str:
    """What the user is told: a failed rollback means the live state is unknown."""
    if isinstance(exc, RollbackFailed):
        return (
            "the WireGuard config could not be applied and the live tunnel "
            "could not be rolled back; awg0 may differ from the database - "
            "inspect it before continuing"
        )
    return f"the WireGuard config could not be applied; {action}"


def apply_conf(c: dict, conn: sqlite3.Connection | None = None) -> None:
    path = Path(c["awg_dir"]) / "awg0.conf"
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = path.read_bytes() if path.exists() else None
    had_iface = iface_up(c)
    snapshot = None
    if had_iface and previous is None:
        # No file to restore from, but the device is live: the snapshot is
        # taken before anything is touched, and a failure here changes nothing.
        snapshot = showconf(c)

    tmp = path.with_suffix(".tmp")
    tmp.write_text(render_conf(c, conn))
    os.chmod(tmp, 0o600)
    tmp.replace(path)

    try:
        if not had_iface:
            res = run(["systemctl", "start", f"awg-quick@{c['iface']}"])
            for _ in range(10):
                if iface_up(c):
                    break
                time.sleep(0.3)
            if not iface_up(c):
                raise RuntimeError(
                    f"awg-quick@{c['iface']}: interface did not come up"
                    + (f": {res.stderr.strip()}" if res.stderr.strip() else "")
                )
        else:
            syncconf(c)
        verify_conf(c, conn)
    except Exception as exc:
        # The database transaction is rolled back by the caller; the file and
        # the device must not keep a change that never happened.
        try:
            rollback_conf(c, previous, snapshot, had_iface, path)
        except Exception as rollback_exc:
            raise RollbackFailed(
                f"{exc}; rollback failed: {rollback_exc}"
            ) from exc
        raise


def iface_dump(name: str) -> dict:
    """awg show <iface> dump → {public_key: {handshake, rx, tx}} + device.

    The first line is always the device and the rest are peers. AmneziaWG
    prints extra device fields (Jc, S*, H*), so the field count cannot tell
    them apart.
    """
    res = run(["awg", "show", name, "dump"])
    if res.returncode != 0:
        return {"peers": {}, "ok": False}
    peers = {}
    device = {}
    lines = [line for line in res.stdout.splitlines() if line.strip()]
    for index, line in enumerate(lines):
        f = line.split("\t")
        if index == 0:
            device = {"private": f[0], "public": f[1], "port": f[2], "fwmark": f[3]}
        elif len(f) >= 8:
            peers[f[0]] = {
                "endpoint": f[2],
                "allowed": f[3],
                "handshake": int(f[4] or 0),
                "rx": int(f[5] or 0),
                "tx": int(f[6] or 0),
            }
    return {"device": device, "peers": peers, "ok": True}


def remote_ip(endpoint: str) -> str:
    """The peer address without the port, as the host sees it.

    An empty string means the peer never connected (awg prints "(none)"):
    there is no address to show, and the client hides the field.
    """
    value = (endpoint or "").strip()
    if not value or value == "(none)":
        return ""
    if value.startswith("["):  # [2001:db8::1]:51820
        return value[1:].split("]", 1)[0]
    return value.rsplit(":", 1)[0] if ":" in value else value


TRAFFIC_RANGES = {"1h": 1, "6h": 6, "24h": 24, "7d": 7 * 24, "30d": 30 * 24, "90d": 90 * 24}
CHART_WIDTH = 960
CHART_HEIGHT = 245
CHART_COLUMNS = 240


def human_bytes(value) -> str:
    value = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return "0 B"


templates.env.filters["human_bytes"] = human_bytes


def human_rate(value) -> str:
    return human_bytes(value) + "/s"


def traffic_time_label(ts: int) -> str:
    moment = datetime.fromtimestamp(int(ts))
    if moment.date() == datetime.now().date():
        return moment.strftime("%H:%M")
    return moment.strftime("%d.%m %H:%M")


def config_traffic_rows(cid: int, hours: int):
    """Traffic points of one configuration for the last `hours` hours."""
    step = traffic.STEP if hours <= 7 * 24 else traffic.HOUR
    now = int(time.time())
    since = now - hours * 3600
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, rx, tx FROM traffic WHERE client_id = ? AND step = ? "
            "AND ts >= ? ORDER BY ts",
            (cid, step, since),
        ).fetchall()
    return step, since, now, rows


def build_traffic_chart(step: int, since: int, now: int, rows) -> dict | None:
    """Downsampled series, grid and totals for the traffic chart.

    Buckets are summed into at most CHART_COLUMNS points and drawn as bytes per
    second. Missing buckets break the line instead of drawing through the gap.
    """
    span = max(int(now) - int(since), 1)
    bucket = max(step, math.ceil(span / CHART_COLUMNS / step) * step)
    sums: dict[int, list[int]] = {}
    # The window starts at an arbitrary second while the sampler only writes on
    # its own grid, so a bucket is labelled by its first real sample rather than
    # by the edge derived from `since`.
    extent: dict[int, list[int]] = {}
    total_rx = total_tx = 0
    for row in rows:
        rx, tx = int(row["rx"]), int(row["tx"])
        total_rx += rx
        total_tx += tx
        ts = int(row["ts"])
        key = min((span - 1) // bucket, int((ts - since) // bucket))
        pair = sums.setdefault(key, [0, 0])
        pair[0] += rx
        pair[1] += tx
        edge = extent.setdefault(key, [ts, ts])
        edge[1] = max(edge[1], ts)
    if not sums:
        return None
    peak = max(max(pair) for pair in sums.values()) / bucket
    top, bottom, gutter = 10, CHART_HEIGHT - 5, 64
    plot = bottom - top
    scale = peak or 1

    def x_at(key: int) -> float:
        # Newest on the left: the reading direction runs right-to-left in time.
        return gutter + (1 - (key * bucket + bucket / 2) / span) * (CHART_WIDTH - gutter)

    def y_at(value: float) -> float:
        return bottom - (value / scale) * plot

    points: list[dict] = []
    paths: list[dict] = []
    run: list[dict] = []

    def smooth(items: list[dict], key: str) -> str:
        """A Catmull-Rom curve through the samples, clamped to the plot.

        A one-hour range has only a dozen points, so straight segments look
        like a saw; the curve keeps the hover dots on the line and stays
        inside the grid instead of overshooting.
        """
        if len(items) < 2:
            return ""
        if len(items) == 2:
            return f" L {items[1]['x']},{items[1][key]}"
        parts = []
        for index in range(len(items) - 1):
            p0 = items[max(index - 1, 0)]
            p1 = items[index]
            p2 = items[index + 1]
            p3 = items[min(index + 2, len(items) - 1)]
            c1x = p1["x"] + (p2["x"] - p0["x"]) / 6
            c1y = min(max(p1[key] + (p2[key] - p0[key]) / 6, top), bottom)
            c2x = p2["x"] - (p3["x"] - p1["x"]) / 6
            c2y = min(max(p2[key] - (p3[key] - p1[key]) / 6, top), bottom)
            parts.append(
                f"C {round(c1x, 2)},{round(c1y, 2)} "
                f"{round(c2x, 2)},{round(c2y, 2)} {p2['x']},{p2[key]}"
            )
        return " " + " ".join(parts)

    def close_run() -> None:
        if not run:
            return
        first, last = run[0], run[-1]

        def line(key: str) -> str:
            return f"M {first['x']},{first[key]}" + smooth(run, key)

        def area(key: str) -> str:
            return (f"M {first['x']},{bottom} L {first['x']},{first[key]}"
                    + smooth(run, key)
                    + f" L {last['x']},{bottom} Z")

        paths.append({
            "down": line("down"),
            "up": line("up"),
            "area": area("down") if len(run) > 1 else "",
            "area_up": area("up") if len(run) > 1 else "",
            "dots": [{"x": point["x"], "down": point["down"], "up": point["up"]}
                     for point in run] if len(run) == 1 else [],
        })
        run.clear()

    previous = None
    for key, (rx, tx) in sorted(sums.items()):
        if previous is not None and key - previous > 1:
            close_run()
        point = {
            "x": round(x_at(key), 2),
            "down": round(y_at(tx / bucket), 2),
            "up": round(y_at(rx / bucket), 2),
            "rx": rx,
            "tx": tx,
            "from": extent[key][0],
            "to": min(now, extent[key][1] + step),
        }
        points.append(point)
        run.append(point)
        previous = key
    close_run()

    grid = []
    for fraction in (1, 2 / 3, 1 / 3, 0):
        y = round(top + (1 - fraction) * plot, 2)
        grid.append({
            "y": y,
            "text_y": round(y + 4, 2),
            "label": human_rate(peak * fraction) if fraction else "0",
        })
    return {
        "width": CHART_WIDTH, "height": CHART_HEIGHT,
        "top": top, "bottom": bottom, "gutter": gutter,
        "bucket": bucket,
        "grid": grid, "paths": paths, "points": points,
        "from_ts": since, "to_ts": now,
        "total_rx": human_bytes(total_rx),
        "total_tx": human_bytes(total_tx),
        "peak": human_rate(peak),
        "from": traffic_time_label(since),
        "to": traffic_time_label(now),
    }


def traffic_context(cid: int, period: str) -> dict:
    if period not in TRAFFIC_RANGES:
        period = "24h"
    return {"period": period, "ranges": TRAFFIC_RANGES,
            "chart": build_traffic_chart(*config_traffic_rows(cid, TRAFFIC_RANGES[period]))}


def apply_routing() -> None:
    try:
        result = routing.apply()
        for error in result.get("errors", []):
            print(f"routing: {error}", flush=True)
    except Exception as exc:
        print(f"routing: {exc}", flush=True)


def unit_active(name: str) -> str:
    return run(["systemctl", "is-active", name]).stdout.strip() or "unknown"


# ---------------------------------------------------------------- auth

ADMIN_LOGIN = auth.ADMIN_LOGIN
MIN_PASSWORD = auth.MIN_PASSWORD
email_error = auth.email_error
password_error = auth.password_error
normalize_email = auth.normalize_email
hash_password = auth.hash_password
check_password = auth.check_password


def verify_admin_password(password: str) -> bool:
    return auth.check_password(password, os.environ.get("KASKAD_ADMIN_PASSWORD_HASH", ""))


_dummy_hash = ""


def _burn_hash(password: str) -> None:
    """Spend roughly the same time on unknown emails as on known ones."""
    global _dummy_hash
    if not _dummy_hash:
        _dummy_hash = auth.hash_password(secrets.token_urlsafe(16))
    auth.check_password(password, _dummy_hash)


def _session_secret() -> str:
    return os.environ["KASKAD_SESSION_SECRET"]


def make_session(role: str, uid: int = 0, tv: int = 0, ttl: int = 0) -> str:
    if ttl:
        return auth.make_session(_session_secret(), role, uid, tv, ttl)
    return auth.make_session(_session_secret(), role, uid, tv)


def session_data(token: str | None) -> dict | None:
    return auth.session_data(_session_secret(), token)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def start_session(role: str, uid: int = 0, tv: int = 0, ttl: int = 0) -> str:
    """Creates a session that can be revoked server-side on logout."""
    token = make_session(role, uid, tv, ttl)
    data = session_data(token)
    with db() as conn:
        conn.execute(
            "INSERT INTO sessions (jti, role, uid, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (data["jti"], role, uid, _now_iso(), int(data["exp"])),
        )
    return token


def session_alive(data: dict) -> bool:
    """A signed cookie is not enough: the session must not be revoked."""
    jti = data.get("jti")
    if not jti:
        return False
    with db() as conn:
        row = conn.execute(
            "SELECT revoked, expires_at FROM sessions WHERE jti = ?", (jti,)
        ).fetchone()
    return bool(row and not row["revoked"] and row["expires_at"] > int(time.time()))


def revoke_session(token: str | None) -> None:
    data = session_data(token)
    if not data or not data.get("jti"):
        return
    with db() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE jti = ?", (data["jti"],))


def revoke_user_sessions(uid: int) -> None:
    with db() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE uid = ?", (uid,))
        conn.execute(
            "UPDATE accounts SET token_version = token_version + 1 WHERE id = ?", (uid,)
        )


def prune_sessions() -> None:
    """Drops sessions that expired more than a day ago."""
    limit = int(time.time()) - 86400
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (limit,))


def csrf(token: str) -> str:
    return hmac.new(token.encode(), b"csrf", hashlib.sha256).hexdigest()[:32]


def _redirect(location: str):
    raise HTTPException(status_code=303, headers={"Location": location})


def require_admin(request: Request) -> str:
    token = request.cookies.get(COOKIE)
    data = session_data(token)
    if not data or not session_alive(data):
        _redirect("/login")
    if data["role"] != "admin":
        _redirect("/me")
    return token


def account_row(aid: int):
    with db() as conn:
        return conn.execute("SELECT * FROM accounts WHERE id = ?", (aid,)).fetchone()


def account_rows(conn: sqlite3.Connection | None = None):
    """Every account, ordered by email: the pickers and the account list."""
    sql = "SELECT * FROM accounts ORDER BY email"
    if conn is not None:
        return conn.execute(sql).fetchall()
    with db() as own:
        return own.execute(sql).fetchall()


def require_user(request: Request) -> tuple[str, object]:
    """Returns (session token, account row)."""
    token = request.cookies.get(COOKIE)
    data = session_data(token)
    if not data or not session_alive(data):
        _redirect("/login")
    if data["role"] != "user":
        _redirect("/")
    row = account_row(int(data.get("uid", 0)))
    if (
        not row
        or not row["enabled"]
        or row["token_version"] != data.get("tv")
    ):
        _redirect("/login")
    return token, row


RATE_WINDOW = 300
# A wrong password blocks that email from that address; one noisy address
# cannot lock an account from the whole internet.
PAIR_LIMIT = 5
IP_LIMIT = 20
# Attempts against one email only add a slowdown. A hard block here would
# let anyone lock the administrator out by guessing his address.
EMAIL_DELAY_AFTER = 3
EMAIL_DELAY_MAX = 3.0

_attempts: dict[str, list[float]] = {}


def _prune_attempts(now: float | None = None) -> None:
    now = now if now is not None else time.time()
    for key in list(_attempts):
        hits = [t for t in _attempts[key] if now - t < RATE_WINDOW]
        if hits:
            _attempts[key] = hits
        else:
            del _attempts[key]


def rate_key(ip: str) -> str:
    """IPv6 addresses rotate within a /64, so the whole prefix is the key."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if address.version == 6:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return ip


def _count(key: str) -> int:
    _prune_attempts()
    return len(_attempts.get(key, []))


def rate_limited(ip: str, email: str = "") -> bool:
    if _count(f"ip:{ip}") >= IP_LIMIT:
        return True
    return bool(email) and _count(f"pair:{ip}|{email}") >= PAIR_LIMIT


def login_delay(email: str) -> float:
    """Small, growing delay for repeated guesses against one address."""
    hits = _count(f"email:{email}") if email else 0
    if hits < EMAIL_DELAY_AFTER:
        return 0.0
    return min(EMAIL_DELAY_MAX, 0.5 * (hits - EMAIL_DELAY_AFTER + 1))


def note_failure(ip: str, email: str = "") -> None:
    now = time.time()
    keys = [f"ip:{ip}"]
    if email:
        keys += [f"email:{email}", f"pair:{ip}|{email}"]
    for key in keys:
        _attempts.setdefault(key, []).append(now)


def clear_failures(ip: str, email: str = "") -> None:
    """A successful sign-in resets the counters for that account.

    The address counter is kept: otherwise one valid account would reset the
    per-address limit for everybody behind the same NAT.
    """
    if email:
        _attempts.pop(f"email:{email}", None)
        _attempts.pop(f"pair:{ip}|{email}", None)


_flash_secrets: dict[str, tuple[float, str]] = {}


def _prune_secrets(now: float | None = None) -> None:
    now = now if now is not None else time.time()
    for key, (expires, _) in list(_flash_secrets.items()):
        if expires <= now:
            del _flash_secrets[key]


def stash_secret(value: str, ttl: int = 300) -> str:
    """Keep a generated secret out of URLs; the panel shows it once."""
    _prune_secrets()
    key = secrets.token_urlsafe(9)
    _flash_secrets[key] = (time.time() + ttl, value)
    return key


def peek_secret(key: str | None) -> str:
    """Read a stashed value without consuming it (one-time downloads)."""
    _prune_secrets()
    if not key:
        return ""
    item = _flash_secrets.get(key)
    if not item:
        return ""
    expires, value = item
    return value if expires > time.time() else ""


def pop_secret(key: str | None) -> str:
    _prune_secrets()
    if not key:
        return ""
    item = _flash_secrets.pop(key, None)
    if not item:
        return ""
    expires, value = item
    return value if expires > time.time() else ""


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/static/presets/"):
        # The file name carries a content hash, so the URL never changes
        # without changing the file: it is safe to cache it forever.
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    return response


# ---------------------------------------------------------------- routes

@app.get("/preset-icons/{name}")
def preset_icon(request: Request, name: str):
    """Uploaded preset artwork, public like the built-in icons."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}\.(png|svg)", name):
        raise HTTPException(status_code=404)
    with db() as conn:
        found = presets.icon(conn, name)
    if not found:
        raise HTTPException(status_code=404)
    digest = name.rsplit("-", 1)[-1].split(".")[0]
    headers = {
        "Cache-Control": "public, max-age=31536000, immutable",
        "ETag": f'"{digest}"',
    }
    if presets.etag_matches(request.headers.get("if-none-match"), digest):
        return Response(status_code=304, headers=headers)
    if found["content_type"] == "image/svg+xml":
        # An uploaded SVG is untrusted: opened directly in a tab it must not
        # run script with the panel's origin.
        headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; sandbox"
        )
    return Response(
        bytes(found["data"]), media_type=found["content_type"], headers=headers
    )


def exits_rows():
    with db() as conn:
        return conn.execute("SELECT * FROM exits ORDER BY priority, id").fetchall()


def run_dir(name: str) -> str:
    try:
        return (Path("/run/kaskad") / name).read_text().strip()
    except FileNotFoundError:
        return ""


def read_status() -> dict:
    try:
        return json.loads((Path("/run/kaskad") / "status.json").read_text())
    except Exception:
        return {"exits": {}, "active": None}


def free_iface(conn) -> str:
    used = {r["iface"] for r in conn.execute("SELECT iface FROM exits").fetchall()}
    for n in range(1, 64):
        name = f"awg{n}"
        if name not in used:
            return name
    raise RuntimeError("no free awgN interface left")


def apply_exit(c: dict, row) -> str:
    path = Path(c["awg_dir"]) / f"{row['iface']}.conf"
    routes = [x.strip() for x in (row["routes"] or "").split(",") if x.strip()]
    path.write_text(awgconf.render(row["conf"], c["exit_mtu"], routes or None,
                                   row["direction"] if "direction" in row.keys() else "dial"))
    os.chmod(path, 0o600)
    unit = f"awg-quick@{row['iface']}"
    run(["systemctl", "enable", unit])
    if row["enabled"]:
        res = run(["systemctl", "restart", unit])
        if res.returncode != 0:
            return res.stderr.strip() or "failed to bring the interface up"
    else:
        run(["systemctl", "disable", "--now", unit])
    return ""


def remove_exit(row) -> None:
    run(["systemctl", "disable", "--now", f"awg-quick@{row['iface']}"])
    path = Path(cfg()["awg_dir"]) / f"{row['iface']}.conf"
    path.unlink(missing_ok=True)


def config_rows():
    with db() as conn:
        return conn.execute("SELECT * FROM clients ORDER BY ip").fetchall()


def config_row(cid: int):
    with db() as conn:
        return conn.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()


def account_configs(aid: int):
    with db() as conn:
        return conn.execute(
            "SELECT * FROM clients WHERE account_id = ? ORDER BY id", (aid,)
        ).fetchall()


def config_by_device(aid: int, device_id: str):
    """The configuration this account already has for the device, if any."""
    with db() as conn:
        return conn.execute(
            "SELECT * FROM clients WHERE account_id = ? AND device_id = ?",
            (aid, device_id),
        ).fetchone()


def drop_traffic(conn, cid: int) -> None:
    """Removes a deleted configuration's history and sampler baseline."""
    conn.execute("DELETE FROM traffic WHERE client_id = ?", (cid,))
    conn.execute("DELETE FROM traffic_state WHERE client_id = ?", (cid,))


def tunnel_gateway() -> str:
    """The S1 address inside the client network, as the panel knows it."""
    return cfg().get("address", "")


def created_config_view(cl) -> dict:
    return {
        "id": cl["id"],
        "name": cl["name"],
        "device_id": (cl["device_id"] if "device_id" in cl.keys() else "") or "",
        "ip": cl["ip"],
        "gateway": tunnel_gateway(),
        "internet": config_has_internet(cl),
        "enabled": bool(cl["enabled"]),
    }


def max_configs_for(account) -> int:
    """The per-account override, or the server default from settings."""
    value = account["max_configs"]
    if value is not None:
        return max(1, int(value))
    raw = setting("default_max_configs")
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_MAX_CONFIGS


def ip_free(net_cidr: str, taken: set[str]) -> str:
    net = ipaddress.ip_network(net_cidr)
    for host in net.hosts():
        if str(host).endswith(".1"):
            continue
        if str(host) not in taken:
            return str(host)
    raise RuntimeError("no free addresses left")


def account_exits(aid: int, mode: str | None = None) -> list:
    """Exits granted to an account, in the account's order."""
    sql = (
        "SELECT e.*, ae.priority AS choice FROM account_exits ae "
        "JOIN exits e ON e.id = ae.exit_id "
        "WHERE ae.account_id = ? AND e.enabled = 1"
    )
    params: list = [aid]
    if mode:
        sql += " AND e.mode = ?"
        params.append(mode)
    sql += " ORDER BY ae.priority, e.priority, e.id"
    with db() as conn:
        return conn.execute(sql, params).fetchall()


def config_routed_exits(cl) -> list:
    """Subnet exits this configuration uses.

    The account decides which subnets are allowed; the configuration picks
    the ones it needs (client_exits). Rows from before accounts existed keep
    their own grants.
    """
    if cl["account_id"]:
        with db() as conn:
            return conn.execute(
                "SELECT e.* FROM client_exits ce "
                "JOIN exits e ON e.id = ce.exit_id "
                "AND e.enabled = 1 AND e.mode = 'routes' "
                "JOIN account_exits ae ON ae.account_id = ? "
                "AND ae.exit_id = ce.exit_id "
                "WHERE ce.client_id = ? ORDER BY e.priority, e.id",
                (int(cl["account_id"]), cl["id"]),
            ).fetchall()
    with db() as conn:
        return conn.execute(
            "SELECT e.* FROM client_exits ce "
            "JOIN exits e ON e.id = ce.exit_id "
            "WHERE ce.client_id = ? AND e.enabled = 1 AND e.mode = 'routes' "
            "ORDER BY e.priority, e.id",
            (cl["id"],),
        ).fetchall()


def config_internet_exits(cl) -> list:
    """Internet exits a configuration may use, in the configuration's order.

    Access comes from the account; the order is a per-configuration copy that
    is created with the configuration and can be changed or reset.
    """
    if cl["account_id"]:
        granted = {
            e["id"]: e for e in account_exits(int(cl["account_id"]), "internet")
        }
        with db() as conn:
            order = [
                r["exit_id"] for r in conn.execute(
                    "SELECT exit_id FROM client_internet_exits "
                    "WHERE client_id = ? ORDER BY priority, exit_id",
                    (cl["id"],),
                )
            ]
        items = [granted[eid] for eid in order if eid in granted]
        items += [
            e for e in sorted(granted.values(), key=lambda x: (x["priority"], x["id"]))
            if e["id"] not in order
        ]
        return items
    with db() as conn:
        return conn.execute(
            "SELECT e.*, ce.priority AS choice "
            "FROM client_internet_exits ce "
            "JOIN exits e ON e.id = ce.exit_id "
            "WHERE ce.client_id = ? AND e.enabled = 1 AND e.mode = 'internet' "
            "ORDER BY ce.priority, e.priority, e.id",
            (cl["id"],),
        ).fetchall()


def config_has_internet(cl) -> bool:
    """Account grants decide; an account-less configuration keeps its flag."""
    if cl["account_id"]:
        return bool(config_internet_exits(cl))
    return bool(cl["internet"])


def internet_exits_rows() -> list:
    with db() as conn:
        return conn.execute(
            "SELECT * FROM exits WHERE enabled = 1 AND mode = 'internet' ORDER BY priority, id"
        ).fetchall()


def sync_account_configs(conn, aid: int, reset_order: bool = False) -> None:
    """Keeps per-configuration order rows in step with the account's grants.

    A newly granted exit is appended to every configuration of the account;
    a revoked one disappears. With reset_order the account's order wins
    outright, which is what the "apply to all" button does.
    """
    granted = [
        r["exit_id"] for r in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'internet' "
            "ORDER BY ae.priority, e.priority, e.id",
            (aid,),
        )
    ]
    for row in conn.execute(
        "SELECT id FROM clients WHERE account_id = ?", (aid,)
    ).fetchall():
        current = [
            r["exit_id"] for r in conn.execute(
                "SELECT exit_id FROM client_internet_exits WHERE client_id = ? "
                "ORDER BY priority, exit_id",
                (row["id"],),
            )
        ]
        if reset_order:
            order = list(granted)
        else:
            order = [eid for eid in current if eid in granted]
            order += [eid for eid in granted if eid not in order]
        conn.execute(
            "DELETE FROM client_internet_exits WHERE client_id = ?", (row["id"],)
        )
        for position, eid in enumerate(order):
            conn.execute(
                "INSERT INTO client_internet_exits (client_id, exit_id, priority) "
                "VALUES (?, ?, ?)",
                (row["id"], eid, (position + 1) * 10),
            )

    granted_routed = {
        r["exit_id"] for r in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'routes'",
            (aid,),
        )
    }
    for row in conn.execute(
        "SELECT id FROM clients WHERE account_id = ?", (aid,)
    ).fetchall():
        cid = row["id"]
        current = {
            r["exit_id"] for r in conn.execute(
                "SELECT exit_id FROM client_exits WHERE client_id = ?", (cid,)
            )
        }
        for eid in current - granted_routed:
            conn.execute(
                "DELETE FROM client_exits WHERE client_id = ? AND exit_id = ?",
                (cid, eid),
            )
        for eid in granted_routed - current:
            conn.execute(
                "INSERT INTO client_exits (client_id, exit_id) VALUES (?, ?)",
                (cid, eid),
            )


def routed_grants(conn, account_id: int) -> list[int]:
    """Routed exits the account allows, in its order."""
    return [
        r["exit_id"] for r in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'routes' AND e.enabled = 1 "
            "ORDER BY ae.priority, e.priority, e.id",
            (account_id,),
        )
    ]


def config_routed_choices(account) -> list:
    """The account's routed exits: what a configuration may switch on."""
    with db() as conn:
        return conn.execute(
            "SELECT e.* FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'routes' AND e.enabled = 1 "
            "ORDER BY ae.priority, e.priority, e.id",
            (int(account["id"]),),
        ).fetchall()


def write_routed_choice(conn, cl, chosen: set[int]) -> None:
    """Stores which of the account's subnets this configuration uses."""
    conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cl["id"],))
    for eid in chosen:
        conn.execute(
            "INSERT INTO client_exits (client_id, exit_id) VALUES (?, ?)",
            (cl["id"], eid),
        )


def config_access(c: dict, cl) -> tuple[str, list[str]]:
    """AllowedIPs and DNS for the configuration, depending on its class.

    The S1 tunnel address always goes through the tunnel as well, so a
    client with an active connection reaches the panel API at it.
    """
    networks: list[str] = []
    dns: list[str] = []
    for ex in config_routed_exits(cl):
        for cidr in (ex["routes"] or "").split(","):
            cidr = cidr.strip()
            if cidr and cidr not in networks:
                networks.append(cidr)
        for addr in (ex["dns"] or "").split(","):
            addr = addr.strip()
            if addr and addr not in dns:
                dns.append(addr)

    if config_has_internet(cl):
        return "0.0.0.0/0", [d.strip() for d in c["dns"].split(",") if d.strip()]
    if not networks:
        raise ValueError("configuration has neither internet nor subnets assigned")
    server = (c.get("address") or "").strip()
    if server and f"{server}/32" not in networks:
        networks.append(f"{server}/32")
    return ", ".join(networks), dns[:2]


PLAIN_AWG0_PARAMS = {
    "jc": "0", "jmin": "0", "jmax": "0",
    "s1": "0", "s2": "0", "s3": "0", "s4": "0",
    "h1": "1", "h2": "2", "h3": "3", "h4": "4",
    "contentpaddingaddition": "0",
    "randomtrailers": "off", "disablecookies": "off",
}


def awg0_obfuscated(params: dict) -> bool:
    """True when awg0 is not plain WireGuard and clients need the params too."""
    for key, value in (params or {}).items():
        default = PLAIN_AWG0_PARAMS.get(str(key).lower())
        if default is not None and str(value).strip().lower() != default:
            return True
    return False


def config_conf(c: dict, cl) -> str:
    allowed, dns = config_access(c, cl)
    # 25 s is the WireGuard recommendation behind NAT; an aggressive NAT or a
    # short UDP timeout on the path needs a smaller value, so an installation
    # can set its own (kaskad_client_keepalive).
    keepalive = int(c.get("client_keepalive", 25) or 25)
    lines = [
        "[Interface]",
        f"PrivateKey = {cl['private_key']}",
        f"Address = {cl['ip']}/32",
    ]
    if dns:
        lines.append(f"DNS = {', '.join(dns)}")
    lines.append(f"MTU = {c['mtu']}")
    # With obfuscation on awg0 a plain WireGuard client cannot connect any
    # more, and the app needs the parameters in its own config: they go into
    # [Interface] next to the keys. Plain installs keep the file readable by
    # stock WireGuard.
    if awg0_obfuscated(c.get("params") or {}):
        for key, value in c["params"].items():
            lines.append(f"{key} = {value}")
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {pubkey(server_key(c))}",
        f"PresharedKey = {cl['preshared_key']}",
        f"Endpoint = {c['endpoint']}:{c['port']}",
        f"AllowedIPs = {allowed}",
        f"PersistentKeepalive = {keepalive}",
    ]
    return "\n".join(lines) + "\n"


def mask_conf(text: str) -> str:
    """Hide PrivateKey/PresharedKey values in a config shown as a preview.

    Used for the exit's provider config. A client's own config is shown in
    full: the same reader can download the .conf, so masking only hid the
    text they came to copy.
    """
    out = []
    for line in text.splitlines():
        low = line.strip().lower()
        if low.startswith(("privatekey", "presharedkey")):
            key = line.split("=")[0].strip()
            out.append(f"{key} = ••••••••")
        else:
            out.append(line)
    return "\n".join(out)


def config_online(handshake, now: int) -> bool:
    """Online while the peer's last handshake is younger than ONLINE_WINDOW."""
    return bool(handshake) and now - handshake < ONLINE_WINDOW


def socks_endpoint() -> str:
    """Where the SOCKS5 proxy listens, as shown on the configuration pages."""
    socks = cfg().get("socks") or {}
    return f"{socks.get('host', '10.80.0.1')}:{int(socks.get('port', 1080))}"


def config_view(cl, live: dict, assigned=None, now: int | None = None) -> dict:
    st = live.get(cl["public_key"], {})
    if assigned is None:
        assigned = config_routed_exits(cl)
    handshake = st.get("handshake", 0)
    now = int(time.time()) if now is None else now
    return {
        "id": cl["id"],
        "account_id": cl["account_id"],
        "name": cl["name"],
        "device_id": (cl["device_id"] if "device_id" in cl.keys() else "") or "",
        "ip": cl["ip"],
        "enabled": bool(cl["enabled"]),
        "internet": config_has_internet(cl),
        "exits": [e["name"] for e in assigned],
        "gateway": tunnel_gateway(),
        "remote_ip": remote_ip(st.get("endpoint", "")),
        "handshake": handshake,
        "online": config_online(handshake, now),
        "socks": bool(cl["socks"]) if "socks" in cl.keys() else False,
        "rx": st.get("rx", 0),
        "tx": st.get("tx", 0),
    }


def fresh_routing_status(status: dict, now: int) -> bool:
    ts = status.get("ts")
    return isinstance(ts, (int, float)) and 0 <= now - ts <= 60


def routing_status(now: int | None = None) -> tuple[dict, bool]:
    """Failover status, emptied when it is too old to describe anything.

    The daemon writes it every ten seconds. A stale file outlives a crash, so
    every page must treat its exits as unknown rather than as healthy.
    """
    status = read_status()
    fresh = fresh_routing_status(status, int(time.time()) if now is None else now)
    return (status if fresh else {}), fresh


def selected_internet_iface(view: dict, status: dict, shared: bool = False) -> str:
    return ((status.get("active") if shared else (status.get("clients") or {}).get(view["ip"]))
            or "")


def exit_usage(configs, status: dict, shared: set[int]) -> Counter:
    """Count enabled configurations with a reported internet route."""
    return Counter(
        iface for cl in configs if cl["enabled"]
        if (iface := selected_internet_iface(cl, status, cl["id"] in shared))
    )


def shared_internet_configs(rows) -> set[int]:
    return {cl["id"] for cl in rows if not cl["account_id"] and cl["internet"]
            and not config_internet_exits(cl)}


def admin_config_route(cl, view, status, fresh, exits, shared=False):
    def link(iface):
        row = exits.get(iface)
        return {"id": row["id"], "name": row["name"]} if row else None

    if not view["enabled"]:
        note = "Disabled"
    elif not view["internet"]:
        note = "No internet access"
    elif not fresh:
        note = "No data"
    else:
        note = "No reported exit"
    current = (link(selected_internet_iface(cl, status, shared))
               if view["enabled"] and fresh else None)
    return {"current": current, "note": note, "pinned": link(cl["pinned_iface"])}


def configuration_diagnosis(view: dict, status: dict, now: int, shared: bool = False) -> dict:
    if not view["enabled"]:
        return {"state": "Disabled", "warning": ""}
    if not view["internet"] and not view["exits"]:
        return {"state": "No access assigned", "warning": ""}
    handshake = view["handshake"]
    if not handshake:
        return {"state": "No handshake recorded", "warning": ""}
    if not config_online(handshake, now):
        return {"state": "Last handshake", "warning": ""}
    warning = ""
    if view["internet"]:
        if not fresh_routing_status(status, now):
            warning = "Exit status unavailable"
        else:
            iface = selected_internet_iface(view, status, shared)
            if not (status.get("exits") or {}).get(iface, {}).get("alive"):
                warning = "No working internet exit"
    return {"state": "Online", "warning": warning}


def exit_view(e, status: dict, active, manual: str = "") -> dict:
    st = status.get("exits", {}).get(e["iface"], {})
    return {
        "id": e["id"],
        "name": e["name"],
        "iface": e["iface"],
        "priority": e["priority"],
        "enabled": bool(e["enabled"]),
        "mode": e["mode"],
        "routes": e["routes"],
        "dns": e["dns"],
        "comment": e["comment"],
        "country": e["country"],
        "nat": bool(e["nat"]) if "nat" in e.keys() else True,
        "endpoint": awgconf.endpoint(e["conf"]),
        "direction": e["direction"] if "direction" in e.keys() else "dial",
        "alive": st.get("alive"),
        "degraded": bool(st.get("degraded")),
        "last_ok": st.get("last_ok", 0),
        "rtt_ms": st.get("rtt_ms"),
        "rtt_ts": st.get("rtt_ts", 0),
        "targets": st.get("targets") or {},
        "active": e["iface"] == active,
        "pinned": bool(manual) and e["iface"] == manual,
    }


SYSTEM_SERVICES = {
    "awg0": ("Entry tunnel", "awg-quick@awg0"),
    "routing": ("Routing", "kaskad-routing"),
    "firewall": ("Firewall", "kaskad-firewall"),
    "failover": ("Exit failover", "kaskad-failover"),
}


def services() -> dict:
    return {key: unit_active(unit) for key, (_, unit) in SYSTEM_SERVICES.items()}


def service_state(state: str | None) -> dict:
    label, tone = {
        "active": ("Active", "success"),
        "failed": ("Failed", "danger"),
        "inactive": ("Inactive", "danger"),
        "activating": ("Starting", "warning"),
        "deactivating": ("Stopping", "warning"),
        "reloading": ("Reloading", "warning"),
    }.get(state, ("Unknown", "subtle"))
    return {"label": label, "tone": tone}


def render_page(request: Request, template: str, nav: str, **ctx):
    c = cfg()
    ctx.setdefault("hide_nav", False)
    ctx.setdefault("role", "admin")
    ctx.setdefault("version", c.get("version", "dev"))
    ctx.setdefault("commit", c.get("commit", ""))
    ctx.setdefault("online_window", ONLINE_WINDOW)
    ctx["nav"] = nav
    return templates.TemplateResponse(request, template, ctx)


# ---------------------------------------------------------------- auth

def login_context(error=None, email=""):
    c = cfg()
    return {
        "error": error,
        "email": email,
        "hide_nav": True,
        "version": c.get("version", "dev"),
        "commit": c.get("commit", ""),
    }


def login_response(request: Request, error=None, email="", status: int = 200):
    """The sign-in page, or its standalone anonymous form.

    The anonymous variant shares nothing with the panel template: its source
    must not mention the product, its stack or its features, so it has no
    inherited scripts, styles or navigation.
    """
    anonymous = setting("login_anonymous") == "1"
    template = "login_anon.html" if anonymous else "login.html"
    return templates.TemplateResponse(
        request, template, login_context(error, email), status_code=status
    )


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return login_response(request)


@app.post("/login")
def login(request: Request, email: str = Form(""), password: str = Form(...)):
    ip = request.client.host if request.client else "?"
    ip_key = rate_key(ip)
    email = normalize_email(email)

    def fail(message: str, status: int = 401):
        return login_response(request, message, email, status)

    if rate_limited(ip_key, email):
        return fail("too many attempts, wait 5 minutes", 429)

    token = ""
    location = ""
    role = ""
    uid = 0
    tv = 0
    if email == ADMIN_LOGIN:
        if verify_admin_password(password):
            location = "/"
            role = "admin"
    elif email:
        row = None
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM accounts WHERE email = ?", (email,)
            ).fetchone()
        ok = bool(
            row
            and check_password(password, row["password_hash"])
            and row["enabled"]
        )
        if not row:
            _burn_hash(password)
        if ok:
            uid = int(row["id"])
            tv = int(row["token_version"])
            with db() as conn:
                conn.execute(
                    "UPDATE accounts SET last_login = ? WHERE id = ?",
                    (_now_iso(), uid),
                )
            location = "/me"
            role = "user"

    if not role:
        delay = login_delay(email)
        if delay:
            # Slows down guessing against one address without locking it: a
            # correct password never sleeps, only wrong ones do.
            time.sleep(delay)
        note_failure(ip_key, email)
        # Read by fail2ban through journald; never log the password, and keep
        # control characters out of the line.
        safe_email = re.sub(r"[\x00-\x1f\x7f]", "", email)[:254] or "-"
        print(f"KASKAD_AUTH_FAIL ip={ip} email={safe_email}", flush=True)
        audit("login_failed", f"{ip} {safe_email}")
        return fail("wrong email or password")

    token = start_session(role, uid, tv)
    clear_failures(ip_key, email)
    prune_sessions()
    response = RedirectResponse(location, status_code=303)
    response.set_cookie(
        COOKIE, token, httponly=True, secure=True, samesite="strict", max_age=SESSION_TTL
    )
    audit("login", f"{role} {email} {ip}")
    return response


@app.post("/logout")
def logout(request: Request):
    revoke_session(request.cookies.get(COOKIE))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE)
    return response


@app.get("/ping")
def ping():
    """Tiny target for the browser to measure its round-trip to the panel."""
    return PlainTextResponse(
        "pong", headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    )


@app.get("/healthz")
def healthz():
    """Liveness for monitoring: database readable and failover reporting.

    Deliberately says nothing about the product or its version: this endpoint
    is public, and the signed-out page can be configured to stay anonymous.
    """
    try:
        with db() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception as exc:
        print(f"healthz: {exc}", flush=True)
        return JSONResponse({"ok": False, "error": "database"}, status_code=503)
    status = read_status()
    ts = int(status.get("ts") or 0)
    now = int(time.time())
    age = now - ts if ts else None
    fresh = fresh_routing_status(status, now)
    return JSONResponse(
        {"ok": fresh, "failover_age": age},
        status_code=200 if fresh else 503,
    )


# ---------------------------------------------------------------- overview

@app.get("/", response_class=HTMLResponse)
def overview(request: Request, err: str | None = None, ok: str | None = None):
    token = require_admin(request)
    c = cfg()
    live = iface_dump(c["iface"])["peers"]
    rows = config_rows()
    now = int(time.time())
    configs = [config_view(cl, live, now=now) for cl in rows]
    status, fresh = routing_status()
    active = run_dir("active-exit") if fresh else None
    manual = setting("manual_exit") or ""
    exits = [exit_view(e, status, active, manual) for e in exits_rows()]
    with db() as conn:
        events = conn.execute(
            "SELECT ts, action, detail FROM audit ORDER BY id DESC LIMIT 6"
        ).fetchall()
    online = sum(1 for cl in configs if cl["online"])
    rx = sum(cl["rx"] for cl in configs)
    tx = sum(cl["tx"] for cl in configs)
    health = overview_health(exits, fresh)
    return render_page(
        request, "overview.html", "overview",
        csrf=csrf(token), err=err, ok=ok,
        clients=configs, exits=exits, health=health, status_fresh=fresh,
        online=online, rx=rx, tx=tx,
        events=events,
    )


def overview_health(exits: list[dict], status_fresh: bool) -> dict:
    active = next((e for e in exits if e["active"] and e["enabled"]
                   and e["mode"] == "internet"), None)
    issues = []
    if not status_fresh:
        issues.append({"url": "/settings#services", "text": "Exit status unavailable → System"})
    elif not active or not active["alive"]:
        issues.append({"url": "/exits", "text": "No working global internet exit"})
    if status_fresh:
        for e in exits:
            if not e["enabled"]:
                continue
            if e["alive"] is False:
                problem = "is down"
            elif e["alive"] is None:
                problem = "has no status"
            elif e["degraded"]:
                problem = "is degraded"
            elif any(not ok for ok in e["targets"].values()):
                problem = "has a failed check"
            else:
                continue
            issue = {"url": f"/exits/{e['id']}", "text": f"{e['name']} {problem}"}
            issues.append(issue)
    states = services()
    for key, state in states.items():
        if state != "active":
            label, _ = SYSTEM_SERVICES[key]
            issues.append({"url": "/settings#services",
                           "text": f"{label}: {service_state(state)['label']}"})
    return {"active": {key: active[key] for key in ("id", "name", "iface")} if active else None,
            "issues": issues, "services": {key: service_state(state) for key, state in states.items()}}


# ---------------------------------------------------------------- exits

EXIT_DEFAULTS = {
    "name": "", "mode": "internet", "priority": "", "routes": "", "dns": "",
    "conf": "", "country": "", "comment": "", "nat": "on",
    "node_host": "", "node_port": "", "wan": "eth0",
}


@app.get("/exits", response_class=HTMLResponse)
def exits_page(request: Request, mode: str | None = None):
    token = require_admin(request)
    status, fresh = routing_status()
    active = run_dir("active-exit") if fresh else None
    manual = setting("manual_exit") or ""
    items = [exit_view(e, status, active, manual) for e in exits_rows()]
    rows = config_rows() if fresh else []
    usage = exit_usage(rows, status, shared_internet_configs(rows))
    mode = mode if mode in ("internet", "routes") else ""
    return render_page(
        request, "exits.html", "exits",
        csrf=csrf(token), exits=[e for e in items if not mode or e["mode"] == mode],
        mode=mode, routing_fresh=fresh, usage=usage,
        counts={
            "all": len(items),
            "internet": sum(1 for e in items if e["mode"] == "internet"),
            "routes": sum(1 for e in items if e["mode"] == "routes"),
        },
    )


@app.get("/exits/new", response_class=HTMLResponse)
def exit_new_page(request: Request, err: str | None = None, direction: str = "dial"):
    token = require_admin(request)
    return render_page(
        request, "exit_new.html", "exits",
        csrf=csrf(token), err=err, form=EXIT_DEFAULTS,
        direction="accept" if direction == "accept" else "dial",
        clients_net=cfg()["clients_net"],
    )


@app.get("/exits/{eid}", response_class=HTMLResponse)
def exit_page(request: Request, eid: int, err: str | None = None, ok: str | None = None):
    token = require_admin(request)
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
    if not row:
        raise HTTPException(status_code=404)
    status, fresh = routing_status()
    active = run_dir("active-exit") if fresh else None
    manual = setting("manual_exit") or ""
    view = exit_view(row, status, active, manual)
    view["status_fresh"] = fresh
    if view["direction"] == "accept" and view["enabled"]:
        result = run(["awg", "show", row["iface"], "latest-handshakes"])
        view["handshake"] = any(
            ts.isdecimal() and 0 <= time.time() - int(ts) < 180
            for line in result.stdout.splitlines()
            if (ts := line.rpartition("\t")[2])
        ) if result.returncode == 0 else None
    return render_page(
        request, "exit_detail.html", "exits",
        csrf=csrf(token), err=err, ok=ok,
        exit=view,
        conf=mask_conf(awgconf.render(row["conf"], cfg()["exit_mtu"],
                                      [x.strip() for x in (row["routes"] or "").split(",") if x.strip()] or None,
                                      direction=view["direction"])),
        clients_net=cfg()["clients_net"],
    )


def parse_routes(value: str) -> list[str]:
    nets = []
    for chunk in value.replace("\n", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        net = ipaddress.ip_network(chunk, strict=False)
        if net.prefixlen == 0:
            raise ValueError("0.0.0.0/0 is not needed here — use the internet mode")
        nets.append(str(net))
    return list(dict.fromkeys(nets))


DEFAULT_NODE_PORT = 51820


def accept_params() -> dict:
    """Random obfuscation values for a generated node, within awg's limits."""
    while True:
        sizes = [secrets.randbelow(113) + 8 for _ in range(4)]
        if sizes[0] + 56 != sizes[1] and len(set(sizes)) == 4:
            break
    headers = set()
    while len(headers) < 4:
        headers.add(secrets.randbelow(2047483001) + 100000000)
    headers = sorted(headers)
    params = {
        "Jc": secrets.randbelow(7) + 3,
        "Jmin": secrets.randbelow(41) + 20,
        "Jmax": secrets.randbelow(321) + 180,
    }
    params.update({f"S{i}": v for i, v in enumerate(sizes, 1)})
    params.update({f"H{i}": v for i, v in enumerate(headers, 1)})
    return params


def _conf_address(text: str) -> str:
    d = awgconf.parse_text(text)
    return d["iface"].get("Address", "").split(",")[0].strip().split("/")[0]


def accept_transit(conn) -> tuple[str, str, str]:
    """A free 10.9.N.0/24: S1 on .1, the node on .2."""
    used = {
        _conf_address(row["conf"])
        for row in conn.execute("SELECT conf FROM exits")
    }
    for n in range(1, 255):
        server = f"10.9.{n}.1/32"
        node = f"10.9.{n}.2/32"
        if server.split("/")[0] not in used and node.split("/")[0] not in used:
            return server, node, f"10.9.{n}.0/24"
    raise RuntimeError("no free transit subnet left")


def udp_port_free(port: int) -> bool:
    """True when nothing (including an AWG interface) holds this UDP port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", port))
    except OSError:
        return False
    finally:
        sock.close()
    return True


def accept_port(conn) -> int:
    used = set()
    for row in conn.execute("SELECT conf FROM exits"):
        data = awgconf.parse_text(row["conf"], keep_listenport=True)
        for key, value in data["extra"]:
            if key.lower() == "listenport" and value.strip().isdigit():
                used.add(int(value))
    for _ in range(200):
        port = secrets.randbelow(30000) + 30000
        if port not in used and udp_port_free(port):
            return port
    raise RuntimeError("no free UDP port left")


def param_lines(params: dict) -> list[str]:
    return [f"{key} = {value}" for key, value in params.items()]


def accept_server_conf(address: str, port: int, private: str,
                       node_public: str, params: dict) -> str:
    return "\n".join([
        "[Interface]",
        f"Address = {address}",
        f"ListenPort = {port}",
        f"PrivateKey = {private}",
        *param_lines(params),
        "",
        "[Peer]",
        f"PublicKey = {node_public}",
        "AllowedIPs = 0.0.0.0/0",
        "PersistentKeepalive = 25",
        "",
    ])


def accept_node_conf(address: str, private: str, server_public: str,
                     endpoint: str, params: dict, transit: str,
                     server_address: str, wan: str, mtu: int,
                     listen_port: int = DEFAULT_NODE_PORT,
                     psk: str = "") -> str:
    return "\n".join([
        "# Generated by kaskad-panel for the accepting exit.",
        "[Interface]",
        f"Address = {address}",
        f"PrivateKey = {private}",
        f"MTU = {mtu}",
        # Many NATs forward only a known UDP port; a random one never sees
        # the server's replies. The provider's forward must match this.
        f"ListenPort = {listen_port}",
        "# S1 forwards; the node must not send its own traffic here.",
        "Table = off",
        *param_lines(params),
        f"PostUp = ip route replace {server_address} dev %i",
        f"PostUp = iptables -t nat -A POSTROUTING -s {transit} -o {wan} -j MASQUERADE",
        f"PostUp = iptables -A FORWARD -i %i -o {wan} -j ACCEPT",
        f"PostUp = iptables -A FORWARD -i {wan} -o %i -m conntrack "
        "--ctstate ESTABLISHED,RELATED -j ACCEPT",
        f"PostDown = iptables -D FORWARD -i {wan} -o %i -m conntrack "
        "--ctstate ESTABLISHED,RELATED -j ACCEPT || true",
        f"PostDown = iptables -D FORWARD -i %i -o {wan} -j ACCEPT || true",
        f"PostDown = iptables -t nat -D POSTROUTING -s {transit} -o {wan} "
        "-j MASQUERADE || true",
        f"PostDown = ip route del {server_address} dev %i || true",
        "",
        "[Peer]",
        f"PublicKey = {server_public}",
        *([f"PresharedKey = {psk}"] if psk else []),
        "AllowedIPs = 0.0.0.0/0",
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
        "",
    ])


def exit_endpoint_error(text: str) -> str | None:
    for peer in awgconf.parse_text(text)["peers"]:
        endpoint = next(value for key, value in peer.items() if key.lower() == "endpoint")
        host, separator, port = endpoint.rpartition(":")
        if not (separator and re.fullmatch(r"[0-9]{1,5}", port)
                and 1 <= int(port) <= 65535):
            return f"Invalid endpoint: {endpoint}. Use a host and UDP port."
        address = host.removeprefix("[").removesuffix("]")
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,253}", host):
                return f"Invalid endpoint host: {host}."
        else:
            if (ip.version == 6 and host == f"[{address}]") or (
                ip.version == 4 and host == address
            ):
                continue
            return f"Invalid endpoint address: {host}. Put IPv6 addresses in brackets."
        try:
            if run(["getent", "ahosts", host], timeout=RESOLVE_TIMEOUT).returncode == 0:
                continue
        except (OSError, subprocess.TimeoutExpired):
            pass
        return f"Could not resolve {host}. Check the host name in Endpoint."
    return None


@app.post("/exits")
def create_exit(
    request: Request,
    name: str = Form(...),
    priority: str = Form(""),
    mode: str = Form("internet"),
    routes: str = Form(""),
    dns: str = Form(""),
    comment: str = Form(""),
    country: str = Form(""),
    nat: str = Form(""),
    direction: str = Form("dial"),
    node_host: str = Form(""),
    node_port: str = Form(""),
    wan: str = Form("eth0"),
    node_wg_port: str = Form("51820"),
    conf: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    name = name.strip()
    comment = comment.strip()
    country = country.strip()

    direction = direction.strip() or "dial"
    form = dict(name=name, priority=priority, mode=mode, routes=routes, dns=dns,
                comment=comment, country=country, nat=nat, conf=conf,
                node_host=node_host, node_port=node_port, wan=wan,
                node_wg_port=node_wg_port)

    def fail(msg: str):
        response = render_page(
            request, "exit_new.html", "exits", csrf=csrf(token), err=msg,
            form=form, direction="accept" if direction == "accept" else "dial",
        )
        response.status_code = 400
        return response

    if not NAME_RE.match(name):
        return fail("name: latin letters, digits, dot, dash; up to 32 characters")
    if len(comment) > 120:
        return fail("comment: up to 120 characters")
    if len(country) > 40:
        return fail("country: up to 40 characters")
    if direction not in ("dial", "accept"):
        return fail("unknown exit direction")
    try:
        prio = int(priority) if priority.strip() else (
            max([e["priority"] for e in exits_rows()] or [0]) + 10
        )
    except ValueError:
        return fail("priority must be a number")

    if direction == "accept":
        node_wg_port = node_wg_port.strip() or str(DEFAULT_NODE_PORT)
        if (not re.fullmatch(r"[0-9]{1,5}", node_wg_port)
                or not 1 <= int(node_wg_port) <= 65535):
            return fail("node UDP port must be between 1 and 65535")
        return create_accept_exit(name, prio, country, comment,
                                  node_host, node_port, wan,
                                  int(node_wg_port), token, fail)

    errors = awgconf.validate(conf, direction)
    if errors:
        return fail("; ".join(errors))
    if problem := exit_endpoint_error(conf):
        return fail(problem)

    c = cfg()
    if mode not in ("internet", "routes"):
        return fail("unknown exit mode")
    if mode == "routes" and not routes.strip():
        # The provider config names the networks this peer can reach; when
        # AllowedIPs is the default route, the Address network is the guess.
        routes = ", ".join(awgconf.guess_routes(conf))
    try:
        nets = parse_routes(routes) if mode == "routes" else []
    except ValueError as exc:
        return fail(str(exc))
    if mode == "routes" and not nets:
        return fail("an exit with subnets needs at least one CIDR")

    if mode == "routes":
        for ex in exits_rows():
            if ex["mode"] != "routes":
                continue
            for old in [x.strip() for x in (ex["routes"] or "").split(",") if x.strip()]:
                for new in nets:
                    if ipaddress.ip_network(old).overlaps(ipaddress.ip_network(new)):
                        return fail(f"subnet {new} overlaps {old} of exit \"{ex['name']}\"")

    def ident(text: str) -> tuple[str, str]:
        d = awgconf.parse_text(text)
        addr = d["iface"].get("Address", "").split(",")[0].strip().split("/")[0]
        key = ""
        for k, v in d["iface"].items():
            if k.lower() == "privatekey":
                key = v.strip()
        return addr, key

    new_addr, new_key = ident(conf)
    for ex in exits_rows():
        old_addr, old_key = ident(ex["conf"])
        if (new_addr and new_addr == old_addr) or (new_key and new_key == old_key):
            return fail(
                f"this config is already used by exit \"{ex['name']}\" (address {new_addr or '—'}). "
                "Providers issue a separate config per device"
            )

    with db() as conn:
        if conn.execute("SELECT 1 FROM exits WHERE name = ?", (name,)).fetchone():
            return fail("an exit with this name already exists")
        iface = free_iface(conn)
        cur = conn.execute(
            "INSERT INTO exits (name, iface, priority, enabled, conf, created_at, "
            "mode, routes, dns, comment, country, table_num, nat, direction) "
            "VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            (name, iface, prio, conf, datetime.now(timezone.utc).isoformat(timespec="seconds"),
             mode, ", ".join(nets), dns.strip(), comment, country,
             1 if mode == "internet" or nat else 0, direction),
        )
        eid = cur.lastrowid
        if mode == "routes":
            conn.execute(
                "UPDATE exits SET table_num = ? WHERE id = ?",
                (routing.claim_table(conn, "exit", eid), eid),
            )
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()

    error = apply_exit(c, row)
    apply_routing()
    audit("exit_added", f"{name} {iface} {mode}")
    if error:
        with db() as conn:
            conn.execute("DELETE FROM exits WHERE id = ?", (row["id"],))
            conn.execute("DELETE FROM account_exits WHERE exit_id = ?", (row["id"],))
            conn.execute("DELETE FROM client_exits WHERE exit_id = ?", (row["id"],))
            conn.execute("DELETE FROM client_internet_exits WHERE exit_id = ?", (row["id"],))
            routing.release_table(conn, "exit", row["id"])
        remove_exit(row)
        apply_routing()
        return fail(
            f"{name}: {error}. Nothing was saved; "
            f"check journalctl -u awg-quick@{iface}"
        )
    return RedirectResponse(f"/exits/{row['id']}?ok=exit+added", status_code=303)


@app.post("/exits/{eid}/name")
def rename_exit(
    request: Request,
    eid: int,
    name: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    name = name.strip()
    if not NAME_RE.match(name):
        return RedirectResponse(
            f"/exits/{eid}?err="
            + quote("name: latin letters, digits, dot, dash; up to 32 characters"),
            status_code=303,
        )
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        taken = conn.execute(
            "SELECT id FROM exits WHERE name = ? AND id != ?", (name, eid)
        ).fetchone()
        if taken:
            return RedirectResponse(
                f"/exits/{eid}?err="
                + quote("an exit with this name already exists"),
                status_code=303,
            )
        conn.execute("UPDATE exits SET name = ? WHERE id = ?", (name, eid))
    audit("exit_renamed", f"{row['name']} -> {name}")
    return RedirectResponse(f"/exits/{eid}?ok=name+updated", status_code=303)


def create_accept_exit(name: str, prio: int, country: str, comment: str,
                       node_host: str, node_port: str, wan: str,
                       node_wg_port: int, token, fail):
    """S1 listens; the panel generates both sides and shows the node config."""
    node_host = node_host.strip()
    node_port = node_port.strip()
    wan = (wan.strip() or "eth0")
    if node_host and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", node_host):
        return fail("Node SSH host: use letters, digits, dots, dashes or colons.")
    if node_port and (not re.fullmatch(r"[0-9]{1,5}", node_port)
                      or not 1 <= int(node_port) <= 65535):
        return fail("Node SSH port must be between 1 and 65535.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", wan):
        return fail("WAN interface: use letters, digits, dots, dashes or underscores.")
    c = cfg()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM exits WHERE name = ?", (name,)).fetchone():
            return fail("An exit with this name already exists.")
        try:
            server_address, node_address, transit = accept_transit(conn)
            port = accept_port(conn)
        except RuntimeError as exc:
            return fail(str(exc))
        params = accept_params()
        server_private = genkey()
        node_private = genkey()
        server_public = pubkey(server_private)
        node_public = pubkey(node_private)
        conf = accept_server_conf(server_address, port, server_private,
                                  node_public, params)
        errors = awgconf.validate(conf, "accept")
        if errors:
            return fail("; ".join(errors))
        iface = free_iface(conn)
        cur = conn.execute(
            "INSERT INTO exits (name, iface, priority, enabled, conf, created_at, "
            "mode, routes, dns, comment, country, table_num, nat, direction) "
            "VALUES (?, ?, ?, 1, ?, ?, 'internet', '', '', ?, ?, 0, 1, 'accept')",
            (name, iface, prio, conf,
             datetime.now(timezone.utc).isoformat(timespec="seconds"),
             comment, country),
        )
        eid = cur.lastrowid
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()

    error = apply_exit(c, row)
    apply_routing()
    audit("exit_added", f"{name} {iface} accept")
    if error:
        with db() as conn:
            conn.execute("DELETE FROM exits WHERE id = ?", (eid,))
            conn.execute("DELETE FROM account_exits WHERE exit_id = ?", (eid,))
            conn.execute("DELETE FROM client_exits WHERE exit_id = ?", (eid,))
            conn.execute("DELETE FROM client_internet_exits WHERE exit_id = ?", (eid,))
            routing.release_table(conn, "exit", eid)
        remove_exit(row)
        apply_routing()
        return fail(f"{name}: {error}. Nothing was saved; check the awg-quick@{iface} journal.")
    endpoint = f"{c.get('endpoint') or 'vpn.example.com'}:{port}"
    node_conf = accept_node_conf(
        node_address, node_private, server_public, endpoint, params, transit,
        server_address, wan,
        min(int(c.get("exit_mtu", 1340)), int(c.get("mtu", 1280))),
        listen_port=node_wg_port,
    )
    return node_config_response(row, token, node_conf, port, node_host, node_port)


def node_config_response(row, token, node_conf: str, port: int,
                         node_host: str = "", node_port: str = ""):
    name = row["name"]
    inventory = "\n".join([
        f"        {json.dumps(name)}:",
        f"          ansible_host: {json.dumps(node_host or '<node SSH address>')}",
        f"          ansible_port: {int(node_port) if node_port else 22}",
        "          ansible_user: root",
        "          kaskad_role: nat_exit",
        '          kaskad_nat_exit_conf_file: "{{ playbook_dir | dirname }}'
        f'/state/exit-nat/{name}.conf"',
        "",
    ])
    key = stash_secret(json.dumps({
        "conf": node_conf, "inventory": inventory, "port": port,
        "revision": hashlib.sha256(row["conf"].encode()).hexdigest(),
        "eid": row["id"], "session": csrf(token),
    }), ttl=900)
    return RedirectResponse(f"/exits/{row['id']}/node-config?key={key}", status_code=303)


def _node_config_payload(row, token, key: str | None):
    try:
        payload = json.loads(peek_secret(key))
    except ValueError:
        payload = {}
    if (payload.get("eid") == row["id"] and payload.get("session") == csrf(token)
            and payload.get("revision") == hashlib.sha256(row["conf"].encode()).hexdigest()):
        return payload, None
    return None, RedirectResponse(
        f"/exits/{row['id']}?err=" + quote("The node config is no longer available."),
        status_code=303,
    )


@app.get("/exits/{eid}/node-config", response_class=HTMLResponse)
def exit_node_config(request: Request, eid: int, key: str | None = None):
    token = require_admin(request)
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
    if not row or row["direction"] != "accept":
        raise HTTPException(status_code=404)
    payload, redirect = _node_config_payload(row, token, key)
    if redirect:
        return redirect
    return render_page(
        request, "exit_node_config.html", "exits",
        csrf=csrf(token), exit=row, key=key, node_conf=payload["conf"],
        inventory=payload["inventory"], port=payload["port"],
    )


@app.get("/exits/{eid}/node-config.conf")
def exit_node_config_file(request: Request, eid: int, key: str | None = None):
    token = require_admin(request)
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
    if not row or row["direction"] != "accept":
        raise HTTPException(status_code=404)
    payload, redirect = _node_config_payload(row, token, key)
    if redirect:
        return redirect
    return PlainTextResponse(
        payload["conf"],
        headers={
            "Content-Disposition": f'attachment; filename="{row["name"]}.conf"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/exits/{eid}/node-config/reissue")
def reissue_exit_node_config(request: Request, eid: int,
                             csrf_token: str = Form(...), wan: str = Form("eth0"),
                             node_wg_port: str = Form("51820")):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")

    def fail(message: str):
        return RedirectResponse(f"/exits/{eid}?err=" + quote(message), status_code=303)

    wan = wan.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", wan):
        return fail("Invalid node WAN interface.")
    node_wg_port = node_wg_port.strip() or str(DEFAULT_NODE_PORT)
    if (not re.fullmatch(r"[0-9]{1,5}", node_wg_port)
            or not 1 <= int(node_wg_port) <= 65535):
        return fail("Invalid node UDP port.")
    c = cfg()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row or row["direction"] != "accept":
            raise HTTPException(status_code=404)
        parsed = awgconf.parse_text(row["conf"], keep_listenport=True)
        interface = {key.lower(): value for key, value in parsed["iface"].items()}
        params = dict(parsed["extra"])
        port = next((params.pop(key) for key in list(params)
                     if key.lower() == "listenport"), "")
        server = interface.get("address", "")
        if (row["mode"] != "internet" or len(parsed["peers"]) != 1
                or not re.fullmatch(r"10\.9\.[0-9]{1,3}\.1/32", server)
                or awgconf.validate(row["conf"], "accept")):
            return fail("This exit does not use the standard single-node setup.")
        try:
            network = ipaddress.IPv4Interface(server).ip
        except ValueError:
            return fail("Invalid S1 transit address in the exit config.")
        transit = ipaddress.IPv4Network(f"{network}/24", strict=False)
        peer = {key.lower(): value for key, value in parsed["peers"][0].items()}
        allowed = {part.strip() for part in peer.get("allowedips", "").split(",")}
        if allowed != {"0.0.0.0/0"}:
            return fail("This exit does not use the standard single-node setup.")
        node_private = genkey()
        node_public = pubkey(node_private)
        node_conf = accept_node_conf(
            f"{network + 1}/32", node_private, pubkey(interface["privatekey"]),
            f"{c['endpoint']}:{port}", params, str(transit), server, wan,
            min(int(c.get("exit_mtu", 1340)), int(c.get("mtu", 1280))),
            listen_port=int(node_wg_port), psk=peer.get("presharedkey", ""),
        )
        conf, replaced = re.subn(
            r"(?im)^(\s*PublicKey[ \t]*=[ \t]*)[^\r\n]*",
            lambda match: match[1] + node_public, row["conf"],
        )
        if replaced != 1:
            return fail("Could not identify the node key in the exit config.")
        updated = dict(row, conf=conf)
        try:
            error = apply_exit(c, updated)
        except OSError:
            error = "Could not write or start the exit."
        if error:
            try:
                restored = not apply_exit(c, row)
            except OSError:
                restored = False
            return fail("Could not issue the new config. " + (
                "The old config was restored." if restored
                else "Could not restore the interface; check the exit service."
            ))
        conn.execute("UPDATE exits SET conf = ? WHERE id = ?", (conf, eid))
    audit("exit_node_reissued", row["name"])
    return node_config_response(updated, token, node_conf, int(port))


@app.post("/exits/{eid}/details")
def update_exit_details(
    request: Request,
    eid: int,
    comment: str = Form(""),
    country: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    comment = comment.strip()
    country = country.strip()
    problem = ""
    if len(comment) > 120:
        problem = "comment: up to 120 characters"
    elif len(country) > 40:
        problem = "country: up to 40 characters"
    if problem:
        return RedirectResponse(f"/exits/{eid}?err=" + quote(problem), status_code=303)
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        conn.execute(
            "UPDATE exits SET comment = ?, country = ? WHERE id = ?",
            (comment, country, eid),
        )
    audit("exit_details", f"{row['name']}: {country or '—'} / {comment or '—'}")
    return RedirectResponse(f"/exits/{eid}?ok=details+saved", status_code=303)


@app.post("/exits/{eid}/nat")
def update_exit_nat(
    request: Request,
    eid: int,
    nat: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        if row["mode"] != "routes":
            return RedirectResponse(
                f"/exits/{eid}?err={quote('internet exits always use NAT')}",
                status_code=303,
            )
        wanted = 1 if nat else 0
        changed = int(row["nat"]) != wanted
        conn.execute("UPDATE exits SET nat = ? WHERE id = ?", (wanted, eid))
    audit("exit_nat", f"{row['name']} nat={wanted}")
    apply_routing()
    if changed:
        # Existing flows keep the old mapping until their conntrack entry
        # expires; drop them only once the new rules are in place.
        res = run(["conntrack", "-D", "-s", cfg()["clients_net"]], timeout=5)
        if res.returncode != 0 and "0 flow entries" not in res.stderr.lower():
            print(f"conntrack: {res.stderr.strip()}", flush=True)
    return RedirectResponse(f"/exits/{eid}?ok=nat+updated", status_code=303)


@app.post("/exits/{eid}/toggle")
def toggle_exit(request: Request, eid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        conn.execute("UPDATE exits SET enabled = ? WHERE id = ?", (0 if row["enabled"] else 1, eid))
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
    apply_exit(cfg(), row)
    apply_routing()
    audit("exit_toggle", f"{row['name']} -> {row['enabled']}")
    return RedirectResponse(f"/exits/{eid}", status_code=303)


@app.post("/exits/{eid}/delete")
def delete_exit(request: Request, eid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        conn.execute("DELETE FROM exits WHERE id = ?", (eid,))
        conn.execute("DELETE FROM account_exits WHERE exit_id = ?", (eid,))
        conn.execute("DELETE FROM client_exits WHERE exit_id = ?", (eid,))
        conn.execute("DELETE FROM client_internet_exits WHERE exit_id = ?", (eid,))
        conn.execute("UPDATE clients SET pinned_iface = '' WHERE pinned_iface = ?",
                     (row["iface"],))
        routing.release_table(conn, "exit", eid)
    remove_exit(row)
    apply_routing()
    audit("exit_deleted", row["name"])
    return RedirectResponse("/exits?ok=exit+deleted", status_code=303)


@app.post("/exits/{eid}/activate")
def activate_exit(request: Request, eid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        row = conn.execute("SELECT * FROM exits WHERE id = ?", (eid,)).fetchone()
    if not row:
        raise HTTPException(status_code=404)
    set_setting("manual_exit", row["iface"])
    audit("exit_pinned", f"{row['name']} {row['iface']}")
    return RedirectResponse("/exits?ok=exit+pinned", status_code=303)


@app.post("/exits/auto")
def exit_auto(request: Request, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    set_setting("manual_exit", "")
    audit("exit_auto", "")
    return RedirectResponse("/exits?ok=automatic+selection", status_code=303)


# ---------------------------------------------------------------- configurations

def config_limit_error(account) -> str:
    """Empty string when the account may get another configuration."""
    n = len(account_configs(int(account["id"])))
    limit = max_configs_for(account)
    if n >= limit:
        return (
            f"this account already has {n} of {limit} allowed configurations"
        )
    return ""


def spawn_config(
    conn, account, name: str = "", device_id: str = "", uniquify: bool = False
) -> int:
    """Creates one configuration with server-generated keys in this transaction.

    The caller commits: the peer must exist in awg0.conf by the time the row
    is visible, so a failed apply rolls the configuration back.
    """
    c = cfg()
    rows = conn.execute("SELECT ip, name FROM clients").fetchall()
    taken_ips = {r["ip"] for r in rows}
    taken_names = {r["name"] for r in rows}
    device_id = device_id.strip()
    if device_id and not DEVICE_ID_RE.match(device_id):
        raise ValueError(
            "device_id: latin letters, digits, dash; 8 to 64 characters"
        )
    name = name.strip()
    if name:
        if not NAME_RE.match(name):
            raise ValueError(
                "name: latin letters, digits, dot, dash; up to 32 characters"
            )
        if name in taken_names:
            if not uniquify:
                raise ValueError("a configuration with this name already exists")
            # Two phones of one model would otherwise fight over the name the
            # app sends; the response carries the name that was actually used.
            base, n = name, 2
            while True:
                suffix = f"-{n}"
                candidate = base[: 32 - len(suffix)] + suffix
                if candidate not in taken_names:
                    break
                n += 1
            name = candidate
    else:
        local = re.sub(r"[^a-z0-9]+", "-", account["email"].split("@")[0].lower())
        local = local.strip("-") or "config"
        n = 1
        while f"{local}-{n}" in taken_names:
            n += 1
        name = f"{local}-{n}"
    ip = ip_free(c["net"], taken_ips)
    private = genkey()
    cur = conn.execute(
        "INSERT INTO clients (account_id, name, device_id, ip, public_key, "
        "private_key, preshared_key, enabled, created_at, internet, table_num) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 1, 0)",
        (account["id"], name, device_id or None, ip, pubkey(private), private,
         genpsk(), _now_iso()),
    )
    cid = cur.lastrowid
    conn.execute(
        "UPDATE clients SET table_num = ? WHERE id = ?",
        (routing.claim_table(conn, "client", cid), cid),
    )
    # A new configuration starts with the account's order at this moment.
    granted = [
        r["exit_id"] for r in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'internet' "
            "ORDER BY ae.priority, e.priority, e.id",
            (account["id"],),
        )
    ]
    for position, eid in enumerate(granted):
        conn.execute(
            "INSERT INTO client_internet_exits (client_id, exit_id, priority) "
            "VALUES (?, ?, ?)",
            (cid, eid, (position + 1) * 10),
        )
    # Subnets are picked per configuration; a new one starts with all of them.
    for row in conn.execute(
        "SELECT ae.exit_id FROM account_exits ae "
        "JOIN exits e ON e.id = ae.exit_id "
        "WHERE ae.account_id = ? AND e.mode = 'routes'",
        (account["id"],),
    ).fetchall():
        conn.execute(
            "INSERT INTO client_exits (client_id, exit_id) VALUES (?, ?)",
            (cid, row["exit_id"]),
        )
    apply_conf(c, conn)
    return cid


def reissue_keys(conn, cl) -> None:
    """New keys for one configuration; the old config stops working."""
    private = genkey()
    conn.execute(
        "UPDATE clients SET private_key = ?, public_key = ?, preshared_key = ? "
        "WHERE id = ?",
        (private, pubkey(private), genpsk(), cl["id"]),
    )
    apply_conf(cfg(), conn)


def move_in_order(order: list[int], exit_id: int, direction: str) -> list[int]:
    """Swaps one entry with its neighbour; a foreign exit is a 404."""
    if exit_id not in order:
        raise HTTPException(status_code=404)
    index = order.index(exit_id)
    target = index - 1 if direction == "up" else index + 1
    if 0 <= target < len(order):
        order[index], order[target] = order[target], order[index]
    return order


def write_config_order(conn, cid: int, order: list[int]) -> None:
    conn.execute(
        "DELETE FROM client_internet_exits WHERE client_id = ?", (cid,)
    )
    for position, eid in enumerate(order):
        conn.execute(
            "INSERT INTO client_internet_exits (client_id, exit_id, priority) "
            "VALUES (?, ?, ?)",
            (cid, eid, (position + 1) * 10),
        )


def reset_config_order(conn, cl) -> None:
    """Puts one configuration back on the account's order."""
    if not cl["account_id"]:
        return
    granted = [
        r["exit_id"] for r in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'internet' "
            "ORDER BY ae.priority, e.priority, e.id",
            (cl["account_id"],),
        )
    ]
    write_config_order(conn, cl["id"], granted)


@app.get("/configs", response_class=HTMLResponse)
def configs_page(request: Request, q: str | None = None, state: str = ""):
    token = require_admin(request)
    live = iface_dump(cfg()["iface"])["peers"]
    with db() as conn:
        accounts = {
            r["id"]: r
            for r in conn.execute("SELECT id, email, enabled FROM accounts")
        }
    rows = config_rows()
    now = int(time.time())
    items = [config_view(cl, live, now=now) for cl in rows]
    for c in items:
        account = accounts.get(c["account_id"])
        c["account_email"] = account["email"] if account else ""
        c["account_enabled"] = bool(account["enabled"]) if account else False
    if q:
        needle = q.strip().lower()
        items = [
            c for c in items
            if needle in c["name"].lower()
            or needle in c["ip"]
            or needle in c["account_email"].lower()
        ]
    filters = {"": "All", "recent": "Recent handshake", "disabled": "Disabled",
               "unassigned": "Unassigned"}
    if state not in filters:
        state = ""
    if state == "recent":
        items = [c for c in items
                 if c["enabled"] and config_online(c["handshake"], now)]
    elif state == "disabled":
        items = [c for c in items if not c["enabled"]]
    elif state == "unassigned":
        items = [c for c in items if not c["account_email"]]
    status, fresh = routing_status()
    known = {e["iface"]: e for e in exits_rows()}
    by_id = {cl["id"]: cl for cl in rows}
    shared = shared_internet_configs(rows) if fresh else set()
    for item in items:
        item["admin_route"] = admin_config_route(
            by_id[item["id"]], item, status, fresh, known, item["id"] in shared
        )
    return render_page(
        request, "configs.html", "configs",
        csrf=csrf(token), configs=items, q=q or "", state=state, filters=filters,
        routing_fresh=fresh,
    )


@app.get("/configs/new", response_class=HTMLResponse)
def config_new_page(request: Request, err: str | None = None):
    token = require_admin(request)
    with db() as conn:
        rows = account_rows(conn)
        counts = {
            r["account_id"]: r["n"] for r in conn.execute(
                "SELECT account_id, count(*) AS n FROM clients "
                "WHERE account_id IS NOT NULL GROUP BY account_id"
            )
        }
    accounts = [
        {
            "id": a["id"],
            "email": a["email"],
            "limit": max_configs_for(a),
            "n": counts.get(a["id"], 0),
        }
        for a in rows
    ]
    return render_page(
        request, "config_new.html", "configs",
        csrf=csrf(token), err=err, accounts=accounts,
    )


@app.post("/configs")
def create_config(
    request: Request,
    account_id: int = Form(...),
    name: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(account_id)
    if not account:
        raise HTTPException(status_code=404)
    problem = config_limit_error(account)
    if problem:
        return RedirectResponse("/configs/new?err=" + quote(problem), status_code=303)
    try:
        with db() as conn:
            cid = spawn_config(conn, account, name)
    except (RuntimeError, ValueError) as exc:
        message = (
            apply_error_message(exc, "nothing was saved")
            if isinstance(exc, RuntimeError) else str(exc)
        )
        return RedirectResponse("/configs/new?err=" + quote(message), status_code=303)
    audit("config_added", f"{account['email']} {name or cid}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=configuration+created", status_code=303)


@app.post("/configs/{cid}/name")
def config_rename(
    request: Request, cid: int, name: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    name = name.strip()
    if not NAME_RE.match(name):
        problem = "name: latin letters, digits, dot, dash; up to 32 characters"
        return RedirectResponse(f"/configs/{cid}?err=" + quote(problem), status_code=303)
    with db() as conn:
        taken = conn.execute(
            "SELECT id FROM clients WHERE name = ? AND id != ?", (name, cid)
        ).fetchone()
        if taken:
            problem = "a configuration with this name already exists"
            return RedirectResponse(
                f"/configs/{cid}?err=" + quote(problem), status_code=303
            )
        conn.execute("UPDATE clients SET name = ? WHERE id = ?", (name, cid))
    audit("config_renamed", f"{cl['name']} -> {name}")
    return RedirectResponse(f"/configs/{cid}?ok=name+updated", status_code=303)


@app.get("/configs/{cid}", response_class=HTMLResponse)
def config_page(
    request: Request,
    cid: int,
    period: str = Query("24h", alias="range"),
    err: str | None = None,
    ok: str | None = None,
):
    token = require_admin(request)
    c = cfg()
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    account = account_row(int(cl["account_id"])) if cl["account_id"] else None
    live = iface_dump(c["iface"])["peers"]
    view = config_view(cl, live)
    status, routing_fresh = routing_status()
    states = status.get("exits") or {}
    known = exits_rows()
    internet_exits = config_internet_exits(cl)
    shared = not cl["account_id"] and bool(cl["internet"]) and not internet_exits
    route = admin_config_route(
        cl, view, status, routing_fresh, {e["iface"]: e for e in known}, shared
    )
    latency = {
        e["iface"]: (states.get(e["iface"], {}).get("rtt_ms") if routing_fresh else None)
        for e in known
    }
    try:
        conf = config_conf(c, cl)
    except ValueError:
        conf = None
    accounts = []
    if not account:
        accounts = account_rows()
    chosen_routed = {e["id"] for e in config_routed_exits(cl)}
    allowed_routed = config_routed_choices(account) if account else []
    routed_choices = [
        {"id": r["id"], "name": r["comment"] or r["name"], "routes": r["routes"],
         "iface": r["iface"], "enabled": bool(r["enabled"]), "priority": r["priority"],
         "chosen": r["id"] in chosen_routed}
        for r in allowed_routed
    ]
    # Chosen subnets stay on top, like the exits on the account page.
    routed_choices.sort(
        key=lambda row: (not row["chosen"], not row["enabled"], row["priority"], row["id"])
    )
    return render_page(
        request, "config_detail.html", "configs",
        csrf=csrf(token), err=err, ok=ok, config=view, **traffic_context(cid, period),
        account=account, routed=config_routed_exits(cl),
        has_app=ANDROID_APK.exists(), has_windows=WINDOWS_MSI.exists(),
        diagnosis=configuration_diagnosis(view, status, int(time.time()), shared),
        internet_exits=internet_exits, route=route,
        pinned_iface=cl["pinned_iface"] or "",
        current_iface=(selected_internet_iface(cl, status, shared)
                       if routing_fresh else ""),
        traffic_ip=cl["ip"], traffic_rx=view["rx"], traffic_tx=view["tx"],
        exit_states={e["iface"]: exit_view(e, status, None)
                     for e in internet_exits + allowed_routed},
        latency=latency,
        conf=conf, routing_fresh=routing_fresh,
        accounts=accounts,
        routed_choices=routed_choices,
        socks_endpoint=socks_endpoint(),
    )


@app.post("/configs/{cid}/routed")
def config_routed_update(
    request: Request, cid: int, exits: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    """Which of the account's subnets this configuration uses."""
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    if not cl["account_id"]:
        return RedirectResponse(
            f"/configs/{cid}?err={quote('a configuration without an account cannot pick subnets')}",
            status_code=303,
        )
    with db() as conn:
        allowed = set(routed_grants(conn, int(cl["account_id"])))
        wanted = {int(e) for e in exits} & allowed
        write_routed_choice(conn, cl, wanted)
    audit("config_routed", f"{cl['name']} {sorted(wanted)}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=subnets+updated", status_code=303)


@app.post("/configs/{cid}/toggle")
def toggle_config(request: Request, cid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    try:
        with db() as conn:
            row = conn.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
            if not row:
                raise HTTPException(status_code=404)
            conn.execute(
                "UPDATE clients SET enabled = ? WHERE id = ?",
                (0 if row["enabled"] else 1, cid),
            )
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/configs/{cid}?err={quote(apply_error_message(exc, 'nothing changed'))}",
            status_code=303,
        )
    audit("config_toggle", f"{row['name']} -> {0 if row['enabled'] else 1}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}", status_code=303)


def _apply_routing_checked() -> list[str]:
    """Routing errors for an action that must not claim success silently."""
    try:
        return routing.apply().get("errors", [])
    except Exception as exc:  # the apply is foreign code and can fail
        return [str(exc)]


@app.post("/configs/{cid}/socks")
def toggle_config_socks(request: Request, cid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404)
        conn.execute("UPDATE clients SET socks = ? WHERE id = ?",
                     (0 if row["socks"] else 1, cid))
    audit("config_socks", f"{row['name']} -> {0 if row['socks'] else 1}")
    errors = _apply_routing_checked()
    if errors:
        return RedirectResponse(
            f"/configs/{cid}?err=" + quote("routing: " + "; ".join(errors)),
            status_code=303,
        )
    return RedirectResponse(f"/configs/{cid}", status_code=303)


@app.post("/configs/{cid}/account")
def assign_config(
    request: Request, cid: int, account_id: int = Form(...),
    csrf_token: str = Form(...),
):
    """Attaches a configuration created before accounts existed to an account.

    The keys and the address stay, so the device keeps its tunnel. Only the
    source of the grants changes: the account's exits and their order replace
    the legacy per-client rows. If the access class differs (for example the
    account has subnets only), the generated `.conf` changes AllowedIPs and
    DNS, so the device needs the file again.
    """
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    if cl["account_id"]:
        return RedirectResponse(
            f"/configs/{cid}?err={quote('this configuration already belongs to an account')}",
            status_code=303,
        )
    account = account_row(account_id)
    if not account:
        raise HTTPException(status_code=404)
    problem = config_limit_error(account)
    if problem:
        return RedirectResponse(
            f"/configs/{cid}?err={quote(problem)}", status_code=303
        )
    with db() as conn:
        conn.execute(
            "UPDATE clients SET account_id = ? WHERE id = ?", (account["id"], cid)
        )
        order = [
            r["exit_id"] for r in conn.execute(
                "SELECT ae.exit_id FROM account_exits ae "
                "JOIN exits e ON e.id = ae.exit_id "
                "WHERE ae.account_id = ? AND e.mode = 'internet' "
                "ORDER BY ae.priority, e.priority, e.id",
                (account["id"],),
            )
        ]
        write_config_order(conn, cid, order)
        # The legacy routed rows are replaced by the account's grants.
        conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cid,))
        for row in conn.execute(
            "SELECT ae.exit_id FROM account_exits ae "
            "JOIN exits e ON e.id = ae.exit_id "
            "WHERE ae.account_id = ? AND e.mode = 'routes'",
            (account["id"],),
        ).fetchall():
            conn.execute(
                "INSERT INTO client_exits (client_id, exit_id) VALUES (?, ?)",
                (cid, row["exit_id"]),
            )
    apply_routing()
    audit("config_assigned", f"{cl['name']} -> {account['email']}")
    return RedirectResponse(
        f"/configs/{cid}?ok={quote('assigned to ' + account['email'])}", status_code=303
    )


@app.post("/configs/{cid}/delete")
def delete_config(request: Request, cid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    try:
        with db() as conn:
            row = conn.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
            if not row:
                raise HTTPException(status_code=404)
            routing.release_table(conn, "client", cid)
            conn.execute("DELETE FROM clients WHERE id = ?", (cid,))
            conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cid,))
            conn.execute("DELETE FROM client_internet_exits WHERE client_id = ?", (cid,))
            drop_traffic(conn, cid)
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/configs/{cid}?err={quote(apply_error_message(exc, 'nothing was deleted'))}",
            status_code=303,
        )
    audit("config_deleted", row["name"])
    apply_routing()
    return RedirectResponse("/configs?ok=configuration+deleted", status_code=303)


@app.post("/configs/{cid}/reissue")
def reissue_config(request: Request, cid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    try:
        with db() as conn:
            reissue_keys(conn, cl)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/configs/{cid}?err={quote(apply_error_message(exc, 'the key was not changed'))}",
            status_code=303,
        )
    audit("config_key_reissued", cl["name"])
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=key+reissued", status_code=303)


@app.post("/configs/{cid}/order")
def config_order_move(
    request: Request,
    cid: int,
    exit_id: int = Form(...),
    direction: str = Form(...),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    if direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="direction")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    order = [e["id"] for e in config_internet_exits(cl)]
    with db() as conn:
        write_config_order(conn, cid, move_in_order(order, exit_id, direction))
    audit("config_exit_order", f"{cl['name']} {' '.join(str(e) for e in order)}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=exit+order+updated", status_code=303)


@app.post("/configs/{cid}/order/set")
def config_order_set(
    request: Request,
    cid: int,
    order: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    """Replace this configuration's internet exit order with the given one."""
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    allowed = [e["id"] for e in config_internet_exits(cl)]
    if len(order) != len(allowed) or set(order) != set(allowed):
        raise HTTPException(
            status_code=400,
            detail="order must list every exit of this configuration once",
        )
    with db() as conn:
        write_config_order(conn, cid, order)
    audit("config_exit_order", f"{cl['name']} {' '.join(str(e) for e in order)}")
    apply_routing()
    if request.headers.get("x-requested-with") == "fetch":
        return JSONResponse({"ok": True})
    return RedirectResponse(f"/configs/{cid}?ok=exit+order+updated", status_code=303)


@app.post("/configs/{cid}/apply")
def config_apply(
    request: Request,
    cid: int,
    order: list[int] = Form([]),
    exit_id: int = Form(0),
    csrf_token: str = Form(...),
):
    """Save the exit order and the pin from one button.

    The order must name every exit of this configuration once; the pin is
    either one of those exits or 0 for automatic. Both are written in one
    transaction so the page never shows a half-applied state.
    """
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    granted = config_internet_exits(cl)
    allowed = [e["id"] for e in granted]
    if len(order) != len(allowed) or set(order) != set(allowed):
        raise HTTPException(
            status_code=400,
            detail="order must list every exit of this configuration once",
        )
    chosen = None
    if exit_id:
        chosen = next((e for e in granted if e["id"] == exit_id), None)
        if not chosen:
            raise HTTPException(status_code=400, detail="exit is not available here")
    with db() as conn:
        write_config_order(conn, cid, order)
        conn.execute(
            "UPDATE clients SET pinned_iface = ? WHERE id = ?",
            (chosen["iface"] if chosen else "", cid),
        )
    audit("config_exit_order", f"{cl['name']} {' '.join(str(e) for e in order)}")
    previous = cl["pinned_iface"] or ""
    current = chosen["iface"] if chosen else ""
    if previous != current:
        if current:
            audit("config_exit_pin", f"{cl['name']} {current}")
        else:
            audit("config_exit_pin_cleared", cl["name"])
    apply_routing()
    return RedirectResponse(
        f"/configs/{cid}?ok=exit+order+and+pin+applied", status_code=303
    )


@app.post("/configs/{cid}/pin")
def config_pin(
    request: Request,
    cid: int,
    exit_id: int = Form(0),
    csrf_token: str = Form(...),
):
    """Pin this configuration to one of its exits, or back to automatic.

    The pin overrides the order only while that exit is alive; a dead tunnel
    still falls back to the order, so a pin cannot cut the configuration off.
    """
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    if exit_id == 0:
        with db() as conn:
            conn.execute("UPDATE clients SET pinned_iface = '' WHERE id = ?", (cid,))
        audit("config_exit_pin_cleared", cl["name"])
        apply_routing()
        return RedirectResponse(
            f"/configs/{cid}?ok=back+to+automatic", status_code=303
        )
    chosen = next(
        (e for e in config_internet_exits(cl) if e["id"] == exit_id), None
    )
    if not chosen:
        raise HTTPException(status_code=400, detail="exit is not available here")
    with db() as conn:
        conn.execute(
            "UPDATE clients SET pinned_iface = ? WHERE id = ?",
            (chosen["iface"], cid),
        )
    audit("config_exit_pin", f"{cl['name']} {chosen['iface']}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=exit+pinned", status_code=303)


@app.post("/configs/{cid}/order/reset")
def config_order_reset(request: Request, cid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    with db() as conn:
        reset_config_order(conn, cl)
    audit("config_exit_order_reset", cl["name"])
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=order+reset+to+account", status_code=303)


def conf_response(cl, download: bool = True) -> Response:
    """The client config as a download, or as text for the mobile API.

    A browser download must not be text/plain: Android Chrome then ignores the
    .conf extension and saves the file as .txt. The API keeps text/plain, so
    the app reads the body exactly as before.
    """
    try:
        body = config_conf(cfg(), cl)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not download:
        return PlainTextResponse(body)
    return Response(
        body,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{cl["name"]}.conf"'},
    )


def qr_response(cl) -> Response:
    try:
        body = config_conf(cfg(), cl)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
        fh.write(body)
        tmp = fh.name
    os.chmod(tmp, 0o600)
    try:
        res = subprocess.run(
            ["qrencode", "-t", "PNG", "-s", "6", "-o", "-", "-r", tmp],
            capture_output=True,
        )
    finally:
        os.unlink(tmp)
    if res.returncode != 0:
        raise HTTPException(status_code=500, detail="qrencode")
    return Response(res.stdout, media_type="image/png")


@app.get("/configs/{cid}/conf")
def download_conf(request: Request, cid: int):
    require_admin(request)
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    return conf_response(cl)


@app.get("/configs/{cid}/qr.png")
def qr(request: Request, cid: int):
    require_admin(request)
    cl = config_row(cid)
    if not cl:
        raise HTTPException(status_code=404)
    return qr_response(cl)


# ---------------------------------------------------------------- accounts

@app.get("/accounts", response_class=HTMLResponse)
def accounts_page(request: Request, q: str | None = None):
    token = require_admin(request)
    with db() as conn:
        rows = account_rows(conn)
        counts = {
            r["account_id"]: r["n"] for r in conn.execute(
                "SELECT account_id, count(*) AS n FROM clients "
                "WHERE account_id IS NOT NULL GROUP BY account_id"
            )
        }
    items = [
        {
            "id": a["id"],
            "email": a["email"],
            "enabled": bool(a["enabled"]),
            "limit": max_configs_for(a),
            "max_configs": a["max_configs"],
            "configs_n": counts.get(a["id"], 0),
            "internet": bool(account_exits(int(a["id"]), "internet")),
            "exits": [e["name"] for e in account_exits(int(a["id"]))],
            "last_login": a["last_login"],
        }
        for a in rows
    ]
    if q:
        needle = q.strip().lower()
        items = [a for a in items if needle in a["email"].lower()]
    return render_page(
        request, "accounts.html", "accounts",
        csrf=csrf(token), accounts=items, q=q or "",
    )


@app.get("/accounts/new", response_class=HTMLResponse)
def account_new_page(request: Request, err: str | None = None):
    token = require_admin(request)
    return render_page(
        request, "account_new.html", "accounts",
        csrf=csrf(token), err=err, default_limit=setting("default_max_configs"),
    )


@app.post("/accounts")
def create_account(
    request: Request,
    email: str = Form(...),
    password: str = Form(""),
    max_configs: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")

    def fail(msg: str):
        return RedirectResponse("/accounts/new?err=" + quote(msg), status_code=303)

    email = normalize_email(email)
    problem = email_error(email)
    if problem:
        return fail(problem)
    password = password or secrets.token_urlsafe(12)
    problem = password_error(password)
    if problem:
        return fail(problem)
    limit = None
    if max_configs.strip():
        try:
            limit = int(max_configs)
        except ValueError:
            return fail("configurations limit must be a number")
        if limit < 1:
            return fail("configurations limit must be at least 1")
    try:
        with db() as conn:
            cur = conn.execute(
                "INSERT INTO accounts (email, password_hash, enabled, "
                "token_version, max_configs, created_at) "
                "VALUES (?, ?, 1, 1, ?, ?)",
                (email, hash_password(password), limit, _now_iso()),
            )
            aid = cur.lastrowid
    except sqlite3.IntegrityError:
        return fail("email is already used by another account")
    audit("account_created", email)
    return RedirectResponse(
        f"/accounts/{aid}?ok=account+created&newpw={quote(stash_secret(password))}",
        status_code=303,
    )


@app.get("/accounts/{aid}", response_class=HTMLResponse)
def account_page(
    request: Request,
    aid: int,
    err: str | None = None,
    ok: str | None = None,
    newpw: str | None = None,
):
    token = require_admin(request)
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    live = iface_dump(cfg()["iface"])["peers"]
    rows = account_configs(aid)
    configs = [config_view(cl, live) for cl in rows]
    exits = exits_rows()
    status, fresh = routing_status()
    known = {e["iface"]: e for e in exits}
    for cl, view in zip(rows, configs):
        view["admin_route"] = admin_config_route(cl, view, status, fresh, known)
    granted = {e["id"] for e in account_exits(aid)}
    order = account_exits(aid, "internet")
    position = {row["id"]: index for index, row in enumerate(order)}

    def internet_order(row):
        # Exits with access come first in the account order the grip edits;
        # the unchecked ones fall to the bottom of their own table.
        checked = row["id"] in granted
        return (not checked,
                position.get(row["id"], len(position) + row["priority"]),
                row["priority"], row["id"])

    def subnet_order(row):
        checked = row["id"] in granted
        return (not checked, not row["enabled"], row["priority"], row["id"])

    routed = sorted((e for e in exits if e["mode"] == "routes"), key=subnet_order)
    internet = sorted((e for e in exits if e["mode"] == "internet"), key=internet_order)
    return render_page(
        request, "account_detail.html", "accounts",
        csrf=csrf(token), err=err, ok=ok, account=account,
        configs=configs, routed=routed, granted=granted,
        checks=account_check_rows(aid),
        internet_exits=internet,
        order=order, routing_fresh=fresh,
        exit_states={e["iface"]: exit_view(e, status, None)
                     for e in internet + routed},
        limit=max_configs_for(account),
        default_limit=setting("default_max_configs"),
        newpw=pop_secret(newpw),
    )


@app.post("/accounts/{aid}/exits")
def account_exits_update(
    request: Request,
    aid: int,
    exits: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    with db() as conn:
        allowed = {
            r["id"] for r in conn.execute(
                "SELECT id FROM exits WHERE enabled = 1"
            )
        }
        wanted = {int(e) for e in exits if int(e) in allowed}
        current = {
            r["exit_id"]: r["priority"] for r in conn.execute(
                "SELECT exit_id, priority FROM account_exits WHERE account_id = ?",
                (aid,),
            )
        }
        for exit_id in list(current):
            if exit_id not in wanted:
                conn.execute(
                    "DELETE FROM account_exits WHERE account_id = ? AND exit_id = ?",
                    (aid, exit_id),
                )
        next_priority = max(current.values(), default=0) + 10
        for row in conn.execute(
            "SELECT id FROM exits WHERE enabled = 1 ORDER BY priority, id"
        ).fetchall():
            eid = row["id"]
            if eid in wanted and eid not in current:
                conn.execute(
                    "INSERT INTO account_exits (account_id, exit_id, priority) "
                    "VALUES (?, ?, ?)",
                    (aid, eid, next_priority),
                )
                next_priority += 10
        # Granted exits appear on every configuration; revoked ones go away.
        sync_account_configs(conn, aid)
        # A pin to an exit that is no longer granted must not linger.
        for row in conn.execute(
            "SELECT id, pinned_iface FROM clients WHERE account_id = ?", (aid,)
        ).fetchall():
            if not row["pinned_iface"]:
                continue
            have = {
                r[0] for r in conn.execute(
                    "SELECT e.iface FROM client_internet_exits ce "
                    "JOIN exits e ON e.id = ce.exit_id WHERE ce.client_id = ?",
                    (row["id"],),
                )
            }
            if row["pinned_iface"] not in have:
                conn.execute(
                    "UPDATE clients SET pinned_iface = '' WHERE id = ?", (row["id"],)
                )
    audit("account_exits", f"{account['email']} exits={sorted(wanted)}")
    apply_routing()
    return RedirectResponse(f"/accounts/{aid}?ok=access+updated", status_code=303)


@app.post("/accounts/{aid}/order/set")
def account_order_set(
    request: Request,
    aid: int,
    order: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    """Replace the account's internet exit order with the given one.

    The list must name every granted internet exit exactly once: a partial
    list would silently drop or duplicate positions, and the browser sends
    the full order after a drag or a keyboard move.
    """
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    with db() as conn:
        granted = [
            r["exit_id"] for r in conn.execute(
                "SELECT ae.exit_id FROM account_exits ae "
                "JOIN exits e ON e.id = ae.exit_id "
                "WHERE ae.account_id = ? AND e.mode = 'internet' "
                "ORDER BY ae.priority, e.priority, e.id",
                (aid,),
            )
        ]
        if len(order) != len(granted) or set(order) != set(granted):
            raise HTTPException(
                status_code=400,
                detail="order must list every granted internet exit once",
            )
        for position, exit_id in enumerate(order):
            conn.execute(
                "UPDATE account_exits SET priority = ? "
                "WHERE account_id = ? AND exit_id = ?",
                ((position + 1) * 10, aid, exit_id),
            )
    audit("account_exit_order", f"{account['email']} {' '.join(str(e) for e in order)}")
    if request.headers.get("x-requested-with") == "fetch":
        return JSONResponse({"ok": True})
    return RedirectResponse(f"/accounts/{aid}?ok=order+updated", status_code=303)


@app.post("/accounts/{aid}/order")
def account_order_move(
    request: Request,
    aid: int,
    exit_id: int = Form(...),
    direction: str = Form(...),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    if direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="direction")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    with db() as conn:
        # Only the internet exits have a user-visible order; routed exits keep
        # their own priority and are never swapped with them.
        order = [
            r["exit_id"] for r in conn.execute(
                "SELECT ae.exit_id FROM account_exits ae "
                "JOIN exits e ON e.id = ae.exit_id "
                "WHERE ae.account_id = ? AND e.mode = 'internet' "
                "ORDER BY ae.priority, e.priority, e.id",
                (aid,),
            )
        ]
        order = move_in_order(order, exit_id, direction)
        for position, eid in enumerate(order):
            conn.execute(
                "UPDATE account_exits SET priority = ? "
                "WHERE account_id = ? AND exit_id = ?",
                ((position + 1) * 10, aid, eid),
            )
    audit("account_exit_order", f"{account['email']} {' '.join(str(e) for e in order)}")
    return RedirectResponse(f"/accounts/{aid}?ok=order+updated", status_code=303)


@app.post("/accounts/{aid}/order/apply")
def account_order_apply(request: Request, aid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    with db() as conn:
        sync_account_configs(conn, aid, reset_order=True)
    audit("account_exit_order_applied", account["email"])
    apply_routing()
    return RedirectResponse(
        f"/accounts/{aid}?ok=order+applied+to+all+configurations", status_code=303
    )


@app.post("/accounts/{aid}/max-configs")
def account_max_configs(
    request: Request,
    aid: int,
    max_configs: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    value = None
    if max_configs.strip():
        try:
            value = int(max_configs)
        except ValueError:
            return RedirectResponse(
                f"/accounts/{aid}?err=" + quote("limit must be a number"),
                status_code=303,
            )
        if value < 1:
            return RedirectResponse(
                f"/accounts/{aid}?err=" + quote("limit must be at least 1"),
                status_code=303,
            )
        have = len(account_configs(aid))
        if value < have:
            return RedirectResponse(
                f"/accounts/{aid}?err="
                + quote(f"the account already has {have} configurations"),
                status_code=303,
            )
    with db() as conn:
        conn.execute(
            "UPDATE accounts SET max_configs = ? WHERE id = ?", (value, aid)
        )
    audit(
        "account_max_configs",
        f"{account['email']} {'default' if value is None else value}",
    )
    return RedirectResponse(f"/accounts/{aid}?ok=limit+updated", status_code=303)


@app.post("/accounts/{aid}/configs")
def account_create_config(
    request: Request,
    aid: int,
    name: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    problem = config_limit_error(account)
    if problem:
        return RedirectResponse(f"/accounts/{aid}?err=" + quote(problem), status_code=303)
    try:
        with db() as conn:
            cid = spawn_config(conn, account, name)
    except (RuntimeError, ValueError) as exc:
        message = (
            apply_error_message(exc, "nothing was saved")
            if isinstance(exc, RuntimeError) else str(exc)
        )
        return RedirectResponse(f"/accounts/{aid}?err=" + quote(message), status_code=303)
    audit("config_added", f"{account['email']} {name or cid}")
    apply_routing()
    return RedirectResponse(f"/configs/{cid}?ok=configuration+created", status_code=303)


@app.post("/accounts/{aid}/password")
def account_reset(request: Request, aid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    password = secrets.token_urlsafe(12)
    with db() as conn:
        conn.execute(
            "UPDATE accounts SET password_hash = ?, "
            "token_version = token_version + 1 WHERE id = ?",
            (hash_password(password), aid),
        )
        conn.execute("UPDATE sessions SET revoked = 1 WHERE uid = ?", (aid,))
    audit("account_password_reset", account["email"])
    return RedirectResponse(
        f"/accounts/{aid}?ok=password+reset&newpw={quote(stash_secret(password))}",
        status_code=303,
    )


@app.post("/accounts/{aid}/toggle")
def account_toggle(request: Request, aid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    enabled = 0 if account["enabled"] else 1
    with db() as conn:
        conn.execute(
            "UPDATE accounts SET enabled = ?, token_version = token_version + 1 "
            "WHERE id = ?",
            (enabled, aid),
        )
        conn.execute("UPDATE sessions SET revoked = 1 WHERE uid = ?", (aid,))
    audit("account_toggle", f"{account['email']} -> {enabled}")
    return RedirectResponse(
        f"/accounts/{aid}?ok=" + ("account+enabled" if enabled else "account+disabled"),
        status_code=303,
    )


@app.post("/accounts/{aid}/delete")
def account_delete(request: Request, aid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    account = account_row(aid)
    if not account:
        raise HTTPException(status_code=404)
    try:
        with db() as conn:
            configs = [
                r["id"] for r in conn.execute(
                    "SELECT id FROM clients WHERE account_id = ?", (aid,)
                )
            ]
            conn.execute("UPDATE sessions SET revoked = 1 WHERE uid = ?", (aid,))
            for cid in configs:
                routing.release_table(conn, "client", cid)
                conn.execute("DELETE FROM clients WHERE id = ?", (cid,))
                conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cid,))
                conn.execute(
                    "DELETE FROM client_internet_exits WHERE client_id = ?", (cid,)
                )
                drop_traffic(conn, cid)
            conn.execute("DELETE FROM account_exits WHERE account_id = ?", (aid,))
            conn.execute("DELETE FROM account_checks WHERE account_id = ?", (aid,))
            conn.execute("DELETE FROM accounts WHERE id = ?", (aid,))
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        print(f"account {aid}: {exc}", flush=True)
        return RedirectResponse(
            f"/accounts/{aid}?err={quote(apply_error_message(exc, 'nothing was deleted'))}",
            status_code=303,
        )
    audit("account_deleted", f"{account['email']} {len(configs)} configurations")
    apply_routing()
    return RedirectResponse("/accounts?ok=account+deleted", status_code=303)


# ---------------------------------------------------------------- self service

def account_first_config(account):
    configs = account_configs(int(account["id"]))
    return configs[0] if configs else None


CHECK_KINDS = ("http", "icmp")


def check_target_error(kind: str, target: str) -> str | None:
    """Why this probe target is rejected, or None when it is allowed.

    The server fetches the target through an exit, so private, loopback and
    link-local addresses are refused: a user's check must not become a
    request into the server's own network.
    """
    if kind not in CHECK_KINDS:
        return "unknown check type"
    target = target.strip()
    if not target:
        return "target is required"
    if len(target) > 300:
        return "target is too long"
    if kind == "http":
        try:
            parsed = urlparse(target)
            host = parsed.hostname or ""
        except ValueError:
            return "invalid URL"
        if parsed.scheme not in ("http", "https") or not host:
            return "http:// or https:// URL expected"
        if parsed.username or parsed.password:
            return "credentials in the URL are not allowed"
        try:
            port = parsed.port
        except ValueError:
            return "the port is not a number"
        if port is not None and not 1 <= port <= 65535:
            return "the port is out of range"
    else:
        host = target
        if "/" in host or " " in host:
            return "an address or host name expected"
    if host.lower() == "localhost" or host.lower().endswith(".local"):
        return "only public addresses are allowed"
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            infos = pool.submit(
                socket.getaddrinfo, host, None
            ).result(timeout=RESOLVE_TIMEOUT)
    except (OSError, TimeoutError):
        return "the host does not resolve"
    addresses = {info[4][0] for info in infos}
    if not addresses:
        return "the host does not resolve"
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return "the host does not resolve"
        if not ip.is_global:
            return "only public addresses are allowed"
    return None


def account_check_rows(aid: int):
    with db() as conn:
        return conn.execute(
            "SELECT * FROM account_checks WHERE account_id = ? ORDER BY id",
            (aid,),
        ).fetchall()


def account_check_row(aid: int, cid: int):
    with db() as conn:
        return conn.execute(
            "SELECT * FROM account_checks WHERE id = ? AND account_id = ?",
            (cid, aid),
        ).fetchone()


def user_config(account, cid: int):
    """A configuration of this account, or 404 — never another account's."""
    cl = config_row(cid)
    if not cl or cl["account_id"] != account["id"]:
        raise HTTPException(status_code=404)
    return cl


@app.get("/me", response_class=HTMLResponse)
def me_page(request: Request, err: str | None = None, ok: str | None = None):
    token, account = require_user(request)
    live = iface_dump(cfg()["iface"])["peers"]
    configs = [config_view(cl, live) for cl in account_configs(int(account["id"]))]
    status, _ = routing_status()
    return render_page(
        request, "me.html", "me", role="user",
        csrf=csrf(token), err=err, ok=ok, configs=configs,
        email=account["email"], last_login=human_ts(account["last_login"]),
        limit=max_configs_for(account),
        has_app=ANDROID_APK.exists(), has_windows=WINDOWS_MSI.exists(),
        # Which exit each configuration rides right now: the cabinet names it
        # next to the access badges.
        current_exit_of=status.get("clients") or {},
        exits_by_iface={e["iface"]: e for e in exits_rows()},
    )


@app.get("/me/presets", response_class=HTMLResponse)
def me_presets_page(request: Request, err: str | None = None, ok: str | None = None):
    token, account = require_user(request)
    with db() as conn:
        items = presets.rows(conn, int(account["id"]))
    return render_page(
        request, "me_presets.html", "me-presets", role="user",
        csrf=csrf(token), err=err, ok=ok, presets=items,
        email=account["email"],
        limit=presets.MAX_ACCOUNT_PRESETS,
    )


@app.post("/me/presets/new")
def me_create_preset(
    request: Request,
    name: str = Form(""),
    description: str = Form(""),
    cidrs: str = Form(""),
    icon: UploadFile | None = File(None),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")

    def fail(message: str):
        return RedirectResponse("/me/presets?err=" + quote(message), status_code=303)

    values, error = _preset_fields(name, description, cidrs, "", "")
    if error:
        return fail(error)
    errors = _personal_errors(values)
    if errors:
        return fail("; ".join(errors))
    icon_data, icon_error = _read_icon(icon)
    if icon_error:
        return fail(icon_error)
    with db() as conn:
        if presets.account_count(conn, int(account["id"])) >= presets.MAX_ACCOUNT_PRESETS:
            return fail(f"at most {presets.MAX_ACCOUNT_PRESETS} personal presets")
        base = f"u{account['id']}-" + presets.slugify(values["name"])
        slug = presets.unique_slug(conn, base)
        cur = conn.execute(
            "INSERT INTO route_presets (slug, name, description, kind, "
            "cidrs, enabled, priority, created_at, account_id) "
            "VALUES (?, ?, ?, 'custom', ?, 1, 100, ?, ?)",
            (slug, values["name"], values["description"], values["cidrs"],
             datetime.now(timezone.utc).isoformat(timespec="seconds"),
             int(account["id"])),
        )
        if icon_data:
            artwork, artwork_png = presets.save_icon(conn, slug, icon_data)
            conn.execute(
                "UPDATE route_presets SET icon = ?, icon_png = ? WHERE id = ?",
                (artwork, artwork_png, cur.lastrowid),
            )
    audit("preset_create", f"{account['email']} {values['name']}")
    return RedirectResponse("/me/presets?ok=" + quote("preset added"),
                            status_code=303)


@app.get("/me/presets/{pid}", response_class=HTMLResponse)
def me_preset_page(request: Request, pid: int, err: str | None = None):
    token, account = require_user(request)
    with db() as conn:
        item = presets.row(conn, pid)
    if not item or item["account_id"] != int(account["id"]):
        raise HTTPException(status_code=404)
    return render_page(
        request, "me_preset_edit.html", "me-presets", role="user",
        csrf=csrf(token), err=err, preset=item, email=account["email"],
    )


@app.post("/me/presets/{pid}/edit")
def me_edit_preset(
    request: Request,
    pid: int,
    name: str = Form(""),
    description: str = Form(""),
    cidrs: str = Form(""),
    icon: UploadFile | None = File(None),
    remove_icon: str = Form(""),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        item = presets.row(conn, pid)
    if not item or item["account_id"] != int(account["id"]):
        raise HTTPException(status_code=404)
    values, error = _preset_fields(name, description, cidrs, "", "")
    if error:
        return RedirectResponse(f"/me/presets/{pid}?err=" + quote(error),
                                status_code=303)
    errors = _personal_errors(values)
    if errors:
        return RedirectResponse(
            f"/me/presets/{pid}?err=" + quote("; ".join(errors)),
            status_code=303,
        )
    icon_data, icon_error = _read_icon(icon)
    if icon_error:
        return RedirectResponse(f"/me/presets/{pid}?err=" + quote(icon_error),
                                status_code=303)
    old_icon, old_png = item["icon"], item["icon_png"]
    with db() as conn:
        conn.execute(
            "UPDATE route_presets SET name = ?, description = ?, cidrs = ? "
            "WHERE id = ?",
            (values["name"], values["description"], values["cidrs"], pid),
        )
        if icon_data:
            artwork, artwork_png = presets.save_icon(conn, item["slug"],
                                                     icon_data)
            conn.execute(
                "UPDATE route_presets SET icon = ?, icon_png = ? WHERE id = ?",
                (artwork, artwork_png, pid),
            )
            presets.drop_icons(conn, old_icon, old_png)
        elif remove_icon:
            conn.execute(
                "UPDATE route_presets SET icon = '', icon_png = '' WHERE id = ?",
                (pid,),
            )
            presets.drop_icons(conn, old_icon, old_png)
    audit("preset_edit", f"{account['email']} {values['name']}")
    return RedirectResponse("/me/presets?ok=" + quote("preset updated"),
                            status_code=303)


@app.post("/me/presets/{pid}/delete")
def me_delete_preset(request: Request, pid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        found = conn.execute(
            "SELECT id, icon, icon_png FROM route_presets "
            "WHERE id = ? AND account_id = ?",
            (pid, int(account["id"])),
        ).fetchone()
        if not found:
            raise HTTPException(status_code=404)
        conn.execute("DELETE FROM route_presets WHERE id = ?", (pid,))
        presets.drop_icons(conn, found["icon"], found["icon_png"])
    audit("preset_delete", f"{account['email']} #{pid}")
    return RedirectResponse("/me/presets?ok=" + quote("preset deleted"),
                            status_code=303)


@app.get("/me/account", response_class=HTMLResponse)
def me_account(request: Request, err: str | None = None, ok: str | None = None):
    token, account = require_user(request)
    status, fresh = routing_status()
    return render_page(
        request, "me_account.html", "account", role="user",
        csrf=csrf(token), email=account["email"], err=err, ok=ok,
        # The account's own order: what a new configuration starts with.
        order=account_exits(int(account["id"]), "internet"),
        exit_states=status.get("exits") or {},
        status_fresh=fresh,
    )


@app.get("/me/checks", response_class=HTMLResponse)
def me_checks(request: Request, err: str | None = None, ok: str | None = None):
    token, account = require_user(request)
    status = read_status()
    fresh = fresh_routing_status(status, int(time.time()))
    results = (status.get("checks") or {}).get(str(account["id"]), {}) if fresh else {}
    # Clients read a place, not an interface: awg3 means nothing to them.
    label_of = {
        e["iface"]: (e["country"] or e["comment"] or e["name"])
        for e in exits_rows()
    }
    checks = []
    for ch in account_check_rows(int(account["id"])):
        item = dict(ch)
        item["known"] = str(ch["id"]) in results
        item["failing"] = [
            label_of.get(iface, iface)
            for iface in results.get(str(ch["id"]), {}).get("failing", [])
        ]
        checks.append(item)
    return render_page(
        request, "me_checks.html", "checks", role="user",
        csrf=csrf(token), email=account["email"], err=err, ok=ok,
        checks=checks, limit=MAX_ACCOUNT_CHECKS, status_fresh=fresh,
    )


@app.post("/me/checks")
def me_check_add(
    request: Request,
    kind: str = Form(...),
    target: str = Form(""),
    label: str = Form(""),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    problem = check_target_error(kind, target)
    label = label.strip()
    if not problem and len(label) > 40:
        problem = "label is too long"
    if problem:
        return RedirectResponse("/me/checks?err=" + quote(problem), status_code=303)
    # The cap is enforced inside the insert: two parallel requests must not
    # slip a fourth check past a separate count.
    with db() as conn:
        added = conn.execute(
            "INSERT INTO account_checks "
            "(account_id, kind, target, label, enabled, created_at) "
            "SELECT ?, ?, ?, ?, 1, ? WHERE ("
            "SELECT count(*) FROM account_checks WHERE account_id = ?) < ?",
            (int(account["id"]), kind, target.strip(), label, _now_iso(),
             int(account["id"]), MAX_ACCOUNT_CHECKS),
        ).rowcount
    if not added:
        problem = f"at most {MAX_ACCOUNT_CHECKS} checks per account"
        return RedirectResponse("/me/checks?err=" + quote(problem), status_code=303)
    audit("user_check_added", f"{account['email']} {kind} {target.strip()}")
    return RedirectResponse("/me/checks?ok=check+added", status_code=303)


@app.post("/me/checks/{cid}/toggle")
def me_check_toggle(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    ch = account_check_row(int(account["id"]), cid)
    if not ch:
        raise HTTPException(status_code=404)
    with db() as conn:
        conn.execute(
            "UPDATE account_checks SET enabled = ? WHERE id = ?",
            (0 if ch["enabled"] else 1, cid),
        )
    audit("user_check_toggled", f"{account['email']} {ch['kind']} {ch['target']}")
    return RedirectResponse("/me/checks?ok=check+updated", status_code=303)


@app.post("/me/checks/{cid}/delete")
def me_check_delete(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    ch = account_check_row(int(account["id"]), cid)
    if not ch:
        raise HTTPException(status_code=404)
    with db() as conn:
        conn.execute("DELETE FROM account_checks WHERE id = ?", (cid,))
    audit("user_check_deleted", f"{account['email']} {ch['kind']} {ch['target']}")
    return RedirectResponse("/me/checks?ok=check+deleted", status_code=303)


@app.get("/me/configs/new", response_class=HTMLResponse)
def me_config_new_page(request: Request, err: str | None = None):
    token, account = require_user(request)
    configs = account_configs(int(account["id"]))
    return render_page(
        request, "me_config_new.html", "me", role="user",
        csrf=csrf(token), err=err, have=len(configs),
        limit=max_configs_for(account),
    )


@app.post("/me/configs")
def me_create_config(
    request: Request,
    name: str = Form(""),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    problem = config_limit_error(account)
    if problem:
        return RedirectResponse(
            "/me/configs/new?err=" + quote(problem), status_code=303
        )
    try:
        with db() as conn:
            cid = spawn_config(conn, account, name)
    except (RuntimeError, ValueError) as exc:
        message = (
            apply_error_message(exc, "nothing was saved")
            if isinstance(exc, RuntimeError) else str(exc)
        )
        return RedirectResponse(
            "/me/configs/new?err=" + quote(message), status_code=303
        )
    audit("user_config_added", f"{account['email']} {name or cid}")
    apply_routing()
    return RedirectResponse(
        f"/me/configs/{cid}?ok=configuration+created", status_code=303
    )


@app.post("/me/configs/{cid}/name")
def me_config_rename(
    request: Request, cid: int, name: str = Form(""),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    name = name.strip()
    if not NAME_RE.match(name):
        problem = "name: latin letters, digits, dot, dash; up to 32 characters"
        return RedirectResponse(
            f"/me/configs/{cid}?err=" + quote(problem), status_code=303
        )
    with db() as conn:
        taken = conn.execute(
            "SELECT id FROM clients WHERE name = ? AND id != ?", (name, cid)
        ).fetchone()
        if taken:
            problem = "a configuration with this name already exists"
            return RedirectResponse(
                f"/me/configs/{cid}?err=" + quote(problem), status_code=303
            )
        conn.execute("UPDATE clients SET name = ? WHERE id = ?", (name, cid))
    audit("user_config_renamed", f"{account['email']} {cl['name']} -> {name}")
    return RedirectResponse(
        f"/me/configs/{cid}?ok=name+updated", status_code=303
    )


@app.get("/me/configs/{cid}", response_class=HTMLResponse)
def me_config_page(
    request: Request,
    cid: int,
    period: str = Query("24h", alias="range"),
    err: str | None = None,
    ok: str | None = None,
):
    token, account = require_user(request)
    cl = user_config(account, cid)
    c = cfg()
    live = iface_dump(c["iface"])["peers"]
    status, routing_fresh = routing_status()
    granted = config_internet_exits(cl)
    shared = not cl["account_id"] and bool(cl["internet"]) and not granted
    current_iface = (selected_internet_iface(cl, status, shared)
                     if routing_fresh else "")
    states = status.get("exits") or {}
    known = exits_rows()
    latency = {
        e["iface"]: (states.get(e["iface"], {}).get("rtt_ms") if routing_fresh else None)
        for e in known
    }
    try:
        conf = config_conf(c, cl)
    except ValueError:
        conf = None
    chosen_routed = {e["id"] for e in config_routed_exits(cl)}
    allowed_routed = config_routed_choices(account)
    routed_choices = [
        {"id": r["id"], "name": r["comment"] or r["name"], "routes": r["routes"],
         "iface": r["iface"], "enabled": bool(r["enabled"]), "priority": r["priority"],
         "chosen": r["id"] in chosen_routed}
        for r in allowed_routed
    ]
    # Chosen subnets stay on top, like the exits on the account page.
    routed_choices.sort(
        key=lambda row: (not row["chosen"], not row["enabled"], row["priority"], row["id"])
    )
    view = config_view(cl, live)
    return render_page(
        request, "me_config.html", "me", role="user",
        csrf=csrf(token), err=err, ok=ok, email=account["email"],
        cl=view, diagnosis=configuration_diagnosis(view, status, int(time.time())),
        conf=conf, internet_exits=granted,
        pinned_iface=cl["pinned_iface"] or "",
        current_iface=current_iface,
        latency=latency, has_app=ANDROID_APK.exists(), has_windows=WINDOWS_MSI.exists(),
        exit_states={e["iface"]: exit_view(e, status, None)
                     for e in granted + allowed_routed},
        routing_fresh=routing_fresh,
        **traffic_context(cid, period),
        routed_choices=routed_choices,
        socks_endpoint=socks_endpoint(),
    )


@app.post("/me/configs/{cid}/routed")
def me_config_routed(
    request: Request, cid: int, exits: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    with db() as conn:
        allowed = set(routed_grants(conn, int(account["id"])))
        wanted = {int(e) for e in exits} & allowed
        write_routed_choice(conn, cl, wanted)
    audit("user_config_routed", f"{account['email']} {cl['name']} {sorted(wanted)}")
    apply_routing()
    return RedirectResponse(f"/me/configs/{cid}?ok=subnets+updated", status_code=303)


@app.get("/me/configs/{cid}/conf")
def me_config_conf(request: Request, cid: int):
    _, account = require_user(request)
    cl = user_config(account, cid)
    audit("config_downloaded", f"{account['email']} {cl['name']}")
    return conf_response(cl)


@app.get("/me/configs/{cid}/qr.png")
def me_config_qr(request: Request, cid: int):
    _, account = require_user(request)
    return qr_response(user_config(account, cid))


@app.post("/me/configs/{cid}/order")
def me_config_order(request: Request, cid: int, exit_id: int = Form(...),
                    direction: str = Form(...), csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    if direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="direction")
    cl = user_config(account, cid)
    order = [e["id"] for e in config_internet_exits(cl)]
    with db() as conn:
        write_config_order(conn, cid, move_in_order(order, exit_id, direction))
    audit("user_exit_order", f"{account['email']} {cl['name']} {' '.join(str(e) for e in order)}")
    apply_routing()
    return RedirectResponse(
        f"/me/configs/{cid}?ok=exit+order+updated", status_code=303
    )


@app.post("/me/configs/{cid}/order/set")
def me_config_order_set(
    request: Request,
    cid: int,
    order: list[int] = Form([]),
    csrf_token: str = Form(...),
):
    """Replace this configuration's internet exit order with the given one.

    The cabinet drag-and-drop posts the whole order, like the admin page; the
    list must name every granted exit exactly once.
    """
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    allowed = [e["id"] for e in config_internet_exits(cl)]
    if len(order) != len(allowed) or set(order) != set(allowed):
        raise HTTPException(
            status_code=400,
            detail="order must list every exit of this configuration once",
        )
    with db() as conn:
        write_config_order(conn, cid, order)
    audit("user_exit_order", f"{account['email']} {cl['name']} {' '.join(str(e) for e in order)}")
    apply_routing()
    if request.headers.get("x-requested-with") == "fetch":
        return JSONResponse({"ok": True})
    return RedirectResponse(f"/me/configs/{cid}?ok=exit+order+updated", status_code=303)


@app.post("/me/configs/{cid}/apply")
def me_config_apply(
    request: Request,
    cid: int,
    order: list[int] = Form([]),
    exit_id: int = Form(0),
    csrf_token: str = Form(...),
):
    """Save the exit order and the pin from one button.

    The order must name every granted internet exit once; the pin is either
    one of those exits or 0 for automatic. Both are written in one transaction
    so the page never shows a half-applied state.
    """
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    granted = config_internet_exits(cl)
    allowed = [e["id"] for e in granted]
    if len(order) != len(allowed) or set(order) != set(allowed):
        raise HTTPException(
            status_code=400,
            detail="order must list every exit of this configuration once",
        )
    chosen = None
    if exit_id:
        chosen = next((e for e in granted if e["id"] == exit_id), None)
        if not chosen:
            raise HTTPException(status_code=400, detail="exit is not granted here")
    with db() as conn:
        write_config_order(conn, cid, order)
        conn.execute(
            "UPDATE clients SET pinned_iface = ? WHERE id = ?",
            (chosen["iface"] if chosen else "", cid),
        )
    audit("user_exit_order", f"{account['email']} {cl['name']} {' '.join(str(e) for e in order)}")
    previous = cl["pinned_iface"] or ""
    current = chosen["iface"] if chosen else ""
    if previous != current:
        if current:
            audit("user_exit_pin", f"{account['email']} {cl['name']} {current}")
        else:
            audit("user_exit_pin_cleared", f"{account['email']} {cl['name']}")
    apply_routing()
    return RedirectResponse(
        f"/me/configs/{cid}?ok=exit+order+and+pin+applied", status_code=303
    )


@app.post("/me/configs/{cid}/pin")
def me_config_pin(
    request: Request,
    cid: int,
    exit_id: int = Form(0),
    action: str = Form("pin"),
    csrf_token: str = Form(...),
):
    """Pins this configuration to one exit, degraded or not.

    The pin only overrides the automatic choice while the exit is alive: a
    dead tunnel still falls back to the configuration's order, otherwise the
    client would lose internet for nothing.
    """
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    allowed = [e for e in config_internet_exits(cl)]
    if action == "auto":
        with db() as conn:
            conn.execute("UPDATE clients SET pinned_iface = '' WHERE id = ?", (cid,))
        audit("user_exit_pin_cleared", f"{account['email']} {cl['name']}")
        apply_routing()
        return RedirectResponse(
            f"/me/configs/{cid}?ok=back+to+automatic", status_code=303
        )
    chosen = next((e for e in allowed if e["id"] == exit_id), None)
    if not chosen:
        raise HTTPException(status_code=404)
    with db() as conn:
        conn.execute(
            "UPDATE clients SET pinned_iface = ? WHERE id = ?",
            (chosen["iface"], cid),
        )
    audit("user_exit_pin", f"{account['email']} {cl['name']} {chosen['iface']}")
    apply_routing()
    return RedirectResponse(
        f"/me/configs/{cid}?ok=exit+pinned", status_code=303
    )


@app.post("/me/configs/{cid}/order/reset")
def me_config_order_reset(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    with db() as conn:
        reset_config_order(conn, cl)
    audit("user_exit_order_reset", f"{account['email']} {cl['name']}")
    apply_routing()
    return RedirectResponse(
        f"/me/configs/{cid}?ok=order+reset+to+account", status_code=303
    )


@app.post("/me/configs/{cid}/toggle")
def me_config_toggle(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    try:
        with db() as conn:
            conn.execute(
                "UPDATE clients SET enabled = ? WHERE id = ?",
                (0 if cl["enabled"] else 1, cid),
            )
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/me/configs/{cid}?err="
            + quote(apply_error_message(exc, "nothing changed")),
            status_code=303,
        )
    audit("user_config_toggle", f"{account['email']} {cl['name']}")
    apply_routing()
    return RedirectResponse(f"/me/configs/{cid}", status_code=303)


@app.post("/me/configs/{cid}/socks")
def me_config_socks(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    with db() as conn:
        conn.execute("UPDATE clients SET socks = ? WHERE id = ?",
                     (0 if cl["socks"] else 1, cid))
    audit("user_config_socks", f"{account['email']} {cl['name']}")
    errors = _apply_routing_checked()
    if errors:
        return RedirectResponse(
            f"/me/configs/{cid}?err=" + quote("routing: " + "; ".join(errors)),
            status_code=303,
        )
    return RedirectResponse(f"/me/configs/{cid}", status_code=303)


@app.post("/me/configs/{cid}/delete")
def me_config_delete(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    try:
        with db() as conn:
            routing.release_table(conn, "client", cid)
            conn.execute("DELETE FROM clients WHERE id = ?", (cid,))
            conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cid,))
            conn.execute("DELETE FROM client_internet_exits WHERE client_id = ?", (cid,))
            drop_traffic(conn, cid)
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/me/configs/{cid}?err="
            + quote(apply_error_message(exc, "nothing was deleted")),
            status_code=303,
        )
    audit("user_config_deleted", f"{account['email']} {cl['name']}")
    apply_routing()
    return RedirectResponse("/me?ok=configuration+deleted", status_code=303)


@app.post("/me/configs/{cid}/reissue")
def me_config_reissue(request: Request, cid: int, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    cl = user_config(account, cid)
    try:
        with db() as conn:
            reissue_keys(conn, cl)
    except RuntimeError as exc:
        print(f"config {cid}: {exc}", flush=True)
        return RedirectResponse(
            f"/me/configs/{cid}?err="
            + quote(apply_error_message(exc, "your key was not changed")),
            status_code=303,
        )
    audit("user_key_reissued", f"{account['email']} {cl['name']}")
    apply_routing()
    return RedirectResponse(f"/me/configs/{cid}?ok=key+reissued", status_code=303)


@app.get("/download/android")
def download_android():
    """The Android client APK, served from a file the deploy drops next to
    the database; 404 until the administrator uploads one."""
    if not ANDROID_APK.exists():
        raise HTTPException(status_code=404, detail="no app uploaded yet")
    return FileResponse(
        ANDROID_APK,
        media_type="application/vnd.android.package-archive",
        filename="deepskaskad.apk",
    )


@app.get("/download/windows")
def download_windows():
    """The Windows client MSI, served from a file the deploy drops next to
    the database; 404 until the administrator uploads one."""
    if not WINDOWS_MSI.exists():
        raise HTTPException(status_code=404, detail="no app uploaded yet")
    return FileResponse(
        WINDOWS_MSI,
        media_type="application/x-msi",
        filename="deeps-kaskad-x64.msi",
    )


_apk_meta: tuple[tuple[int, ...], dict] | None = None


def android_apk_meta(path: Path) -> dict:
    """Package metadata of the APK, cached until the file changes.

    The file itself is the only source of truth: it can be replaced on the
    host without a deploy, and the next request picks up the new version.
    """
    global _apk_meta
    def identity(stat):
        return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)

    with path.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        key = identity(stat)
        if _apk_meta and _apk_meta[0] == key:
            return _apk_meta[1]
        meta = apkmeta.read_meta_stream(handle)
        if identity(os.fstat(handle.fileno())) != key or identity(path.stat()) != key:
            raise apkmeta.ApkError("APK changed while being read")
    meta["published"] = datetime.fromtimestamp(
        stat.st_mtime, timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    _apk_meta = (key, meta)
    return meta


@app.get("/api/android")
def android_info(request: Request):
    """Public version and digest of the APK served at /download/android.

    The Android client checks this before signing in, so it needs no token.
    Everything here describes the file on disk: the version comes from its
    manifest and the digest from its bytes, so the answer cannot drift from
    what a download would actually deliver.
    """
    if not ANDROID_APK.exists():
        raise HTTPException(status_code=404, detail="no app published")
    try:
        meta = android_apk_meta(ANDROID_APK)
    except (OSError, apkmeta.ApkError):
        raise HTTPException(status_code=503, detail="app metadata is unreadable")
    payload = {
        "package": meta["package"],
        "versionCode": meta["versionCode"],
        "versionName": meta["versionName"],
        "url": str(request.base_url).rstrip("/") + "/download/android",
        "sha256": meta["sha256"],
        "size": meta["size"],
        "published": meta["published"],
    }
    if "minSdk" in meta:
        payload["minSdk"] = meta["minSdk"]
    return JSONResponse(payload, headers={"Cache-Control": "public, max-age=300"})


@app.get("/me/conf")
def me_conf(request: Request):
    """Compatibility: the first configuration, for the released app."""
    _, account = require_user(request)
    cl = account_first_config(account)
    if not cl:
        raise HTTPException(status_code=409, detail="no configuration yet")
    audit("config_downloaded", f"{account['email']} {cl['name']}")
    return conf_response(cl)


@app.get("/me/qr.png")
def me_qr(request: Request):
    _, account = require_user(request)
    cl = account_first_config(account)
    if not cl:
        raise HTTPException(status_code=409, detail="no configuration yet")
    return qr_response(cl)


@app.post("/me/exits/move")
def me_exit_move(
    request: Request,
    exit_id: int = Form(...),
    direction: str = Form(...),
    csrf_token: str = Form(...),
):
    """Compatibility: reorders the first configuration, like /me/conf."""
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    if direction not in ("up", "down"):
        raise HTTPException(status_code=400, detail="direction")
    cl = account_first_config(account)
    if not cl:
        raise HTTPException(status_code=404)
    order = [e["id"] for e in config_internet_exits(cl)]
    with db() as conn:
        write_config_order(conn, cl["id"], move_in_order(order, exit_id, direction))
    audit("user_exit_order", f"{account['email']} {' '.join(str(e) for e in order)}")
    apply_routing()
    return RedirectResponse("/me?ok=exit+order+updated", status_code=303)


@app.post("/me/password")
def me_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    csrf_token: str = Form(...),
):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    if not check_password(current_password, account["password_hash"]):
        return RedirectResponse("/me/account?err=" + quote("current password is wrong"), status_code=303)
    problem = password_error(new_password, "new password")
    if problem:
        return RedirectResponse("/me/account?err=" + quote(problem), status_code=303)
    new_hash = hash_password(new_password)
    with db() as conn:
        conn.execute(
            "UPDATE accounts SET password_hash = ?, "
            "token_version = token_version + 1 WHERE id = ?",
            (new_hash, account["id"]),
        )
        # Every other session of this account dies with the password change.
        conn.execute("UPDATE sessions SET revoked = 1 WHERE uid = ?", (account["id"],))
        tv = conn.execute(
            "SELECT token_version FROM accounts WHERE id = ?", (account["id"],)
        ).fetchone()[0]
    audit("user_password_changed", account["email"])
    response = RedirectResponse("/me/account?ok=password+changed", status_code=303)
    response.set_cookie(
        COOKIE, start_session("user", int(account["id"]), int(tv)),
        httponly=True, secure=True, samesite="strict", max_age=SESSION_TTL,
    )
    return response


@app.post("/me/logout-all")
def me_logout_all(request: Request, csrf_token: str = Form(...)):
    token, account = require_user(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    revoke_user_sessions(int(account["id"]))
    audit("user_sessions_revoked", account["email"])
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE)
    return response


# ------------------------------------------------------------- mobile API
#
# Bearer-token API for the client apps (deeps-kaskad-awg, an AmneziaWG Android
# fork). The app
# signs in with the same email/password as the /me page, gets a long-lived
# token, and manages its own configurations. Admin accounts are not accepted
# here: the app only ever needs client configurations.

API_SESSION_TTL = 30 * 86400


def api_user(request: Request):
    """Bearer auth for the app: the account row or a JSON 401, never a redirect."""
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    data = session_data(token)
    if not data or data["role"] != "user" or not session_alive(data):
        raise HTTPException(status_code=401, detail="sign in again")
    row = account_row(int(data.get("uid", 0)))
    if not row or not row["enabled"] or row["token_version"] != data.get("tv"):
        raise HTTPException(status_code=401, detail="account disabled")
    return token, row


def api_configs(account) -> list[dict]:
    live = iface_dump(cfg()["iface"])["peers"]
    return [config_view(cl, live) for cl in account_configs(int(account["id"]))]


def api_config(account, config_id: int | None):
    """The requested configuration of this account, or its first one."""
    configs = account_configs(int(account["id"]))
    if not configs:
        raise HTTPException(
            status_code=409, detail="no configuration yet; create one first"
        )
    if config_id is None or config_id == 0:
        return configs[0]
    for cl in configs:
        if cl["id"] == config_id:
            return cl
    raise HTTPException(status_code=404, detail="configuration not found")


@app.post("/api/login")
def api_login(request: Request, email: str = Form(""), password: str = Form(...)):
    ip = request.client.host if request.client else "?"
    ip_key = rate_key(ip)
    email = normalize_email(email)
    if rate_limited(ip_key, email):
        raise HTTPException(status_code=429, detail="too many attempts, wait 5 minutes")

    row = None
    if email and email != ADMIN_LOGIN:
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM accounts WHERE email = ?", (email,)
            ).fetchone()
    ok = bool(
        row
        and check_password(password, row["password_hash"])
        and row["enabled"]
    )
    if not row:
        _burn_hash(password)
    if not ok:
        delay = login_delay(email)
        if delay:
            time.sleep(delay)
        note_failure(ip_key, email)
        safe_email = re.sub(r"[\x00-\x1f\x7f]", "", email)[:254] or "-"
        print(f"KASKAD_AUTH_FAIL ip={ip} email={safe_email} via=api", flush=True)
        audit("api_login_failed", f"{ip} {safe_email}")
        raise HTTPException(status_code=401, detail="wrong email or password")

    uid, tv = int(row["id"]), int(row["token_version"])
    token = start_session("user", uid, tv, ttl=API_SESSION_TTL)
    with db() as conn:
        conn.execute("UPDATE accounts SET last_login = ? WHERE id = ?", (_now_iso(), uid))
    clear_failures(ip_key, email)
    prune_sessions()
    audit("api_login", f"{email} {ip}")
    configs = api_configs(row)
    return {
        "token": token,
        "expires_at": session_data(token)["exp"],
        "email": email,
        "client": configs[0] if configs else None,
        "configs": configs,
    }


@app.get("/api/me")
def api_me(request: Request):
    _, account = api_user(request)
    configs = api_configs(account)
    c = cfg()
    return {
        "email": account["email"],
        "client": configs[0] if configs else None,
        "configs": configs,
        "panel": {
            "version": c.get("version", "dev"),
            "commit": c.get("commit", ""),
        },
    }


@app.post("/api/me/configs")
def api_create_config(
    request: Request, name: str = Form(""), device_id: str = Form("")
):
    """Creates a configuration, or returns the one this device already has.

    The app sends the device identifier on every first connect, so a reinstall
    must not leave the account with a second configuration of the same phone.
    """
    _, account = api_user(request)
    device_id = device_id.strip()
    if device_id:
        if not DEVICE_ID_RE.match(device_id):
            raise HTTPException(
                status_code=400,
                detail="device_id: latin letters, digits, dash; 8 to 64 characters",
            )
        known = config_by_device(int(account["id"]), device_id)
        if known:
            audit("user_config_reused", f"{account['email']} {known['name']} via=api")
            return {
                "config": created_config_view(known),
                "configs": api_configs(account),
            }
    problem = config_limit_error(account)
    if problem:
        raise HTTPException(status_code=409, detail=problem)
    try:
        with db() as conn:
            cid = spawn_config(conn, account, name, device_id, uniquify=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except sqlite3.IntegrityError:
        # Two first connects of one device raced: the unique index kept one
        # row, and the loser answers with it instead of an error.
        known = config_by_device(int(account["id"]), device_id) if device_id else None
        if not known:
            raise HTTPException(status_code=409, detail="configuration already exists")
        audit("user_config_reused", f"{account['email']} {known['name']} via=api")
        return {
            "config": created_config_view(known),
            "configs": api_configs(account),
        }
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=apply_error_message(exc, "not saved"))
    audit("user_config_added", f"{account['email']} {name or cid} via=api")
    apply_routing()
    return {
        "config": created_config_view(config_row(cid)),
        "configs": api_configs(account),
    }


@app.post("/api/me/configs/{cid}/toggle")
def api_toggle_config(request: Request, cid: int):
    _, account = api_user(request)
    cl = api_config(account, cid)
    try:
        with db() as conn:
            conn.execute(
                "UPDATE clients SET enabled = ? WHERE id = ?",
                (0 if cl["enabled"] else 1, cid),
            )
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=apply_error_message(exc, "not changed"))
    audit("user_config_toggle", f"{account['email']} {cl['name']} via=api")
    apply_routing()
    return {"ok": True, "enabled": not bool(cl["enabled"])}


@app.delete("/api/me/configs/{cid}")
def api_delete_config(request: Request, cid: int):
    _, account = api_user(request)
    cl = api_config(account, cid)
    try:
        with db() as conn:
            routing.release_table(conn, "client", cid)
            conn.execute("DELETE FROM clients WHERE id = ?", (cid,))
            conn.execute("DELETE FROM client_exits WHERE client_id = ?", (cid,))
            conn.execute("DELETE FROM client_internet_exits WHERE client_id = ?", (cid,))
            drop_traffic(conn, cid)
            apply_conf(cfg(), conn)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=apply_error_message(exc, "not deleted"))
    audit("user_config_deleted", f"{account['email']} {cl['name']} via=api")
    apply_routing()
    return {"ok": True}


@app.get("/api/me/conf")
def api_conf(request: Request, config_id: int | None = None):
    """The awg0 client config, ready to import into a WireGuard client."""
    _, account = api_user(request)
    cl = api_config(account, config_id)
    audit("config_downloaded", f"{account['email']} {cl['name']} via=api")
    return conf_response(cl, download=False)


@app.get("/api/me/configs/{cid}/conf")
def api_config_conf(request: Request, cid: int):
    _, account = api_user(request)
    cl = api_config(account, cid)
    audit("config_downloaded", f"{account['email']} {cl['name']} via=api")
    return conf_response(cl, download=False)


@app.get("/api/me/configs/{cid}/traffic")
def api_config_traffic(request: Request, cid: int, hours: int = 24):
    """Traffic deltas of one configuration.

    Five-minute points for a week, hourly beyond that; a gap means the
    sampler was not running, an empty list means there is no history yet.
    """
    _, account = api_user(request)
    cl = api_config(account, cid)
    hours = max(1, min(hours, 2160))
    step, since, now, rows = config_traffic_rows(cl["id"], hours)
    return {
        "config_id": cl["id"],
        "step_seconds": step,
        "points": [
            {"ts": r["ts"], "rx": r["rx"], "tx": r["tx"]} for r in rows
        ],
    }


@app.post("/api/logout")
def api_logout(request: Request):
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    revoke_session(token)
    return {"ok": True}


@app.get("/api/me/exits")
def api_exits(request: Request, config_id: int | None = None):
    """Internet exits of one configuration, in its order.

    An empty list means the administrator granted none: the client then rides
    the automatic active exit and has nothing to switch.
    """
    _, account = api_user(request)
    cl = api_config(account, config_id)
    status, fresh = routing_status()
    known = status.get("exits", {})
    active = status.get("active")
    # The exit this configuration's own table points at. It is not ``active``:
    # that one is the server's default route, and a configuration with its own
    # order or a pin usually rides a different exit.
    current_iface = ((status.get("clients") or {}).get(cl["ip"]) or None) if fresh else None
    return [
        {
            "id": e["id"],
            "name": e["name"],
            "comment": e["comment"],
            # Where the exit is hosted, in plain words; empty when the
            # administrator has not filled it in.
            "country": e["country"],
            # null while the failover daemon has not reported: the panel has
            # not observed this exit and must not claim that it is up.
            "alive": bool(known.get(e["iface"], {}).get("alive")) if fresh else None,
            "degraded": bool(known.get(e["iface"], {}).get("degraded")) if fresh else None,
            "rtt_ms": known.get(e["iface"], {}).get("rtt_ms") if fresh else None,
            # The exit the default route currently points at, which is not
            # necessarily this configuration's first choice: an account with
            # its own checks can ride another one.
            "active": (e["iface"] == active) if fresh and active else None,
            # The exit this configuration is pinned to, if any: it is used
            # even when the failover marks it degraded.
            "pinned": bool(cl["pinned_iface"]) and e["iface"] == cl["pinned_iface"],
            # true for the exit this configuration actually uses. null while
            # the failover has not reported or its table points at no live
            # exit; false for every other exit in that case.
            "current": (e["iface"] == current_iface) if current_iface else None,
            "current_iface": current_iface,
            "status_fresh": fresh,
        }
        for e in config_internet_exits(cl)
    ]


@app.post("/api/me/exits/order")
def api_exits_order(
    request: Request,
    exit_id: list[int] = Form(...),
    config_id: int = Form(0),
):
    """Sets one configuration's exit order; every granted exit must be
    present exactly once, so a partial or foreign list is rejected."""
    _, account = api_user(request)
    cl = api_config(account, config_id)
    granted = [e["id"] for e in config_internet_exits(cl)]
    if sorted(exit_id) != sorted(granted):
        raise HTTPException(
            status_code=400, detail="the order must list every granted exit once"
        )
    with db() as conn:
        write_config_order(conn, cl["id"], exit_id)
    audit(
        "user_exit_order",
        f"{account['email']} {cl['name']} {' '.join(str(e) for e in exit_id)} via=api",
    )
    apply_routing()
    return {"ok": True}


@app.post("/api/me/exits/pin")
def api_exits_pin(
    request: Request,
    exit_id: int = Form(0),
    action: str = Form("pin"),
    config_id: int = Form(0),
):
    """Pins a configuration to one exit, or returns it to automatic.

    A pinned exit is used while it is alive even if it is marked degraded;
    when it dies the configuration's order takes over again.
    """
    _, account = api_user(request)
    cl = api_config(account, config_id)
    if action == "auto":
        with db() as conn:
            conn.execute(
                "UPDATE clients SET pinned_iface = '' WHERE id = ?", (cl["id"],))
        audit("user_exit_pin_cleared",
              f"{account['email']} {cl['name']} via=api")
        apply_routing()
        return {"ok": True, "pinned": ""}
    chosen = next(
        (e for e in config_internet_exits(cl) if e["id"] == exit_id), None
    )
    if not chosen:
        raise HTTPException(status_code=404, detail="exit not granted")
    with db() as conn:
        conn.execute(
            "UPDATE clients SET pinned_iface = ? WHERE id = ?",
            (chosen["iface"], cl["id"]),
        )
    audit("user_exit_pin",
          f"{account['email']} {cl['name']} {chosen['iface']} via=api")
    apply_routing()
    return {"ok": True, "pinned": chosen["iface"]}


@app.get("/api/me/presets")
def api_presets(request: Request):
    """Route presets the client applies on its own.

    The panel only serves the enabled catalogue; it does not put these
    prefixes into any configuration or routing table.
    """
    _, account = api_user(request)
    with db() as conn:
        body = presets.catalog(conn, int(account["id"]))
    tag = presets.etag(body)
    headers = {"ETag": f'"{tag}"', "Cache-Control": "no-cache"}
    if presets.etag_matches(request.headers.get("if-none-match"), tag):
        return Response(status_code=304, headers=headers)
    return JSONResponse(body, headers=headers)


@app.post("/api/me/presets")
def api_create_preset(
    request: Request,
    name: str = Form(""),
    description: str = Form(""),
    cidrs: str = Form(""),
):
    """Adds a personal preset; it is visible only to this account."""
    _, account = api_user(request)
    values, error = _preset_fields(name, description, cidrs, "", "")
    if error:
        raise HTTPException(status_code=400, detail=error)
    errors = _personal_errors(values)
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))
    with db() as conn:
        if presets.account_count(conn, int(account["id"])) >= presets.MAX_ACCOUNT_PRESETS:
            raise HTTPException(
                status_code=409,
                detail=f"at most {presets.MAX_ACCOUNT_PRESETS} personal presets",
            )
        base = f"u{account['id']}-" + presets.slugify(values["name"])
        slug = presets.unique_slug(conn, base)
        conn.execute(
            "INSERT INTO route_presets (slug, name, description, kind, "
            "cidrs, enabled, priority, created_at, account_id) "
            "VALUES (?, ?, ?, 'custom', ?, 1, 100, ?, ?)",
            (slug, values["name"], values["description"], values["cidrs"],
             datetime.now(timezone.utc).isoformat(timespec="seconds"),
             int(account["id"])),
        )
    audit("preset_create", f"{account['email']} {values['name']} via=api")
    return JSONResponse({
        "id": slug,
        "name": values["name"],
        "description": values["description"],
        "cidrs": presets.cidr_list(values["cidrs"]),
        "source": "manual",
        "fetched": 0,
    }, status_code=201)


@app.delete("/api/me/presets/{preset_id}")
def api_delete_preset(request: Request, preset_id: str):
    """Deletes one of this account's own presets; global ones are untouchable."""
    _, account = api_user(request)
    with db() as conn:
        found = conn.execute(
            "SELECT id FROM route_presets WHERE slug = ? AND account_id = ?",
            (preset_id, int(account["id"])),
        ).fetchone()
        if not found:
            raise HTTPException(status_code=404, detail="preset not found")
        conn.execute("DELETE FROM route_presets WHERE id = ?", (found["id"],))
    audit("preset_delete", f"{account['email']} {preset_id} via=api")
    return {"ok": True, "deleted": preset_id}


@app.get("/api/me/subnets")
def api_subnets(request: Request, config_id: int | None = None):
    """Subnet exits the account allows, with the choice of this configuration.

    A configuration uses only the subnets switched on here: they end up in the
    AllowedIPs of its .conf, and routing installs a rule for each of them.
    """
    _, account = api_user(request)
    cl = api_config(account, config_id)
    chosen = {e["id"] for e in config_routed_exits(cl)}
    return [
        {
            "id": e["id"],
            "name": e["name"],
            "comment": e["comment"],
            "routes": e["routes"],
            "enabled": e["id"] in chosen,
        }
        for e in config_routed_choices(account)
    ]


@app.post("/api/me/subnets")
def api_subnets_update(
    request: Request,
    subnet_id: list[int] = Form([]),
    config_id: int = Form(0),
):
    """Switches subnets on for one configuration.

    A subset of the account's grants is enough (unlike the exit order, a
    subnet is simply on or off); an empty list turns all of them off.
    """
    _, account = api_user(request)
    cl = api_config(account, config_id)
    with db() as conn:
        allowed = set(routed_grants(conn, int(account["id"])))
        wanted = {int(s) for s in subnet_id}
        if not wanted <= allowed:
            raise HTTPException(
                status_code=400,
                detail="the account does not grant all of these subnets",
            )
        write_routed_choice(conn, cl, wanted)
    audit(
        "user_subnets",
        f"{account['email']} {cl['name']} {' '.join(str(s) for s in sorted(wanted))} via=api",
    )
    apply_routing()
    chosen = {e["id"] for e in config_routed_exits(cl)}
    return {
        "ok": True,
        "subnets": [
            {"id": e["id"], "name": e["name"], "enabled": e["id"] in chosen}
            for e in config_routed_choices(account)
        ],
    }


@app.get("/status.json")
def status_json(request: Request, overview: bool = False):
    """Live numbers for the page scripts.

    The pages render everything server-side; this endpoint only feeds the
    ticker that updates handshakes, traffic and exit health in place, so the
    browse does not reload and lose scroll, focus or an open <details>.
    """
    token = request.cookies.get(COOKIE)
    data = session_data(token)
    if not data or not session_alive(data):
        raise HTTPException(status_code=401, detail="sign in again")
    role = data.get("role")
    account = None
    if role == "user":
        account = account_row(int(data.get("uid", 0)))
        if (not account or not account["enabled"]
                or account["token_version"] != data.get("tv")):
            raise HTTPException(status_code=401, detail="account disabled")
    elif role != "admin":
        raise HTTPException(status_code=401, detail="sign in again")

    c = cfg()
    status, status_fresh = routing_status()
    live = iface_dump(c["iface"])["peers"]
    now = int(time.time())
    rows = account_configs(int(account["id"])) if account else config_rows()
    views = [config_view(cl, live, now=now) for cl in rows]
    shared = shared_internet_configs(rows)
    exit_rows_all = exits_rows()
    exits = {
        e["iface"]: {
            "name": e["name"],
            "comment": e["comment"],
            "country": e["country"],
            "enabled": bool(e["enabled"]),
            "mode": e["mode"],
            "alive": (status.get("exits") or {}).get(e["iface"], {}).get("alive"),
            "degraded": bool((status.get("exits") or {}).get(e["iface"], {}).get("degraded")),
            "rtt_ms": (status.get("exits") or {}).get(e["iface"], {}).get("rtt_ms"),
            "last_ok": (status.get("exits") or {}).get(e["iface"], {}).get("last_ok", 0),
        }
        for e in exit_rows_all
    }
    current = status.get("clients") or {}
    health = {}
    if role == "admin":
        health["exit_usage"] = exit_usage(rows, status, shared) if status_fresh else {}
        active = run_dir("active-exit") if status_fresh else None
        health["global_exit"] = active
        health["global_pin"] = setting("manual_exit") or ""
        health["exit_targets"] = {
            iface: entry.get("targets") or {}
            for iface, entry in (status.get("exits") or {}).items()
        }
        known = {e["iface"]: e for e in exit_rows_all}
        admin_routes = {
            cl["ip"]: admin_config_route(cl, view, status, status_fresh, known, cl["id"] in shared)
            for cl, view in zip(rows, views)
        }
    if overview and role == "admin":
        health["overview"] = overview_health(
            [exit_view(e, status, active) for e in exit_rows_all], status_fresh,
        )
    return {
        **health,
        "ts": now,
        "status_fresh": status_fresh,
        "active": status.get("active"),
        "online": sum(1 for v in views if v["online"]),
        "rx": sum(v["rx"] for v in views),
        "tx": sum(v["tx"] for v in views),
        "exits_alive": sum(1 for e in exits.values() if e["alive"]),
        "exits_total": len(exits),
        "configs_total": len(views),
        "exits": exits,
        "configs": {
            v["ip"]: {
                "name": v["name"],
                "enabled": v["enabled"],
                "handshake": v["handshake"],
                "rx": v["rx"],
                "tx": v["tx"],
                "iface": ((status.get("active") or "") if v["id"] in shared
                          else current.get(v["ip"], "")),
                **({"admin_route": admin_routes[v["ip"]]} if role == "admin" else {}),
                "diagnosis": configuration_diagnosis(
                    v, status, now, v["id"] in shared
                ),
            }
            for v in views
        },
    }


# ---------------------------------------------------------------- presets

def _preset_fields(name: str, description: str, cidrs: str,
                   source_kind: str, source_value: str):
    """Normalized form fields, or an error message for the redirect."""
    name = (name or "").strip()
    description = (description or "").strip()
    source_kind = (source_kind or "").strip()
    source_value = (source_value or "").strip()
    if not name:
        return None, "name is required"
    if len(name) > 64:
        return None, "name: up to 64 characters"
    if len(description) > 240:
        return None, "description: up to 240 characters"
    error = presets.validate_source(source_kind, source_value)
    if error:
        return None, error
    parsed = presets.parse_cidr_text(cidrs or "")
    if not source_kind and not parsed:
        return None, "add at least one IPv4 prefix, or choose a source"
    if parsed:
        errors = presets.validate_cidrs(parsed)
        if errors:
            return None, "; ".join(errors)
    return {
        "name": name,
        "description": description,
        "source_kind": source_kind,
        "source_value": source_value,
        "cidrs": ",".join(parsed),
    }, None


def _personal_errors(values: dict) -> list[str]:
    """Ranges an account may not put into its own preset."""
    c = cfg()
    return presets.validate_personal(
        presets.cidr_list(values["cidrs"]),
        c.get("clients_net", ""), c.get("net", ""),
    )


def _read_icon(icon: UploadFile | None) -> tuple[bytes | None, str | None]:
    """The uploaded image, or an error message for the redirect."""
    if icon is None or not icon.filename:
        return None, None
    data = icon.file.read(presets.ICON_MAX_BYTES + 1)
    error = presets.validate_icon(data)
    if error:
        return None, error
    return data, None


@app.get("/presets", response_class=HTMLResponse)
def presets_page(request: Request, err: str | None = None, ok: str | None = None):
    token = require_admin(request)
    with db() as conn:
        items = presets.rows(conn)
    return render_page(
        request, "presets.html", "presets",
        csrf=csrf(token), err=err, ok=ok, presets=items, now=int(time.time()),
    )


@app.get("/presets/{pid}", response_class=HTMLResponse)
def preset_page(request: Request, pid: int, err: str | None = None):
    token = require_admin(request)
    with db() as conn:
        item = presets.row(conn, pid)
    if not item:
        raise HTTPException(status_code=404)
    if item["account_id"] is not None:
        return RedirectResponse(
            "/presets?err=" + quote("personal presets are edited by their account"),
            status_code=303,
        )
    return render_page(
        request, "preset_edit.html", "presets",
        csrf=csrf(token), err=err, preset=item,
    )


@app.post("/presets/new")
def create_preset(
    request: Request,
    name: str = Form(""),
    description: str = Form(""),
    cidrs: str = Form(""),
    source_kind: str = Form(""),
    source_value: str = Form(""),
    icon: UploadFile | None = File(None),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    values, error = _preset_fields(name, description, cidrs,
                                   source_kind, source_value)
    if error:
        return RedirectResponse("/presets?err=" + quote(error), status_code=303)
    icon_data, icon_error = _read_icon(icon)
    if icon_error:
        return RedirectResponse("/presets?err=" + quote(icon_error),
                                status_code=303)
    with db() as conn:
        slug = presets.unique_slug(conn, presets.slugify(values["name"]))
        cur = conn.execute(
            "INSERT INTO route_presets (slug, name, description, kind, "
            "source_kind, source_value, cidrs, enabled, priority, created_at) "
            "VALUES (?, ?, ?, 'custom', ?, ?, ?, 1, 100, ?)",
            (slug, values["name"], values["description"],
             values["source_kind"], values["source_value"], values["cidrs"],
             datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )
        if icon_data:
            artwork, artwork_png = presets.save_icon(conn, slug, icon_data)
            conn.execute(
                "UPDATE route_presets SET icon = ?, icon_png = ? WHERE id = ?",
                (artwork, artwork_png, cur.lastrowid),
            )
    audit("preset_create", values["name"])
    return RedirectResponse("/presets?ok=" + quote("preset created"),
                            status_code=303)


@app.post("/presets/{pid}/edit")
def edit_preset(
    request: Request,
    pid: int,
    name: str = Form(""),
    description: str = Form(""),
    cidrs: str = Form(""),
    source_kind: str = Form(""),
    source_value: str = Form(""),
    icon: UploadFile | None = File(None),
    remove_icon: str = Form(""),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        item = presets.row(conn, pid)
    if not item:
        raise HTTPException(status_code=404)
    if item["account_id"] is not None:
        return RedirectResponse(
            "/presets?err=" + quote("personal presets are edited by their account"),
            status_code=303,
        )
    values, error = _preset_fields(name, description, cidrs,
                                   source_kind, source_value)
    if error:
        return RedirectResponse(f"/presets/{pid}?err=" + quote(error),
                                status_code=303)
    icon_data, icon_error = _read_icon(icon)
    if icon_error:
        return RedirectResponse(f"/presets/{pid}?err=" + quote(icon_error),
                                status_code=303)
    old_icon, old_png = item["icon"], item["icon_png"]
    source_changed = (values["source_kind"] != item["source_kind"]
                      or values["source_value"] != item["source_value"])
    with db() as conn:
        if source_changed:
            # The old prefixes belong to the old source: drop them until the
            # next refresh fills the new ones.
            conn.execute(
                "UPDATE route_presets SET name = ?, description = ?, "
                "source_kind = ?, source_value = ?, cidrs = '', fetched_at = 0, "
                "last_error = '' WHERE id = ?",
                (values["name"], values["description"], values["source_kind"],
                 values["source_value"], pid),
            )
        else:
            conn.execute(
                "UPDATE route_presets SET name = ?, description = ?, cidrs = ? "
                "WHERE id = ?",
                (values["name"], values["description"], values["cidrs"], pid),
            )
        if icon_data:
            artwork, artwork_png = presets.save_icon(conn, item["slug"],
                                                     icon_data)
            conn.execute(
                "UPDATE route_presets SET icon = ?, icon_png = ? WHERE id = ?",
                (artwork, artwork_png, pid),
            )
            presets.drop_icons(conn, old_icon, old_png)
        elif remove_icon:
            conn.execute(
                "UPDATE route_presets SET icon = '', icon_png = '' WHERE id = ?",
                (pid,),
            )
            presets.drop_icons(conn, old_icon, old_png)
    audit("preset_edit", values["name"])
    return RedirectResponse("/presets?ok=" + quote("preset updated"),
                            status_code=303)


@app.post("/presets/{pid}/toggle")
def toggle_preset(request: Request, pid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        item = presets.row(conn, pid)
        if not item:
            raise HTTPException(status_code=404)
        conn.execute("UPDATE route_presets SET enabled = ? WHERE id = ?",
                     (0 if item["enabled"] else 1, pid))
    audit("preset_toggle", f"{item['slug']} -> {1 - int(item['enabled'])}")
    return RedirectResponse("/presets", status_code=303)


@app.post("/presets/{pid}/delete")
def delete_preset(request: Request, pid: int, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        item = presets.row(conn, pid)
        if not item:
            raise HTTPException(status_code=404)
        if item["kind"] != "custom":
            return RedirectResponse(
                "/presets?err=" + quote("built-in presets cannot be deleted"),
                status_code=303,
            )
        conn.execute("DELETE FROM route_presets WHERE id = ?", (pid,))
        presets.drop_icons(conn, item["icon"], item["icon_png"])
    audit("preset_delete", item["slug"])
    return RedirectResponse("/presets?ok=" + quote("preset deleted"),
                            status_code=303)


@app.post("/presets/refresh")
def refresh_presets(request: Request, csrf_token: str = Form(...)):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    with db() as conn:
        updated, failed, errors = presets.refresh(conn)
    audit("presets_refresh", f"{updated} refreshed, {failed} failed")
    message = f"{updated} refreshed"
    if failed:
        message += f", {failed} failed: " + "; ".join(errors)[:300]
    return RedirectResponse("/presets?ok=" + quote(message), status_code=303)


# ---------------------------------------------------------------- journal

@app.get("/journal", response_class=HTMLResponse)
def journal_page(request: Request, action: str | None = None, page: int = 1):
    require_admin(request)
    per = 50
    page = max(1, page)
    where, params = "", []
    if action:
        where, params = "WHERE action = ?", [action]
    with db() as conn:
        total = conn.execute(f"SELECT count(*) FROM audit {where}", params).fetchone()[0]
        pages = max(1, (total + per - 1) // per)
        page = min(page, pages)
        events = conn.execute(
            f"SELECT ts, action, detail FROM audit {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per, (page - 1) * per],
        ).fetchall()
        actions = {r[0] for r in conn.execute("SELECT DISTINCT action FROM audit")}
    if action:
        actions.add(action)
    return render_page(
        request, "journal.html", "journal",
        events=events, actions=sorted(actions, key=lambda code: (audit_label(code).casefold(), code)),
        action=action or "",
        page=page, pages=pages, total=total,
    )


# ---------------------------------------------------------------- settings

@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, ok: str | None = None, err: str | None = None):
    token = require_admin(request)
    c = cfg()
    with db() as conn:
        accounts_n = conn.execute("SELECT count(*) FROM accounts").fetchone()[0]
        configs_n = conn.execute("SELECT count(*) FROM clients").fetchone()[0]
        exits_n = conn.execute("SELECT count(*) FROM exits").fetchone()[0]
        audits_n = conn.execute("SELECT count(*) FROM audit").fetchone()[0]
    db_size = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    states = services()
    return render_page(
        request, "settings.html", "settings",
        cfg=c, csrf=csrf(token), ok=ok, err=err,
        accounts_n=accounts_n, configs_n=configs_n, exits_n=exits_n,
        audits_n=audits_n, default_max_configs=setting("default_max_configs"),
        login_anonymous=setting("login_anonymous") == "1",
        db_size=db_size, system_services=SYSTEM_SERVICES,
        service_states={key: service_state(states.get(key)) for key in SYSTEM_SERVICES},
    )


@app.post("/settings/max-configs")
def settings_max_configs(
    request: Request,
    default_max_configs: str = Form(...),
    csrf_token: str = Form(...),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    try:
        value = int(default_max_configs)
    except ValueError:
        value = 0
    if value < 1:
        return RedirectResponse(
            "/settings?err=" + quote("the default limit must be at least 1"),
            status_code=303,
        )
    set_setting("default_max_configs", str(value))
    audit("settings_max_configs", str(value))
    return RedirectResponse("/settings?ok=default+limit+updated", status_code=303)


@app.post("/settings/login-anonymous")
def settings_login_anonymous(
    request: Request,
    csrf_token: str = Form(...),
    enabled: str = Form(""),
):
    token = require_admin(request)
    if not hmac.compare_digest(csrf_token, csrf(token)):
        raise HTTPException(status_code=400, detail="csrf")
    value = "1" if enabled else "0"
    set_setting("login_anonymous", value)
    audit("settings_login_anonymous", value)
    return RedirectResponse("/settings?ok=sign-in+page+updated", status_code=303)


# ---------------------------------------------------------------- cli

def cli_seed(path: str) -> None:
    init_db()
    c = cfg()
    server_key(c)
    data = json.loads(Path(path).read_text())
    clients_in = data if isinstance(data, list) else data.get("clients", [])
    exits_in = [] if isinstance(data, list) else data.get("exits", [])

    imported_exits = []
    with db() as conn:
        for item in exits_in:
            if conn.execute("SELECT 1 FROM exits WHERE name = ?", (item["name"],)).fetchone():
                continue
            iface = item.get("iface") or free_iface(conn)
            conn.execute(
                "INSERT INTO exits (name, iface, priority, enabled, conf, created_at, mode, routes, dns) "
                "VALUES (?, ?, ?, 1, ?, ?, 'internet', '', '')",
                (item["name"], iface, int(item.get("priority", 10)), item["conf"],
                 datetime.now(timezone.utc).isoformat(timespec="seconds")),
            )
            imported_exits.append({"name": item["name"], "iface": iface})

    for item in imported_exits:
        audit("exit_imported", f"{item['name']} {item['iface']}")
        row = next((r for r in exits_rows() if r["name"] == item["name"]), None)
        if row:
            apply_exit(c, row)

    imported = []
    with db() as conn:
        for item in clients_in:
            if conn.execute("SELECT 1 FROM clients WHERE name = ?", (item["name"],)).fetchone():
                continue
            conn.execute(
                "INSERT INTO clients (name, ip, public_key, private_key, preshared_key, enabled, created_at) "
                "VALUES (?, ?, ?, ?, ?, 1, ?)",
                (
                    item["name"], item["ip"], item["public_key"], item["private_key"],
                    item.get("preshared_key") or genpsk(),
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                ),
            )
            imported.append(item)
    for item in imported:
        audit("client_imported", f"{item['name']} {item['ip']}")
    apply_conf(c)
    print(f"imported {len(imported)} clients, {len(imported_exits)} exits")


def cli_conf(name: str) -> None:
    init_db()
    c = cfg()
    with db() as conn:
        cl = conn.execute("SELECT * FROM clients WHERE name = ?", (name,)).fetchone()
    if not cl:
        sys.exit("no such client")
    print(config_conf(c, cl), end="")


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] == "serve":
        import uvicorn
        init_db()
        c = cfg()
        server_key(c)
        # On a fresh install awg0.conf does not exist yet — render and start it.
        try:
            apply_conf(c)
        except Exception as exc:
            print(f"awg0: {exc}", flush=True)
        apply_routing()
        uvicorn.run(
            "app:app",
            host=c["listen"]["host"],
            port=c["listen"]["port"],
            ssl_certfile=c["tls"]["cert"],
            ssl_keyfile=c["tls"]["key"],
            access_log=False,
            server_header=False,
            app_dir=str(BASE),
        )
    elif sys.argv[1] == "sync":
        init_db()
        apply_conf(cfg())
        print("awg0 updated")
    elif sys.argv[1] == "seed" and len(sys.argv) == 3:
        cli_seed(sys.argv[2])
    elif sys.argv[1] == "conf" and len(sys.argv) == 3:
        cli_conf(sys.argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
