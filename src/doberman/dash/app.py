"""Starlette app factory for the local dashboard (D1 skeleton + D2 feed/stats).

Binds to ``127.0.0.1`` only; the ``doberman dash`` CLI command hands in a
per-run bearer token generated with ``secrets.token_urlsafe(32)``. ``GET /``
(the inline HTML shell) carries no data and is served without auth; every
``/api/*`` route requires ``Authorization: Bearer <token>``, checked with
``hmac.compare_digest`` (constant-time, avoids a timing side-channel), else
401. No cookies are ever set - there is no CSRF surface.

This module (and the ``doberman.dash`` package) is only ever imported lazily
from the ``dash`` CLI command, never at module scope elsewhere, so ``import
doberman`` and the rest of the CLI keep working with the optional ``dash``
extra (``starlette``, ``uvicorn``) not installed - see
``tests/unit/test_dash_serve.py`` and the import-linter contract forbidding
the policy core from importing ``doberman.dash``.

D2 adds two READ-ONLY surfaces, both serving only already-redacted data (the
decision log is redacted at write time - see ``doberman.storage.log``):

* ``GET /api/stats`` - verdict counts, top reason codes, secret/taint event
  count, current mode + effective enforcement. Bearer token via header only.
* ``GET /api/feed`` - a Server-Sent Events stream: recent rows as backfill,
  then newly-written rows as they land. Browser ``EventSource`` cannot set
  request headers, so this route ALSO accepts the token as ``?token=``,
  compared in constant time exactly like the header - sound here because the
  server is loopback-only and the token is single-use per run (see
  ``_feed_token_matches``).

D3 adds the interactive AUTH approve/deny queue, mediated ENTIRELY through the
local SQLite ``pending_approvals`` table (:mod:`doberman.storage.approvals`) -
never HTTP into the decision path:

* ``GET /api/pending`` - unexpired rows still awaiting a decision. Same
  allow-listed, redaction-safe vocabulary as the D2 feed (action type, risk,
  reason codes, the human explanation, path *class*, tier) plus the host
  session id (null for proxy rows or a malformed id) - never a raw
  target/argument/secret. Bearer token via header only (no query-param
  fallback - this route isn't consumed by ``EventSource``).
* ``POST /api/resolve/{id}`` - body ``{"decision": "approved"|"denied",
  "totp_code": <str, optional>}``. Resolves the row via the same race-safe,
  single-use ``UPDATE ... WHERE status='pending'`` :func:`doberman.storage.
  approvals.resolve` used everywhere else; an already-resolved or expired row
  -> 409. The dash server NEVER verifies the TOTP code itself - it only rides
  along on the row back to the ``DashboardPrompter`` polling it on the
  decision-path side, which feeds it through the EXISTING
  :func:`doberman.auth.totp.verify`.

D5 (polish) layers verdict/risk color badges, a mode + enforcement header bar,
and CSS-only empty states onto this same inline shell - the dark-by-default
palette is formalized as CSS custom properties. Still no build toolchain, no
new endpoints, no change to auth/redaction/decision-path behavior.

D6 lets the strictness mode itself be changed from the dashboard: ``GET
/api/mode`` reports the current mode + the four valid names; ``POST
/api/mode`` (body ``{"mode": <name>, "code"?: <str>}``) sets it. This goes
through the SAME chokepoint as ``doberman mode``/``doberman setup`` -
:func:`doberman.policy.drift.apply_mode_change` - so raising strictness stays
frictionless and lowering it is gated behind the same possession factor (TOTP
if enrolled, else the Doberman password), recorded in the same append-only
ledger. Exactly like ``/api/resolve``, the dash server NEVER verifies the code
itself - ``code`` rides through opaquely to the existing gate, which performs
the real verification.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import html
import json
from collections.abc import AsyncIterator
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from doberman import __version__
from doberman.branding import DASH_MARK_PNG_B64
from doberman.config import load_mode
from doberman.dash.stats import build_stats, reason_codes
from doberman.explain import REASON_DESCRIPTIONS, headline, template_explanation
from doberman.policy.drift import apply_mode_change
from doberman.policy.modes import SecurityMode
from doberman.storage import approvals
from doberman.storage.log import exportable_session_id, read_decisions, read_decisions_since

#: Tiers whose challenge requires a TOTP code (mirrors
#: ``LocalAuthProvider._run_tier``'s ``two_factor``/``role_elevation`` branch).
_TOTP_TIERS = frozenset({"two_factor", "role_elevation"})

_BEARER_PREFIX = "Bearer "
#: The local companion contract major (docs/COMPANION-CONTRACT.md); a rename, removal or
#: meaning change on a pinned surface bumps it, an addition does not.
COMPANION_CONTRACT = 1
#: Additive capability names served on ``/api/health``, so a consumer feature-detects.
COMPANION_FEATURES = ("pending", "resolve", "session_id", "needs_totp")
#: Rows sent immediately on `/api/feed` connect, oldest-first, before live polling starts.
_FEED_BACKFILL_LIMIT = 50
#: Default poll interval for new rows; overridable per `create_app` call (tests use a
#: much shorter one so the feed test doesn't wait on the wall clock).
_FEED_POLL_INTERVAL_S = 1.0

#: One hand-written page (``page.html``) with no build step and no external request: the
#: mark and the two fonts are inlined when it is rendered.
_DASH_DIR = Path(__file__).parent
_HTML_SHELL = (_DASH_DIR / "page.html").read_text(encoding="utf-8")


def _font_b64(name: str) -> str:
    return base64.b64encode((_DASH_DIR / "fonts" / name).read_bytes()).decode("ascii")


def _unauthorized() -> JSONResponse:
    return JSONResponse({"error": "unauthorized"}, status_code=401)


def _token_matches(request: Request, token: str) -> bool:
    header = request.headers.get("authorization", "")
    if not header.startswith(_BEARER_PREFIX):
        return False
    supplied = header[len(_BEARER_PREFIX) :]
    return hmac.compare_digest(supplied, token)


def _feed_token_matches(request: Request, token: str) -> bool:
    """Auth check for ``/api/feed`` only: header OR ``?token=`` query param.

    Browser ``EventSource`` cannot set custom request headers, so the header
    check alone would lock the dashboard's own feed UI out of its own feed.
    Accepting the token as a query param here is sound specifically because:
    the server is bound to 127.0.0.1 only (never reachable off-box), and the
    token is a fresh, single-run secret (not a long-lived credential) - so a
    query-string leak (proxy logs, shell history) has a narrow blast radius
    scoped to one local dashboard session. Still constant-time compared.
    """
    if _token_matches(request, token):
        return True
    supplied = request.query_params.get("token", "")
    return hmac.compare_digest(supplied, token)


def _project_display_name(repo_root: str) -> str:
    """The folder name of ``repo_root``, for telling dashboards apart.

    Each ``doberman dash`` run is scoped to one repo (``--path``, default
    cwd) - see :func:`create_app`. Resolving before taking ``.name`` handles
    both a relative ``"."`` and a path with a trailing slash; falls back to
    the resolved path itself for the rare case that has no name component
    (e.g. ``repo_root="/"``).
    """
    resolved = Path(repo_root).resolve()
    return resolved.name or str(resolved)


def _js_string_literal(value: str) -> str:
    """Encode ``value`` as a JS string literal, safe inside a ``<script>`` body.

    ``json.dumps`` alone escapes quotes/backslashes but leaves ``<``, ``>``,
    and ``&`` untouched - a value containing ``</script>`` would prematurely
    close the enclosing script element, since the HTML tokenizer looks for
    that literal byte sequence regardless of JS string context. Escaping
    those three characters as unicode escapes closes that off entirely
    (the same pattern used to embed untrusted JSON inside inline scripts
    elsewhere), which matters here because the project name is a filesystem
    folder name, not a value Doberman controls.
    """
    encoded = json.dumps(value)
    return encoded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _js_json_literal(value: object) -> str:
    """Encode any JSON-able ``value`` as a raw (unquoted) JS object/array literal.

    Same ``</script>``-breakout escaping as :func:`_js_string_literal`, but for a
    value embedded directly as JS source (e.g. ``var X = <this>;``) rather than
    wrapped in a JS string literal.
    """
    encoded = json.dumps(value, sort_keys=True)
    return encoded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _render_shell(repo_root: str) -> str:
    project = _project_display_name(repo_root)
    page_title = f"{project} - Doberman Dashboard"
    return (
        _HTML_SHELL.replace("%%DASH_PAGE_TITLE%%", html.escape(page_title))
        .replace("%%DASH_PROJECT_NAME%%", html.escape(project))
        .replace("%%DASH_MARK_PNG_B64%%", DASH_MARK_PNG_B64)
        .replace("%%DASH_FONT_SANS_B64%%", _font_b64("archivo-latin.woff2"))
        .replace("%%DASH_FONT_MONO_B64%%", _font_b64("jetbrains-mono-latin.woff2"))
        .replace("%%DASH_JS_TITLE_JSON%%", _js_string_literal(page_title))
        .replace("%%DASH_REASON_DESCRIPTIONS_JSON%%", _js_json_literal(REASON_DESCRIPTIONS))
    )


def _make_index_route(repo_root: str) -> Route:
    shell = _render_shell(repo_root)

    async def index(request: Request) -> Response:
        # No auth: the shell carries no data, only the JS that reads the
        # token back out of its own URL and calls the authenticated API
        # routes.
        return HTMLResponse(shell)

    return Route("/", index)


def _make_health_route(token: str) -> Route:
    async def health(request: Request) -> Response:
        if not _token_matches(request, token):
            return _unauthorized()
        return JSONResponse(
            {
                "status": "ok",
                "contract": COMPANION_CONTRACT,
                "doberman": __version__,
                "features": list(COMPANION_FEATURES),
            }
        )

    return Route("/api/health", health)


def _make_stats_route(token: str, repo_root: str) -> Route:
    async def stats(request: Request) -> Response:
        if not _token_matches(request, token):
            return _unauthorized()
        return JSONResponse(await build_stats(repo_root))

    return Route("/api/stats", stats)


def _feed_row(row: dict) -> dict:
    """The ONLY fields the feed ever serializes.

    ``row`` comes from :func:`doberman.storage.log.read_decisions`/
    ``read_decisions_since``, already redacted at write time (path *class*,
    not a raw path; no raw arguments; no secrets). This picks a further
    subset - e.g. ``auth_result``/``action_id``/``entity_id`` are dropped even
    though they're on the row.

    ``session_id`` (the host's opaque session id), ``agent_role``,
    ``auth_path`` (a closed enum) and ``human_confirmed`` (1/0/NULL, passed
    through as stored, the same as ``log --jsonl``) let a companion UI group
    rows by the session that made them and tell who resolved an AUTH. The
    host sends ``session_id`` as free text, so it goes out only when it has an
    id's shape (:func:`doberman.storage.log.exportable_session_id`), else
    null; a row that never recorded a field sends null too.

    ``risk`` and ``source_context`` are included (beyond what the TUI's
    5-column table shows) because a PASS row for a non-path action (e.g.
    ``shell_exec``, which carries no ``target_path_class``) otherwise renders
    with no signal at all beyond the verdict and action type - both fields
    are already redaction-safe classifications, never a raw target/argument.

    ``explanation`` (CLAUDE.md #9 - every BLOCK/AUTH carries a human
    explanation) is populated via :func:`doberman.explain.template_explanation`
    for BLOCK/AUTH rows only, and left empty for PASS - a PASS row needs no
    "why", and skipping it keeps the SSE payload small on the (usually
    dominant) common case. ``with_reasons=False`` because the feed's own
    glossed ``gloss-list`` (built client-side from ``reason_codes`` below)
    already carries the reason codes - the "Reasons: ..." clause would just
    say it twice.

    ``headline`` (round 6) is a short, reason-first fragment
    (:func:`doberman.explain.headline`, e.g. "Recursive delete blocked -
    shell_exec") the feed shows as the row's COLLAPSED primary line, so eight
    consecutive BLOCKs no longer all read as the identical opening sentence
    until expanded - the full ``explanation`` only shows once a row is
    expanded. Same BLOCK/AUTH-only gating as ``explanation``.
    """
    verdict = row.get("final_verdict")
    show_why = verdict in ("BLOCK", "AUTH")
    return {
        "id": row.get("id"),
        "ts": row.get("ts"),
        "verdict": verdict,
        "action_type": row.get("action_type"),
        "target_path_class": row.get("target_path_class"),
        "risk": row.get("risk"),
        "source_context": row.get("source_context"),
        "reason_codes": reason_codes(row),
        "headline": headline(row) if show_why else "",
        "explanation": template_explanation(row, with_reasons=False) if show_why else "",
        "session_id": exportable_session_id(row.get("session_id")),
        "agent_role": row.get("agent_role"),
        "auth_path": row.get("auth_path"),
        "human_confirmed": row.get("human_confirmed"),
    }


def _sse_event(row: dict) -> str:
    return f"event: decision\ndata: {json.dumps(_feed_row(row))}\n\n"


def _make_feed_route(
    token: str,
    repo_root: str,
    *,
    poll_interval: float = _FEED_POLL_INTERVAL_S,
    max_polls: int | None = None,
    backfill_limit: int = _FEED_BACKFILL_LIMIT,
) -> Route:
    async def feed(request: Request) -> Response:
        if not _feed_token_matches(request, token):
            return _unauthorized()

        async def event_stream() -> AsyncIterator[str]:
            # Backfill: most recent `backfill_limit` rows, oldest first, so
            # the feed reads top-to-bottom in the order things happened.
            backfill = await read_decisions(repo_root, limit=backfill_limit)
            backfill.reverse()
            last_id = 0
            for row in backfill:
                last_id = max(last_id, row.get("id") or 0)
                yield _sse_event(row)

            # Live poll: cursor-based "what's new since the last id I sent".
            # `max_polls=None` (production) polls forever - a real ASGI
            # server streams each yield to the socket incrementally. Tests
            # pass a small bound instead: both starlette.testclient.TestClient
            # and httpx.ASGITransport fully await this generator to
            # completion before handing back any response bytes, so an
            # unbounded loop would hang a test forever rather than merely
            # "not stream incrementally" - bounding it is what makes the
            # route testable at all without a real socket.
            polls = 0
            while max_polls is None or polls < max_polls:
                await asyncio.sleep(poll_interval)
                new_rows = await read_decisions_since(repo_root, last_id)
                for row in new_rows:
                    last_id = max(last_id, row.get("id") or 0)
                    yield _sse_event(row)
                polls += 1

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    return Route("/api/feed", feed)


def _pending_row(row: dict) -> dict:
    """The ONLY fields ``/api/pending`` ever serializes for one queued approval.

    ``row`` comes from :func:`doberman.storage.approvals.list_pending` /
    ``get_pending`` - already redaction-safe at write time (path *class*, the
    human explanation string, reason-code/tier/risk/action-type CLASSES). This
    is a further allow-list on top: ``decision``/``totp_code`` are the
    resolution's own write-side fields and are never echoed back out.
    ``session_id`` is checked again here, as the feed does, so a row written
    by anything but the prompter still cannot export a path or credential.
    """
    return {
        "id": row.get("id"),
        "created_at": row.get("created_at"),
        "expires_at": row.get("expires_at"),
        "tier": row.get("tier"),
        "action_type": row.get("action_type"),
        "risk": row.get("risk"),
        "reason_codes": row.get("reason_codes") or [],
        "explanation": row.get("explanation"),
        "target_path_class": row.get("target_path_class"),
        "needs_totp": row.get("tier") in _TOTP_TIERS,
        "session_id": exportable_session_id(row.get("session_id")),
    }


def _make_pending_route(token: str, repo_root: str) -> Route:
    async def pending(request: Request) -> Response:
        if not _token_matches(request, token):
            return _unauthorized()
        rows = await approvals.list_pending(repo_root=repo_root)
        return JSONResponse([_pending_row(row) for row in rows])

    return Route("/api/pending", pending)


def _make_resolve_route(token: str, repo_root: str) -> Route:
    async def resolve(request: Request) -> Response:
        if not _token_matches(request, token):
            return _unauthorized()
        approval_id = request.path_params["approval_id"]
        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        decision = body.get("decision")
        if decision not in ("approved", "denied"):
            return JSONResponse({"error": "decision must be 'approved' or 'denied'"}, 400)
        totp_code = body.get("totp_code")
        won = await approvals.resolve(
            approval_id,
            decision=decision,
            totp_code=totp_code if isinstance(totp_code, str) else None,
            repo_root=repo_root,
        )
        if not won:
            return JSONResponse({"error": "already resolved or expired"}, status_code=409)
        return JSONResponse({"status": "resolved"})

    return Route("/api/resolve/{approval_id}", resolve, methods=["POST"])


class _ModeChangePrompter:
    """Non-interactive :class:`~doberman.auth.challenge.Prompter` for ``POST /api/mode``.

    The POST request itself is the human's confirmation (they explicitly chose
    a new mode in the UI), so ``confirm`` always succeeds; ``read_code`` returns
    the possession-factor code the request body carried, or raises if none was
    supplied - the ``Prompter`` protocol requires a raise on no-input so the gate
    treats a missing code as a denial (fail closed), never as an empty-but-valid
    answer. Mirrors ``/api/resolve``: this module never verifies the code, only
    carries it opaquely to :func:`doberman.policy.drift.apply_mode_change`.
    """

    def __init__(self, code: str | None) -> None:
        self._code = code

    def confirm(self, message: str) -> bool:
        return True

    def read_code(self, message: str) -> str:
        if not self._code:
            raise ValueError("no possession-factor code supplied")
        return self._code


def _make_mode_route(token: str, repo_root: str) -> Route:
    async def mode_route(request: Request) -> Response:
        if not _token_matches(request, token):
            return _unauthorized()

        if request.method == "GET":
            return JSONResponse(
                {"mode": load_mode(repo_root), "modes": [m.value for m in SecurityMode]}
            )

        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        name = body.get("mode")
        if not isinstance(name, str) or not name:
            return JSONResponse({"error": "mode is required"}, status_code=400)
        code = body.get("code")

        try:
            saved = await apply_mode_change(
                name,
                repo_root,
                "doberman dashboard",
                prompter=_ModeChangePrompter(code if isinstance(code, str) else None),
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        if saved is None:
            return JSONResponse({"error": "mode change denied"}, status_code=403)
        return JSONResponse({"mode": saved})

    return Route("/api/mode", mode_route, methods=["GET", "POST"])


def create_app(
    token: str,
    repo_root: str = ".",
    *,
    feed_poll_interval: float = _FEED_POLL_INTERVAL_S,
    feed_max_polls: int | None = None,
) -> Starlette:
    """Build the dashboard's Starlette app, bound to one per-run ``token``.

    ``GET /`` is unauthenticated (no data). Every ``/api/*`` route requires
    the bearer token, checked in constant time (``/api/feed`` also accepts it
    as ``?token=`` - see :func:`_feed_token_matches`). ``repo_root`` is the
    repo the dash was launched in - the same root every stats/feed read is
    scoped to. ``feed_poll_interval``/``feed_max_polls`` exist so tests can
    bound and speed up the feed's live-poll loop; production leaves both at
    their defaults (real interval, unbounded).
    """
    routes = [
        _make_index_route(repo_root),
        _make_health_route(token),
        _make_stats_route(token, repo_root),
        _make_feed_route(
            token, repo_root, poll_interval=feed_poll_interval, max_polls=feed_max_polls
        ),
        _make_pending_route(token, repo_root),
        _make_resolve_route(token, repo_root),
        _make_mode_route(token, repo_root),
    ]
    return Starlette(routes=routes)
