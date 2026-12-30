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

# shortcut: one inline page, no build toolchain.
_HTML_SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%%DASH_PAGE_TITLE%%</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" id="favicon" type="image/png" href="data:image/png;base64,%%DASH_MARK_PNG_B64%%">
<style>
  :root {
    color-scheme: dark light;
    --ink-0: oklch(13% 0.008 55);
    --ink-1: oklch(22% 0.011 55);
    --ink-2: oklch(27% 0.012 55);
    --ink-3: oklch(33% 0.013 55);
    --rule: oklch(56% 0.016 55);
    --rule-2: oklch(52% 0.016 55);
    --fg: oklch(96% 0 0);
    --fg-2: oklch(82% 0.004 55);
    /* 66%, not 64%: --fg-3 on the feed row's :hover background (--ink-2, the
       lightest dark-mode ink step) measured 4.48:1 at 64% - just under the
       4.5:1 body-text floor. 66% clears it with margin (~4.85:1) while
       staying visually "muted" against --fg/--fg-2. */
    --fg-3: oklch(66% 0.006 55);
    --tan: oklch(74% 0.140 58);
    --tan-hi: oklch(84% 0.150 64);
    --mono: ui-monospace, "SF Mono", Consolas, monospace;
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    --pass: oklch(76% 0.16 152);
    --pass-bg: oklch(76% 0.16 152 / 10%);
    --auth: oklch(82% 0.155 78);
    --auth-bg: oklch(82% 0.155 78 / 10%);
    --block: oklch(66% 0.205 26);
    --block-bg: oklch(66% 0.205 26 / 10%);
    --neutral: var(--fg-3);
    --neutral-bg: oklch(64% 0.006 55 / 10%);
    /* FM.2: a dedicated color for an ambient-monitor alert badge - distinct
       from pass/auth/block so it can never be mistaken for a live
       enforcement outcome (see doberman.render.AMBIENT_ALERT_WORD, the same
       "no output may read as blocked" rule this mirrors). */
    --ambient: oklch(74% 0.19 328);
    --ambient-bg: oklch(74% 0.19 328 / 10%);
    --r-sm: 8px;
    --r: 10px;
    --r-lg: 12px;
    --d: 140ms ease-out;
    --shadow-card: 0 6px 20px -10px oklch(0% 0 0 / 55%);
    /* Four-step type scale (12/14/16/20px against the 16px root default) -
       every adjacent step is >=1.14x the one below it, so nothing reads as
       an arbitrary in-between size. */
    --fs-1: .75rem;
    --fs-2: .875rem;
    --fs-3: 1rem;
    --fs-4: 1.25rem;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --ink-0: #eaecee; --ink-1: #ffffff; --ink-2: #dfe2e5; --ink-3: #d2d6da;
      --rule: #707478; --rule-2: #7c8084;
      --fg: #15181d; --fg-2: #2f353c; --fg-3: #48515b;
      --tan: #6b4a1f; --tan-hi: #52380f;
      --pass: #116329;  --pass-bg: rgba(17, 99, 41, .12);
      --auth: #7d5200;  --auth-bg: rgba(125, 82, 0, .12);
      --block: #a40e26; --block-bg: rgba(164, 14, 38, .12);
      --neutral: #424a53; --neutral-bg: rgba(66, 74, 83, .12);
      --ambient: #9c1f7a; --ambient-bg: rgba(156, 31, 122, .12);
      --shadow-card: 0 6px 20px -10px oklch(0% 0 0 / 18%);
    }
  }
  /* Manual theme toggle (#theme-toggle-btn below): an attribute selector on
     :root beats a bare :root inside @media regardless of source order, so
     an explicit choice always wins over the OS preference in both
     directions. No attribute at all (the default) leaves the OS in charge. */
  :root[data-theme="light"] {
    color-scheme: light;
    --ink-0: #eaecee; --ink-1: #ffffff; --ink-2: #dfe2e5; --ink-3: #d2d6da;
    --rule: #707478; --rule-2: #7c8084;
    --fg: #15181d; --fg-2: #2f353c; --fg-3: #48515b;
    --tan: #6b4a1f; --tan-hi: #52380f;
    --pass: #116329;  --pass-bg: rgba(17, 99, 41, .12);
    --auth: #7d5200;  --auth-bg: rgba(125, 82, 0, .12);
    --block: #a40e26; --block-bg: rgba(164, 14, 38, .12);
    --neutral: #424a53; --neutral-bg: rgba(66, 74, 83, .12);
    --ambient: #9c1f7a; --ambient-bg: rgba(156, 31, 122, .12);
    --shadow-card: 0 6px 20px -10px oklch(0% 0 0 / 18%);
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --ink-0: oklch(13% 0.008 55); --ink-1: oklch(22% 0.011 55);
    --ink-2: oklch(27% 0.012 55); --ink-3: oklch(33% 0.013 55);
    --rule: oklch(56% 0.016 55); --rule-2: oklch(52% 0.016 55);
    --fg: oklch(96% 0 0); --fg-2: oklch(82% 0.004 55); --fg-3: oklch(66% 0.006 55);
    --tan: oklch(74% 0.140 58); --tan-hi: oklch(84% 0.150 64);
    --pass: oklch(76% 0.16 152); --pass-bg: oklch(76% 0.16 152 / 10%);
    --auth: oklch(82% 0.155 78); --auth-bg: oklch(82% 0.155 78 / 10%);
    --block: oklch(66% 0.205 26); --block-bg: oklch(66% 0.205 26 / 10%);
    --neutral: var(--fg-3); --neutral-bg: oklch(64% 0.006 55 / 10%);
    --ambient: oklch(74% 0.19 328); --ambient-bg: oklch(74% 0.19 328 / 10%);
    --shadow-card: 0 6px 20px -10px oklch(0% 0 0 / 55%);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0;
  }
  body {
    margin: 0 auto; padding: 0 1.5rem 3rem; min-height: 100vh; max-width: 1080px;
    font: 14px/1.5 var(--font);
    background: var(--ink-0); color: var(--fg);
    -webkit-font-smoothing: antialiased;
  }
  ::selection { background: var(--auth); color: var(--ink-0); }
  :focus-visible {
    outline: 2px solid var(--tan-hi); outline-offset: 2px; border-radius: var(--r-sm);
  }
  h2 {
    font-family: var(--font); font-size: var(--fs-3); font-weight: 600; color: var(--fg);
    margin: 0;
  }
  h2:focus { outline: none; }
  section { margin-top: 1.5rem; }
  /* An author `display` otherwise outranks the UA's own [hidden] rule. */
  [hidden] { display: none !important; }
  button, input, select {
    font: inherit;
  }
  /* `opacity: 1` stops an engine's own translucency from diluting a token
     tuned to clear 4.5:1 on the --ink-2 input background in both themes. */
  ::placeholder { color: var(--fg-3); opacity: 1; }
  input { caret-color: var(--tan-hi); }
  button {
    cursor: pointer; min-height: 44px; min-width: 44px; padding: .5rem .9rem;
    display: inline-flex; align-items: center; justify-content: center; gap: .35rem;
    border-radius: var(--r-sm); border: 1px solid transparent; background: none; color: inherit;
    transition: background-color var(--d), border-color var(--d), color var(--d), filter var(--d);
  }
  button:disabled { opacity: .55; cursor: default; }
  input, select { min-height: 44px; }
  select { cursor: pointer; }
  .icon { width: 1rem; height: 1rem; flex: none; stroke: currentColor; stroke-width: 1.5; fill: none; }
  /* One row, at most 56px. Pinned so the guard state and the mode control stay
     reachable down a long feed. z-index stays below the scrim (14), the mode
     form (15) and the panels (20). */
  .topbar {
    display: flex; align-items: center; justify-content: space-between; gap: 1rem;
    height: 56px; border-bottom: 1px solid var(--rule-2);
    position: sticky; top: 0; z-index: 10; background: var(--ink-0);
  }
  .topbar.scrolled { box-shadow: 0 6px 12px -8px oklch(0% 0 0 / 35%); }
  .topbar-row1 { display: flex; align-items: center; gap: .9rem; min-width: 0; }
  .topbar-right { display: flex; align-items: center; gap: .4rem; flex: none; }
  .topbar-group { display: inline-flex; align-items: center; gap: .4rem; }
  .brand { display: inline-flex; align-items: center; gap: .6rem; min-width: 0; }
  .brand img { height: 28px; width: auto; flex: none; display: block; }
  .brand .word {
    font-family: var(--mono); font-weight: 700; font-size: var(--fs-3);
    letter-spacing: .06em; color: var(--tan);
  }
  .brand .project {
    font-family: var(--mono); font-weight: 600; font-size: var(--fs-2); color: var(--fg-2);
    padding-left: .6rem; border-left: 1px solid var(--rule);
    min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .status-pill {
    display: inline-flex; align-items: center; gap: .45rem; flex: none;
    font-size: var(--fs-1); font-weight: 600;
    padding: .3rem .7rem; border-radius: 999px; border: 1px solid var(--rule); color: var(--fg-2);
  }
  .status-pill .pip { width: .5rem; height: .5rem; border-radius: 50%; background: currentColor; flex: none; }
  .status-pill.ok .pip { color: var(--pass); }
  .status-pill.alert, .status-pill.warn { color: var(--auth); border-color: var(--auth); background: var(--auth-bg); }
  .status-pill.err { color: var(--block); border-color: var(--block); background: var(--block-bg); }
  .status-pill.alert .pip { animation: pulse 1.6s ease-in-out infinite; }
  @media (prefers-reduced-motion: reduce) { .status-pill.alert .pip { animation: none; } }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: .35; } }
  .conn-note { margin-top: .75rem; color: var(--block); font-size: var(--fs-2); }
  #mode-edit-btn {
    font-size: var(--fs-2); font-weight: 600; border-color: var(--rule); color: var(--fg);
  }
  #mode-edit-btn[aria-expanded="true"], #mode-edit-btn:hover { background: var(--neutral-bg); }
  #mode-badge, #enforcement-badge {
    font: inherit; padding: 0; background: none;
  }
  #mode-badge { color: var(--fg); }
  /* Ghost buttons: conveniences, so they carry no border. */
  #settings-btn, #shortcuts-btn, .sheet-btn {
    font-size: var(--fs-2); font-weight: 600; color: var(--fg-2);
  }
  #settings-btn:hover, #shortcuts-btn:hover, .sheet-btn:hover { background: var(--ink-2); color: var(--fg); }
  .badge {
    display: inline-flex; align-items: center; font-family: var(--mono);
    font-size: var(--fs-1); font-weight: 700; letter-spacing: .02em;
    padding: .15rem .45rem; border-radius: 5px; line-height: 1.4;
  }
  .badge, .status-pill { white-space: nowrap; }
  .badge-pass { color: var(--pass); background: var(--pass-bg); }
  .badge-auth { color: var(--auth); background: var(--auth-bg); }
  .badge-block { color: var(--block); background: var(--block-bg); }
  .badge-neutral { color: var(--neutral); background: var(--neutral-bg); }
  /* FM.2: an ambient-monitor alert (never actually enforced) - deliberately
     not pass/auth/block, so it can't be mistaken for a live outcome. */
  .badge-ambient { color: var(--ambient); background: var(--ambient-bg); }
  .badge-risk-low { color: var(--pass); background: var(--pass-bg); }
  .badge-risk-medium { color: var(--auth); background: var(--auth-bg); }
  .badge-risk-high, .badge-risk-critical { color: var(--block); background: var(--block-bg); }
  .empty-state {
    padding: 2rem 1.5rem; border: 1px dashed var(--rule); border-radius: var(--r);
    color: var(--fg-3); font-size: var(--fs-2); text-align: center;
  }
  #feed, #pending-list { list-style: none; }
  #feed:not(:empty) ~ #feed-empty { display: none; }
  #pending-list:not(:empty) ~ #pending-empty { display: none; }

  /* Waiting on you. The empty list takes no space, so the heading and the
     empty sentence share one line. */
  .waiting { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0 .9rem; }
  #pending-empty {
    padding: .4rem 0; border: none; text-align: left; font-size: var(--fs-1);
  }
  #pending-list { flex: 1 0 100%; min-width: 0; max-width: 100%; margin-top: .6rem; }
  #pending-list:empty { display: none; }
  #pending-list > li {
    padding: 1rem 1.25rem; margin-bottom: .75rem;
    border: 1px solid var(--auth); border-radius: var(--r-lg); background: var(--ink-1);
    font-size: var(--fs-2);
    animation: pending-arrive .2s ease-out both;
  }
  #pending-list > li.stale { opacity: .7; border-style: dashed; }
  #pending-list > li.expired {
    display: flex; flex-wrap: wrap; align-items: center; gap: .25rem .75rem;
    padding: .5rem .9rem; border-color: var(--rule-2); background: none;
  }
  #pending-list > li.expired > :not(.expired-part) { display: none; }
  #pending-list > li:not(.expired) > .expired-part { display: none; }
  .expired-text {
    flex: 1 1 14rem; min-width: 0; color: var(--fg-2);
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .expired-note { color: var(--fg-3); font-size: var(--fs-1); }
  @keyframes pending-arrive {
    from { opacity: 0; transform: translateY(-6px); }
    to { opacity: 1; transform: none; }
  }
  @media (prefers-reduced-motion: reduce) {
    #pending-list > li { animation: none; }
  }
  #pending-list .row-header { display: flex; align-items: center; gap: .3rem .6rem; flex-wrap: wrap; }
  #pending-list .row-header .detail { color: var(--fg-3); font-size: var(--fs-1); }
  #pending-list .row-header .session { font-family: var(--mono); color: var(--fg-2); }
  #pending-list .countdown {
    font-size: var(--fs-2); font-weight: 600; color: var(--auth);
    margin-left: auto; font-variant-numeric: tabular-nums;
  }
  /* The sentence is the card's largest element: it is what gets decided on. */
  #pending-list .row-explanation {
    margin: .6rem 0 .4rem; color: var(--fg); line-height: 1.5; max-width: 68ch;
    font-size: var(--fs-3); font-weight: 600; text-wrap: pretty; overflow-wrap: anywhere;
  }
  .card-context { margin-top: .6rem; color: var(--fg-2); font-size: var(--fs-1); }
  .card-context ul { list-style: none; margin-top: .25rem; }
  .card-context li { display: flex; align-items: center; gap: .5rem; padding: .15rem 0; }
  #pending-list .privacy-note { margin: .6rem 0 .9rem; color: var(--fg-3); font-size: var(--fs-1); }
  #pending-list .totp-label { display: block; color: var(--fg-2); font-size: var(--fs-1); margin: 0 0 .3rem; }
  #pending-list input {
    font-family: var(--mono); font-size: var(--fs-3); padding: .45rem .6rem; margin: 0 0 .75rem;
    letter-spacing: .12em; width: 9rem;
    background: var(--ink-0); color: var(--fg); border: 1px solid var(--rule); border-radius: var(--r-sm);
  }
  .card-actions { display: flex; flex-wrap: wrap; gap: .5rem; }
  /* Wide enough for "Confirm approve (5)", so arming one button never moves
     the other under the pointer. */
  .card-actions .approve, .card-actions .deny { min-width: 10.5rem; font-weight: 600; }
  /* Deny is the solid/primary action but in tan, not red - a filled red Deny
     read as "the dangerous button". --block stays reserved for verdict/risk
     badges and the mode form's downgrade Save. */
  #pending-list button.deny { background: var(--tan); border: 1px solid var(--tan); color: var(--ink-0); }
  #pending-list button.deny:hover:not(:disabled) { filter: brightness(1.15); }
  #pending-list button.approve { background: transparent; border: 1px solid var(--auth); color: var(--auth); }
  #pending-list button.approve:hover:not(:disabled) { background: var(--auth-bg); }
  #pending-list button.btn-copy { color: var(--fg-2); }
  #pending-list button.btn-copy:hover:not(:disabled) { background: var(--ink-2); color: var(--fg); }
  #pending-list .row-error { color: var(--block); font-size: var(--fs-2); margin-top: .5rem; }
  #pending-list .row-error:empty { display: none; }
  #pending-list .stale-note { color: var(--fg-2); font-size: var(--fs-1); margin-top: .5rem; }
  .row-done { color: var(--pass); font-weight: 600; margin-top: .5rem; }
  .retry-link {
    background: none; border: none; color: var(--tan-hi); text-decoration: underline;
    text-underline-offset: 2px; padding: 0 .25rem;
  }
  #feed-clear-filters-btn { min-height: 44px; min-width: 44px; }

  /* Sessions: one compact row per agent session, a filter for the feed below. */
  .section-head { display: flex; align-items: center; flex-wrap: wrap; gap: 0 .75rem; min-height: 44px; margin-bottom: .35rem; }
  .section-note { color: var(--fg-3); font-size: var(--fs-1); }
  #sessions-all-btn { margin-left: auto; }
  #sessions-list {
    list-style: none; border: 1px solid var(--rule-2); border-radius: var(--r); background: var(--ink-1);
    overflow: hidden;
  }
  #sessions-list > li + li { border-top: 1px solid var(--rule-2); }
  .session-row {
    width: 100%; border: 0; border-radius: 0; padding: 0 1rem; gap: 1rem;
    justify-content: flex-start; text-align: left; font-size: var(--fs-2);
  }
  .session-row:hover { background: var(--ink-2); }
  .session-row:focus-visible { outline-offset: -2px; }
  .session-row[aria-pressed="true"] { background: var(--ink-2); box-shadow: inset 0 0 0 1px var(--tan); }
  .session-id { font-family: var(--mono); font-weight: 600; min-width: 9rem; }
  .session-role { color: var(--fg-3); font-weight: 400; }
  .session-age { color: var(--fg-3); font-size: var(--fs-1); min-width: 8rem; }
  .session-ticks { display: inline-flex; gap: 3px; }
  .tick {
    width: 1.25rem; height: 1.25rem; border-radius: 4px;
    display: inline-flex; align-items: center; justify-content: center;
    font-family: var(--mono); font-size: var(--fs-1); font-weight: 700; line-height: 1;
  }
  .session-waiting { margin-left: auto; color: var(--auth); font-size: var(--fs-1); font-weight: 600; }
  #session-select { display: none; }

  /* Decisions */
  .feed-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: .6rem; margin: .25rem 0 .75rem; }
  .filter-chip-group { display: flex; gap: .4rem; flex-wrap: wrap; }
  .filter-chip {
    font-size: var(--fs-1); padding: .4rem .9rem;
    border: 1px solid var(--rule); border-radius: 999px; background: transparent; color: var(--fg-2);
  }
  .filter-chip:hover { background: var(--ink-2); color: var(--fg); }
  .filter-chip[data-verdict="BLOCK"], .filter-chip[data-verdict="AUTH"], .filter-chip[data-verdict="PASS"] {
    font-family: var(--mono);
  }
  .filter-chip[aria-pressed="true"] {
    background: var(--ink-3); border-color: var(--fg-3); color: var(--fg); font-weight: 600;
  }
  .filter-chip[data-verdict="BLOCK"][aria-pressed="true"] {
    background: var(--block-bg); border-color: var(--block); color: var(--block);
  }
  .filter-chip[data-verdict="AUTH"][aria-pressed="true"] {
    background: var(--auth-bg); border-color: var(--auth); color: var(--auth);
  }
  .filter-chip[data-verdict="PASS"][aria-pressed="true"] {
    background: var(--pass-bg); border-color: var(--pass); color: var(--pass);
  }
  #feed-filter, #feed-verdict-select, #session-select {
    font-size: var(--fs-2); padding: .5rem .8rem;
    border: 1px solid var(--rule); border-radius: var(--r-sm); background: var(--ink-2); color: var(--fg);
  }
  #feed-filter { flex: 1 1 10rem; min-width: 0; }
  #feed-verdict-select {
    display: none;
  }
  #feed-session-chip {
    font-size: var(--fs-1); font-weight: 600; border-color: var(--tan); color: var(--fg);
  }
  #feed-session-chip:hover { background: var(--ink-2); }
  #feed-count { color: var(--fg); font-size: var(--fs-2); align-self: center; }
  #feed-count:empty { display: none; }
  /* No height cap at any width: a scroller nested in the page's own scroll
     is a two-scrollbars trap. */
  #feed {
    border: 1px solid var(--rule-2); border-radius: var(--r); background: var(--ink-1);
  }
  #feed:empty { border: 0; }
  #feed > li {
    font-size: var(--fs-2);
    transition: background-color var(--d); scroll-margin: 64px 0 8px;
  }
  /* Between visible rows only: a filtered-out last row must not leave a line. */
  #feed > li:not([hidden]) ~ li:not([hidden]) { border-top: 1px solid var(--rule-2); }
  #feed > li:hover { background: var(--ink-2); }
  #feed > li.has-explanation { cursor: pointer; }
  #feed > li.active { background: var(--ink-2); }
  #feed > li:focus-visible, #feed > li.active:focus {
    outline: 2px solid var(--tan-hi); outline-offset: -2px;
  }
  #feed li .row-main { display: flex; align-items: center; gap: .75rem; min-height: 44px; padding: .4rem 1rem; }
  .row-verdict { flex: none; width: 3.75rem; }
  /* Collapsed: one line. The full sentence sits in .row-details. */
  #feed li .row-explanation {
    color: var(--fg); font-family: var(--font); font-size: var(--fs-2);
    min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  #feed li[aria-expanded="true"] .row-explanation { white-space: normal; overflow-wrap: anywhere; }
  #feed li .row-explanation.quiet { color: var(--fg-2); }
  .row-session, .row-outcome, .row-time { flex: none; color: var(--fg-3); font-size: var(--fs-1); }
  .row-session { margin-left: auto; width: 6.5rem; font-family: var(--mono); }
  .row-outcome { width: 9.5rem; color: var(--fg-2); }
  .row-time { width: 7.5rem; text-align: right; font-variant-numeric: tabular-nums; }
  .row-break { display: none; }
  .row-details { padding: 0 1rem .9rem 5.5rem; cursor: auto; }
  #feed li .row-explanation-full { color: var(--fg); line-height: 1.5; max-width: 68ch; }
  #feed li .detail {
    display: flex; flex-wrap: wrap; align-items: center; gap: .2rem .75rem;
    color: var(--fg-2); font-size: var(--fs-1); margin-top: .4rem; overflow-wrap: anywhere;
  }
  .gloss-list {
    list-style: none; margin: .4rem 0 0; padding: 0;
    display: flex; flex-direction: column; gap: .2rem;
    color: var(--fg-2); font-size: var(--fs-1); overflow-wrap: anywhere;
  }
  .show-session { margin-top: .6rem; font-size: var(--fs-1); font-weight: 600; border-color: var(--rule); color: var(--fg); }
  .show-session:hover { border-color: var(--tan-hi); color: var(--tan-hi); }
  .feed-note { padding: .6rem 1rem; color: var(--fg-3); font-size: var(--fs-1); }

  /* Footer line */
  .footer {
    display: flex; flex-wrap: wrap; align-items: center; gap: .25rem .75rem;
    margin-top: 1.5rem; border-top: 1px solid var(--rule-2); padding-top: .5rem;
    color: var(--fg-3); font-size: var(--fs-1);
  }
  #totals-btn { padding-left: 0; font-size: var(--fs-2); font-weight: 600; color: var(--fg-2); }
  #totals-btn:hover { color: var(--fg); }
  #totals-btn .icon { transition: transform var(--d); }
  #totals-btn[aria-expanded="true"] .icon { transform: rotate(90deg); }
  #stats-updated { margin-left: auto; font-variant-numeric: tabular-nums; }
  #refresh-btn { font-size: var(--fs-2); font-weight: 600; border-color: var(--rule); color: var(--fg); }
  #refresh-btn:hover { border-color: var(--tan-hi); color: var(--tan-hi); }
  #stats { flex: 1 0 100%; font-size: var(--fs-2); color: var(--fg-2); }
  #stats:not([hidden]) { display: grid; gap: .6rem; padding: .25rem 0 .75rem; }
  .stat-group { display: flex; flex-wrap: wrap; align-items: center; gap: .3rem .5rem; }
  .stat-label { min-width: 11rem; color: var(--fg-3); }
  #stats .count { color: var(--fg); font-weight: 600; }

  /* The mode form: a popover under its trigger (anchorPopover), or a bottom
     sheet above the scrim at <=640px. */
  #mode-form {
    position: fixed; z-index: 15; background: var(--ink-1); box-shadow: var(--shadow-card);
    font-size: var(--fs-2);
  }
  #mode-form:not([hidden]) {
    display: flex; flex-wrap: wrap; align-items: center; gap: .6rem;
  }
  @media (min-width: 641px) {
    #mode-form:not([hidden]) {
      width: 28rem; max-width: calc(100vw - 1rem);
      padding: 1rem 1.25rem; border-radius: var(--r-lg);
    }
    /* A small tail under the trigger; --tail-left is set by anchorPopover. */
    #mode-form:not([hidden])::before {
      content: ""; position: absolute; top: -7px; left: var(--tail-left, 1.4rem);
      width: 14px; height: 14px; background: var(--ink-1);
      transform: rotate(45deg); border-radius: 2px 0 0 0;
    }
  }
  /* A blocked dismiss (Escape/outside click while a change is pending, see
     attemptCloseModeForm) shakes the popover once - a silent no-op read as
     broken. */
  @keyframes mode-form-nudge {
    0%, 100% { transform: translateX(0); }
    25% { transform: translateX(-6px); }
    75% { transform: translateX(6px); }
  }
  #mode-form.nudge { animation: mode-form-nudge .3s ease-in-out; }
  @media (prefers-reduced-motion: reduce) { #mode-form.nudge { animation: none; } }
  #mode-form-title { flex-basis: 100%; }
  #mode-form-title, .panel-title { font-size: var(--fs-3); font-weight: 600; color: var(--fg); }
  #mode-scrim {
    position: fixed; inset: 0; z-index: 14; background: oklch(0% 0 0 / 45%);
  }
  #mode-hint { flex-basis: 100%; margin: -.15rem 0 .2rem; color: var(--fg); font-size: var(--fs-2); }
  /* A downgrade in progress restyles the hint to the BLOCK color - it's the
     one form of this hint that actually weakens the guard. */
  #mode-hint.lowering { color: var(--block); }
  #mode-hint:empty { display: none; }
  /* The reassurance is quieter than the requirement above it: a different
     severity, so a different tone. */
  #mode-reassurance { flex-basis: 100%; margin: -.1rem 0 .2rem; color: var(--fg-2); font-size: var(--fs-1); }
  #mode-reassurance:empty { display: none; }
  #mode-form select, #mode-form input {
    font-size: var(--fs-2); padding: .35rem .6rem;
    background: var(--ink-2); color: var(--fg); border: 1px solid var(--rule); border-radius: var(--r-sm);
  }
  #mode-form input { width: 16rem; }
  .mode-form-actions { display: flex; gap: .5rem; align-items: center; }
  #mode-form button { font-size: var(--fs-2); font-weight: 600; border-color: var(--rule); }
  #mode-form #mode-save-btn { border-color: var(--pass); color: var(--pass); }
  #mode-save-btn:hover { background: var(--pass-bg); }
  /* A selected mode LOWER than the current one restyles Save to the BLOCK
     color and requires the same arm-then-confirm gesture as Approve. */
  #mode-form #mode-save-btn.danger { border-color: var(--block); color: var(--block); }
  #mode-save-btn.danger:hover { background: var(--block-bg); }
  #mode-cancel-btn:hover { background: var(--neutral-bg); }
  #mode-success { color: var(--pass); font-size: var(--fs-2); }
  #mode-error { color: var(--block); font-size: var(--fs-2); }
  #mode-success:empty, #mode-error:empty { display: none; }
  .panel {
    position: fixed; z-index: 20; padding: 1rem 1.25rem; border-radius: var(--r-lg);
    background: var(--ink-1); box-shadow: var(--shadow-card); font-size: var(--fs-2);
  }
  .panel:focus { outline: none; }
  /* The pre-JS fallback anchor; anchorPopover sets the real one on open. */
  @media (min-width: 641px) {
    #shortcuts-panel { top: 4.5rem; right: 1.25rem; }
    #settings-panel { top: 4.5rem; right: 1.25rem; min-width: 17rem; }
    #shortcuts-panel { max-width: 27rem; }
    #panel-mode-btn { display: none; }
  }
  .sheet-btn { width: 100%; justify-content: space-between; padding-inline: .6rem; }
  #settings-panel .panel-title { padding: 0 .6rem .4rem; }
  .sheet-value { color: var(--fg-3); font-weight: 400; }
  #shortcuts-dl.dimmed dt.gated, #shortcuts-dl.dimmed dd.gated { opacity: .55; }
  #shortcuts-panel dl { display: grid; grid-template-columns: auto 1fr; gap: .3rem .8rem; margin: .6rem 0 .8rem; }
  #shortcuts-panel dt { font-family: var(--mono); color: var(--tan-hi); }
  #shortcuts-panel dd { color: var(--fg-2); }
  #shortcuts-panel .panel-note { color: var(--fg-2); margin: 0 0 .8rem; }
  @media (max-width: 960px) {
    .row-session { width: auto; }
    .row-outcome, .row-time { width: auto; }
  }
  @media (max-width: 640px) {
    body { padding: 0 1rem 2rem; }
    section { margin-top: 1rem; }
    .topbar { gap: .5rem; }
    .topbar-row1 { gap: .6rem; flex: 1 1 auto; }
    .brand { flex: 0 1 auto; }
    .brand .word, #mode-edit-btn, #shortcuts-btn { display: none; }
    .brand .project { border-left: 0; padding-left: 0; }
    /* Bottom sheets: the phone's version of all three popovers. */
    #mode-form:not([hidden]), .panel {
      inset: auto 0 0 0; border-radius: var(--r-lg) var(--r-lg) 0 0;
      padding: 1.25rem 1rem calc(1.25rem + env(safe-area-inset-bottom));
      max-block-size: calc(100dvh - 4rem); overflow-y: auto;
      box-shadow: 0 -8px 24px -8px oklch(0% 0 0 / 55%);
    }
    #mode-form:not([hidden]) { flex-direction: column; align-items: stretch; }
    #mode-form select, #mode-form input { width: 100%; font-size: var(--fs-3); }
    .mode-form-actions { width: 100%; }
    .mode-form-actions button { flex: 1 1 0; }
    #pending-list > li { padding: .9rem 1rem 1rem; }
    #pending-list > li.expired { padding: .6rem .9rem; }
    #pending-list .countdown { margin-left: 0; flex-basis: 100%; }
    .card-actions { display: grid; grid-template-columns: 1fr 1fr; }
    .card-actions .approve, .card-actions .deny { min-width: 0; padding-inline: .4rem; }
    .card-actions .btn-copy { grid-column: 1 / -1; }
    /* Sessions become one native select. */
    #sessions-list, #sessions-all-btn, #sessions-more-btn { display: none; }
    #session-select { display: block; width: 100%; }
    .filter-chip-group { display: none; }
    #feed-verdict-select { display: inline-block; }
    #feed-filter, #feed-verdict-select, #session-select { font-size: var(--fs-3); }
    #feed-filter { flex: 1 1 9rem; }
    #feed-count { font-size: var(--fs-1); }
    .feed-toolbar { gap: .5rem; }
    /* Two-line rows: verdict and headline, then who, how it ended and when. */
    #feed li .row-main { flex-wrap: wrap; gap: .1rem .6rem; padding: .55rem .9rem; }
    .row-verdict { width: 3.5rem; }
    #feed li .row-explanation { flex: 1 1 0; }
    .row-session { margin-left: 4.1rem; }
    .row-time { margin-left: auto; }
    .row-break { display: block; flex-basis: 100%; height: 0; }
    .row-details { padding: 0 .9rem .9rem; }
    .stat-label { min-width: 100%; }
  }
</style>
</head>
<body>
  <div id="announcer" class="sr-only" aria-live="polite"></div>
  <header class="topbar">
    <div class="topbar-row1">
      <div class="brand">
        <img src="data:image/png;base64,%%DASH_MARK_PNG_B64%%" alt="" aria-hidden="true" />
        <span class="word">DOBERMAN</span>
        <span class="project">%%DASH_PROJECT_NAME%%</span>
      </div>
      <span class="status-pill" id="guard-status"><span class="pip" aria-hidden="true"></span><span id="guard-label">Connecting</span></span>
    </div>
    <div class="topbar-right">
      <div class="topbar-group">
        <button type="button" id="mode-edit-btn" aria-expanded="false" aria-controls="mode-form"><span><span class="sr-only">Security mode: </span><span id="mode-badge">-</span>, <span id="enforcement-badge">-</span></span><svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M4 6l4 4 4-4"/></svg></button>
      </div>
      <div class="topbar-group" id="topbar-utility-group">
        <button type="button" id="settings-btn" aria-haspopup="true" aria-expanded="false" aria-controls="settings-panel">Settings</button>
        <button type="button" id="shortcuts-btn" aria-haspopup="true" aria-expanded="false" aria-controls="shortcuts-panel" aria-label="Keyboard shortcuts" title="Keyboard shortcuts">?</button>
      </div>
    </div>
  </header>
  <main>
    <h1 class="sr-only">Doberman local dashboard</h1>
    <p class="conn-note" id="conn-note" hidden></p>
    <section class="waiting" aria-labelledby="pending-heading">
      <h2 id="pending-heading" tabindex="-1">Waiting on you</h2>
      <ul id="pending-list"></ul>
      <div id="pending-empty" class="empty-state">Nothing right now. Doberman's watching.</div>
    </section>
    <section id="sessions" aria-labelledby="sessions-heading" hidden>
      <div class="section-head">
        <h2 id="sessions-heading">Sessions</h2>
        <span class="section-note" id="sessions-window"></span>
        <button type="button" id="sessions-all-btn" class="filter-chip" aria-pressed="true">All sessions</button>
      </div>
      <ul id="sessions-list"></ul>
      <button type="button" id="sessions-more-btn" class="retry-link" hidden></button>
      <select id="session-select" aria-labelledby="sessions-heading"></select>
    </section>
    <section aria-labelledby="feed-heading">
      <div class="section-head">
        <h2 id="feed-heading">Decisions</h2>
        <span id="feed-count" aria-live="polite"></span>
      </div>
      <div class="feed-toolbar">
        <div class="filter-chip-group" role="group" aria-label="Filter by verdict">
          <button type="button" class="filter-chip" data-verdict="needs_attention" aria-pressed="true" title="Needs attention: BLOCK + AUTH - what Doberman stopped or escalated">Needs attention</button>
          <button type="button" class="filter-chip" data-verdict="" aria-pressed="false">All</button>
          <button type="button" class="filter-chip" data-verdict="BLOCK" aria-pressed="false">BLOCK</button>
          <button type="button" class="filter-chip" data-verdict="AUTH" aria-pressed="false">AUTH</button>
          <button type="button" class="filter-chip" data-verdict="PASS" aria-pressed="false">PASS</button>
        </div>
        <select id="feed-verdict-select" aria-label="Filter by verdict">
          <option value="needs_attention">Needs attention</option>
          <option value="">All</option>
          <option value="BLOCK">BLOCK</option>
          <option value="AUTH">AUTH</option>
          <option value="PASS">PASS</option>
        </select>
        <label class="sr-only" for="feed-filter">Filter decisions by text</label>
        <input type="search" id="feed-filter" placeholder="Filter by text">
        <button type="button" id="feed-session-chip" hidden><span id="feed-session-chip-text"></span><span class="sr-only">, clear session filter</span><svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8"/></svg></button>
      </div>
      <ul id="feed" role="log" aria-live="off" tabindex="0" aria-label="Recent decisions"></ul>
      <div id="feed-empty" class="empty-state">No decisions yet. Doberman's watching quietly.</div>
      <div id="feed-nomatch" class="empty-state" hidden>
        <span id="feed-nomatch-text">No decisions match this filter.</span>
        <button type="button" id="feed-clear-filters-btn" class="retry-link">Clear filters</button>
      </div>
      <div id="feed-truncated" class="feed-note" hidden>older rows not shown - see doberman log</div>
    </section>
  <footer class="footer">
    <button type="button" id="totals-btn" aria-expanded="false" aria-controls="stats"><svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4l4 4-4 4"/></svg>Totals</button>
    <span id="stats-updated">stats loading...</span>
    <button type="button" id="refresh-btn">Refresh</button>
    <div id="stats" hidden></div>
  </footer>
  </main>
  <div id="mode-scrim" hidden></div>
  <div id="mode-form" hidden role="dialog" aria-modal="true" aria-labelledby="mode-form-title">
    <p id="mode-form-title">Security mode</p>
    <select id="mode-select" aria-label="Security mode"></select>
    <p id="mode-hint" aria-live="polite"></p>
    <p id="mode-reassurance"></p>
    <label class="sr-only" for="mode-code">2FA code or password, only needed to lower strictness</label>
    <input id="mode-code" type="password" autocomplete="off"
      placeholder="code (to lower strictness)">
    <div class="mode-form-actions">
      <button type="button" id="mode-save-btn">Save</button>
      <button type="button" id="mode-cancel-btn">Cancel</button>
    </div>
    <span id="mode-success"></span>
    <span id="mode-error" role="alert"></span>
  </div>
  <div id="settings-panel" class="panel" hidden role="region" aria-label="Settings" tabindex="-1">
    <p class="panel-title">Settings</p>
    <button type="button" class="sheet-btn" id="panel-mode-btn">Security mode <span class="sheet-value" id="panel-mode-value">-</span></button>
    <button type="button" class="sheet-btn" id="theme-toggle-btn">Switch to light theme</button>
    <button type="button" class="sheet-btn" id="feed-announce-toggle-btn" aria-pressed="true">Announce new rows: on</button>
    <button type="button" class="sheet-btn" id="shortcuts-toggle-btn" aria-pressed="true">Shortcuts: on</button>
    <button type="button" class="sheet-btn" id="settings-close-btn">Close</button>
  </div>
  <div id="shortcuts-panel" class="panel" hidden role="region" aria-label="Keyboard shortcuts" tabindex="-1">
    <p class="panel-title" id="shortcuts-panel-title">Shortcuts</p>
    <dl id="shortcuts-dl">
      <dt class="gated">/</dt><dd class="gated">Focus the decisions filter</dd>
      <dt>&uarr; / &darr;</dt><dd>Move the active row in the decisions feed</dd>
      <dt>Enter / Space</dt><dd>Expand or collapse the active row</dd>
      <dt>Home / End</dt><dd>Jump to the first/last row in the feed</dd>
      <dt class="gated">r</dt><dd class="gated">Refresh totals and approvals</dd>
      <dt class="gated">a</dt><dd class="gated">Arm Approve on the first answerable item, then Enter to confirm</dd>
      <dt class="gated">d</dt><dd class="gated">Arm Deny on the first answerable item, then Enter to confirm</dd>
      <dt class="gated">?</dt><dd class="gated">Toggle this panel</dd>
      <dt>Esc</dt><dd>Clear the decisions filter, or close the open panel or mode form</dd>
    </dl>
    <p class="panel-note">"Needs attention" = BLOCK + AUTH - what Doberman stopped or escalated.</p>
    <button type="button" id="shortcuts-close-btn" class="show-session">Close</button>
  </div>
  <script>
    (function () {
      // Rendered server-side per `create_app(repo_root=...)` call - this is
      // why the tab title differs across dashboards opened for different
      // projects instead of every tab reading the same "Doberman Dashboard".
      var DASH_BASE_TITLE = %%DASH_JS_TITLE_JSON%%;
      // Verdict/risk/enforcement -> badge class lookups. Explicit,
      // exact-substring-matchable object literals (not an if/else chain) so
      // the served shell can be asserted against directly by a test.
      var VERDICT_BADGE_CLASS = {
        PASS: "badge badge-pass",
        AUTH: "badge badge-auth",
        BLOCK: "badge badge-block"
      };
      // FM.2: an ambient-monitor alert row (source_context starts
      // "ambient:") must never badge as if it were actually enforced - one
      // shared "alert" word/class for both AUTH- and BLOCK-grade ambient
      // rows, distinct from all three real verdicts. PASS is unaffected (it
      // was never a claim of enforcement in the first place). Mirrors
      // doberman.render.AMBIENT_ALERT_WORD / doberman.tui's verdict cell.
      var AMBIENT_ALERT_LABEL = "ALERT";
      var AMBIENT_BADGE_CLASS = "badge badge-ambient";
      function isAmbientRow(row) {
        return Boolean(row.source_context) && row.source_context.indexOf("ambient:") === 0;
      }
      function isAmbientAlert(row) {
        return isAmbientRow(row) && (row.verdict === "AUTH" || row.verdict === "BLOCK");
      }
      function displayVerdict(row) {
        return isAmbientAlert(row) ? AMBIENT_ALERT_LABEL : row.verdict;
      }
      function verdictBadgeClass(row) {
        return isAmbientAlert(row) ? AMBIENT_BADGE_CLASS : (VERDICT_BADGE_CLASS[row.verdict] || "badge badge-neutral");
      }
      var RISK_BADGE_CLASS = {
        low: "badge badge-risk-low",
        medium: "badge badge-risk-medium",
        high: "badge badge-risk-high",
        critical: "badge badge-risk-critical"
      };
      var ENFORCEMENT_BADGE_CLASS = {
        enforce: "badge badge-pass",
        monitor: "badge badge-auth",
        off: "badge badge-block"
      };
      // Round 6: a single word ("enforcing"/"monitoring"), not the raw dial
      // name repeated verbatim after its own label ("enforcement: enforce"
      // read as a stutter) - the exact pair still reaches the user via
      // `title`, see renderStats below.
      var ENFORCEMENT_WORD = {
        enforce: "enforcing",
        monitor: "monitoring",
        off: "off"
      };
      // Round 9: label first ("enforcement: <word>", matching the badge's own
      // visible text verbatim) - the accessible name a title contributes must
      // include the visible label, not just launch straight into the gloss.
      var ENFORCEMENT_TITLE = {
        enforce: "enforcement: enforcing - Doberman blocks and authenticates for real",
        monitor: "enforcement: monitoring - decisions are logged only, nothing is blocked",
        off: "enforcement: off - Doberman is not evaluating actions"
      };
      // Plain-words gloss for a reason code (title="..." tooltip on the feed's
      // reason-code spans) - the exact same dict doberman.explain.template_explanation
      // uses server-side, interpolated once at render time so there is only one
      // source of truth for these descriptions. A code missing here (a future
      // ReasonCode) just renders with no title.
      var REASON_DESCRIPTIONS = %%DASH_REASON_DESCRIPTIONS_JSON%%;
      // Modes are always returned by /api/mode in strictness order (light ->
      // paranoid); this labels each option and lets the raise/lower hint below
      // be computed purely from array position, no hardcoded ordering logic.
      var MODE_LABELS = {
        light: "light - least strict",
        balanced: "balanced - default",
        strict: "strict - more strict",
        paranoid: "paranoid - most strict"
      };
      // One factual sentence of consequence per doberman/policy/modes.py's
      // MODES thresholds (paranoid is never a "lower" target - it's already
      // the strictest - so it needs no entry). Update both together if those
      // numbers change; the floor hard blocks (FLOOR_HARD_BLOCKS) never move
      // with the mode regardless, which is why every sentence gets that same
      // closing reassurance appended below rather than repeating it here.
      var MODE_DOWNGRADE_CONSEQUENCE = {
        light: "Light turns off the out-of-scope, unknown-destination, and " +
          "unusual-behavior step-ups, and only flags bulk deletes at 100+ items",
        balanced: "Balanced stops treating a merely-unknown destination as " +
          "AUTH-worthy on its own, raises the bulk-delete threshold to 25 items, " +
          "and raises the abnormality threshold to 0.7",
        strict: "Strict raises the bulk-delete threshold to 10 items and the " +
          "abnormality threshold to 0.5, and drops Paranoid's egress hard-block"
      };

      function pad2(n) { return n < 10 ? "0" + n : String(n); }

      var announcer = document.getElementById("announcer");
      var lastAnnounced = "";
      // A single aria-live=polite region for every status change (health,
      // feed connection, the guard pill) - one shared debounce so the same
      // message landing again on the next poll doesn't re-announce.
      function announce(message) {
        if (message === lastAnnounced) { return; }
        lastAnnounced = message;
        announcer.textContent = message;
      }

      var TOKEN_KEY = "doberman-dash-token";
      var params = new URLSearchParams(window.location.search);
      var token = params.get("token") || "";
      // The token is stripped from the address bar below, so a reload re-fetches
      // a URL that no longer carries it. Hand it to sessionStorage (per-tab,
      // dies with the tab) so refreshing this tab doesn't strand the page
      // permanently unauthenticated with no way back but restarting the CLI.
      // Wrapped because sessionStorage throws outright in some privacy modes -
      // there we simply degrade to the old memory-only behavior.
      try {
        if (token) {
          window.sessionStorage.setItem(TOKEN_KEY, token);
        } else {
          token = window.sessionStorage.getItem(TOKEN_KEY) || "";
        }
      } catch (e) { /* no storage: this page load still works, a reload won't */ }
      // Strip the token from the URL/history immediately so it never lingers
      // in browser history, a referrer header, or a screen share. A brand-new
      // tab has no sessionStorage of its own, so it still needs the printed link.
      params.delete("token");
      var clean = window.location.pathname
        + (params.toString() ? "?" + params.toString() : "");
      window.history.replaceState({}, document.title, clean);

      // Manual theme toggle: persisted separately from the token above (a
      // different key, in localStorage - a per-viewer display preference has
      // no reason to die with the tab the way an auth secret must). Defaults
      // to whatever the OS prefers until the user overrides it explicitly.
      var THEME_KEY = "doberman-dash-theme";
      var themeToggleBtn = document.getElementById("theme-toggle-btn");
      var mediaDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

      function readStoredTheme() {
        try {
          return window.localStorage.getItem(THEME_KEY);
        } catch (e) {
          return null;
        }
      }
      function writeStoredTheme(value) {
        try { window.localStorage.setItem(THEME_KEY, value); } catch (e) { /* privacy mode: just won't persist */ }
      }
      function effectiveTheme(explicit) {
        if (explicit === "light" || explicit === "dark") { return explicit; }
        return (mediaDark && !mediaDark.matches) ? "light" : "dark";
      }
      function applyTheme(explicit) {
        if (explicit === "light" || explicit === "dark") {
          document.documentElement.setAttribute("data-theme", explicit);
        } else {
          document.documentElement.removeAttribute("data-theme");
        }
        var eff = effectiveTheme(explicit);
        var nextLabel = eff === "dark" ? "Switch to light theme" : "Switch to dark theme";
        themeToggleBtn.textContent = nextLabel;
      }
      applyTheme(readStoredTheme());
      function toggleTheme() {
        var next = effectiveTheme(readStoredTheme()) === "dark" ? "light" : "dark";
        writeStoredTheme(next);
        applyTheme(next);
      }
      themeToggleBtn.addEventListener("click", toggleTheme);

      // Sticky topbar (round 7): a bottom hairline/shadow that only shows
      // once the page has actually scrolled - at scrollY 0 the plain
      // border-bottom is enough, so this doesn't double up on it.
      var topbarEl = document.querySelector(".topbar");
      function syncTopbarScrolled() {
        topbarEl.classList.toggle("scrolled", window.scrollY > 0);
      }
      window.addEventListener("scroll", syncTopbarScrolled, { passive: true });
      syncTopbarScrolled();

      var connNoteEl = document.getElementById("conn-note");
      var favicon = document.getElementById("favicon");
      var statsEl = document.getElementById("stats");
      var statsUpdatedEl = document.getElementById("stats-updated");
      var modeBadge = document.getElementById("mode-badge");
      var enforcementBadge = document.getElementById("enforcement-badge");
      // <=640px: the topbar's mode button hides and this row in the settings
      // sheet opens the same form.
      var panelModeBtn = document.getElementById("panel-mode-btn");
      var panelModeValue = document.getElementById("panel-mode-value");
      var modeEditBtn = document.getElementById("mode-edit-btn");
      var modeForm = document.getElementById("mode-form");
      var modeSelect = document.getElementById("mode-select");
      var modeCodeInput = document.getElementById("mode-code");
      var modeSaveBtn = document.getElementById("mode-save-btn");
      var modeCancelBtn = document.getElementById("mode-cancel-btn");
      var modeSuccessEl = document.getElementById("mode-success");
      var modeErrorEl = document.getElementById("mode-error");
      var modeHintEl = document.getElementById("mode-hint");
      var modeReassuranceEl = document.getElementById("mode-reassurance");
      var modeEditing = false;
      var modesOrder = [];
      var currentModeName = null;
      // True from a blocked Escape/outside-click dismiss (see
      // attemptCloseModeForm) until Save, Cancel, or a new select change -
      // guards MODE_FORM_BLOCKED_DISMISS_HINT below from being silently
      // overwritten by the next background stats poll's refreshModeHint().
      var modeDismissBlocked = false;
      var feedEl = document.getElementById("feed");
      var feedTruncatedEl = document.getElementById("feed-truncated");
      var feedRowsEverTruncated = false;
      var feedRowsDroppedCount = 0;
      var feedRowCounter = 0;
      var activeFeedEntry = null;
      var MAX_FEED_ROWS = 200;

      // Recolor the mark amber on canvas once (offline, no network request)
      // so the browser tab itself signals a waiting approval, same as the
      // "(N)" title prefix and the guard pill below.
      var faviconDefaultHref = favicon.href;
      var faviconAlertHref = null;
      var lastPendingCountForFavicon = 0;
      // Last total-decisions count seen from /api/stats - read back by
      // manualRefresh's "Refreshed - N decisions, M pending" announcement
      // (round 8); null until the first successful stats response.
      var lastTotalDecisions = null;
      (function buildAlertFavicon() {
        try {
          var img = new Image();
          img.onload = function () {
            var canvas = document.createElement("canvas");
            canvas.width = img.naturalWidth || img.width;
            canvas.height = img.naturalHeight || img.height;
            var ctx = canvas.getContext("2d");
            if (!ctx) { return; }
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
            ctx.globalCompositeOperation = "source-atop";
            ctx.fillStyle = "rgba(217, 143, 33, 0.6)";
            ctx.fillRect(0, 0, canvas.width, canvas.height);
            faviconAlertHref = canvas.toDataURL("image/png");
            if (lastPendingCountForFavicon > 0) { favicon.href = faviconAlertHref; }
          };
          img.src = faviconDefaultHref;
        } catch (e) { /* canvas unavailable: favicon just stays the default mark */ }
      })();
      function updateFavicon(pendingCount) {
        lastPendingCountForFavicon = pendingCount;
        favicon.href = (pendingCount > 0 && faviconAlertHref) ? faviconAlertHref : faviconDefaultHref;
      }

      var guardStatus = document.getElementById("guard-status");
      var guardLabel = document.getElementById("guard-label");
      var waitingCount = null;
      // Null until /api/stats answers, and again whenever it fails: the page
      // cannot claim "On guard" without knowing the dial.
      var currentEnforcement = null;
      var announcedWaiting = null;
      var announcedEnforcement = null;
      var ENFORCEMENT_GUARD_TEXT = { enforce: "On guard", monitor: "Monitoring only", off: "Not guarding" };
      // One guard state for the whole header. A broken connection outranks
      // everything (nothing below it can be trusted to be current), then
      // approvals waiting, then the enforcement dial: "On guard" is only ever
      // claimed while Doberman is actually enforcing.
      function renderGuard() {
        var text, state;
        if (conn.health === "unauthorized" || conn.health === "down") {
          text = "Disconnected"; state = "err";
        } else if (conn.feed === "dropped" || pendingStale) {
          text = "Reconnecting" + (waitingCount ? ", " + waitingCount + " waiting" : ""); state = "err";
        } else if (conn.health !== "ok" || conn.feed !== "open" || waitingCount === null) {
          text = "Connecting"; state = "";
        } else if (waitingCount > 0) {
          text = waitingCount + " waiting"; state = "alert";
        } else if (!ENFORCEMENT_GUARD_TEXT[currentEnforcement]) {
          text = "Connecting"; state = "";
        } else {
          text = ENFORCEMENT_GUARD_TEXT[currentEnforcement];
          state = { enforce: "ok", monitor: "warn", off: "err" }[currentEnforcement];
        }
        guardStatus.className = "status-pill" + (state ? " " + state : "");
        guardLabel.textContent = text;
      }
      function waitingSentence() {
        return waitingCount
          ? waitingCount + (waitingCount === 1 ? " approval" : " approvals") + " waiting on you."
          : "No approvals waiting on this page.";
      }
      // The announcer holds one message, so what just happened (`said`) and
      // what is left go out together. Keyed on the count, not on the pill text,
      // so an arrival is heard while the pill says "Reconnecting". Nothing is
      // said to be clear while an expired card still waits in the terminal.
      function updateGuardStatus(count, said) {
        waitingCount = count;
        updateFavicon(count);
        renderGuard();
        var changed = count !== announcedWaiting;
        announcedWaiting = count;
        if (!changed && !said) { return; }
        var movedAway = Array.from(pendingCards.values()).some(function (card) { return card.expired; });
        var left = count || !movedAway ? waitingSentence() : "";
        if (said || left) { announce([said, left].filter(Boolean).join(" ")); }
      }
      function setEnforcement(enforcement) {
        currentEnforcement = enforcement;
        renderGuard();
        var text = ENFORCEMENT_GUARD_TEXT[enforcement];
        if (!text || enforcement === announcedEnforcement) { return; }
        announcedEnforcement = enforcement;
        announce(text + "." + (waitingCount ? " " + waitingSentence() : ""));
      }

      function checkHealth() {
        fetch("/api/health", { headers: { "Authorization": "Bearer " + token } })
          .then(function (res) {
            if (!res.ok) {
              var httpError = new Error("status " + res.status);
              httpError.status = res.status;
              throw httpError;
            }
            return res.json();
          })
          .then(function () {
            conn.health = "ok";
            renderConnection();
          })
          .catch(function (err) {
            // A rejected token is the one failure a human can actually fix, and
            // only by reopening the link THIS run printed - so say that instead
            // of a dead-end "not connected", and drop the stale token so the next
            // load doesn't silently retry it.
            if (err && err.status === 401) {
              try { window.sessionStorage.removeItem(TOKEN_KEY); } catch (e) {}
              conn.health = "unauthorized";
            } else {
              conn.health = "down";
            }
            renderConnection();
          });
      }

      // The guard pill and the note under the header reflect BOTH signals: the health poll (server reachable, token
      // accepted) and the live feed (SSE open). A 10 s health tick must never
      // paint "connected" over a dropped feed, and a state that hasn't changed
      // must not re-announce - so one renderer owns the note and the announcer.
      var conn = { health: "unknown", feed: "unknown" };
      // Round 9: the connection text's OWN last-announced value, tracked
      // separately from announce()'s shared `lastAnnounced` - a health poll
      // firing every 10s must not re-announce "Dashboard connected." just
      // because some OTHER announcement (a refresh, a new feed row) landed
      // in between and changed the shared dedupe value. Only an actual
      // connection-state change (health/feed transition) should announce.
      var lastConnectionText = null;
      function renderConnection() {
        var text, ok;
        if (conn.health === "unauthorized") {
          ok = false;
          text = "not authorized: reopen the link printed by doberman dash " +
            "(the token lives only in the tab that opened it)";
        } else if (conn.health === "down") {
          ok = false; text = "not connected. Is doberman dash still running?";
        } else if (conn.feed === "dropped") {
          ok = false; text = "feed dropped, reconnecting. New decisions may be missing until it is back.";
        } else if (conn.health === "ok" && conn.feed === "open") {
          ok = true; text = "connected";
        } else {
          ok = false; text = "connecting";
        }
        connNoteEl.hidden = ok || text === "connecting";
        connNoteEl.textContent = connNoteEl.hidden ? "" : "Dashboard " + text;
        renderGuard();
        if (text !== lastConnectionText) {
          lastConnectionText = text;
          announce("Dashboard " + text + (/[.)]$/.test(text) ? "" : "."));
        }
      }
      checkHealth();
      // Health is also polled on an interval (not just at load) so a server
      // that goes away mid-session is reflected in the guard pill instead
      // of it freezing on a stale "connected".
      var HEALTH_POLL_MS = 10000;
      setInterval(checkHealth, HEALTH_POLL_MS);

      function makeStatGroup(id, labelText) {
        var group = document.createElement("div");
        group.className = "stat-group";
        group.id = id;
        var label = document.createElement("span");
        label.className = "stat-label";
        label.textContent = labelText;
        group.appendChild(label);
        return group;
      }

      function renderStats(s) {
        // Every piece is built via textContent, never innerHTML - mirrors
        // the feed/pending-card discipline below. These are the "Totals"
        // behind the footer's disclosure: every count carries its window.
        statsEl.textContent = "";
        // Keep the caller's own count fresh for `manualRefresh`'s "Refreshed -
        // N decisions, M pending" announcement (round 8) - the only other
        // place that number lives is this closure.
        lastTotalDecisions = s.total_decisions;

        var decisionsGroup = makeStatGroup("stats-decisions", "decisions (all time)");
        var totalCount = document.createElement("span");
        totalCount.className = "count";
        totalCount.textContent = String(s.total_decisions);
        decisionsGroup.appendChild(totalCount);
        var taint = document.createElement("span");
        taint.className = "detail";
        taint.textContent = (s.secret_taint_events || 0) + " secret/taint events (all time)";
        decisionsGroup.appendChild(taint);
        statsEl.appendChild(decisionsGroup);

        var verdictsGroup = makeStatGroup("stats-verdicts", "verdicts (all time)");
        ["PASS", "AUTH", "BLOCK"].forEach(function (verdict) {
          var n = (s.verdict_counts && s.verdict_counts[verdict]) || 0;
          var b = document.createElement("span");
          b.className = VERDICT_BADGE_CLASS[verdict];
          b.textContent = verdict + ": " + n;
          verdictsGroup.appendChild(b);
        });
        // FM.2: ambient-monitor AUTH/BLOCK-grade alerts are counted
        // separately from the three real verdicts above (build_stats splits
        // them out) - folding them in would make "BLOCK: N" read as "N
        // things were blocked" when some of them never were.
        if (s.ambient_alert_total) {
          var ambientBadge = document.createElement("span");
          ambientBadge.className = AMBIENT_BADGE_CLASS;
          ambientBadge.textContent = AMBIENT_ALERT_LABEL + ": " + s.ambient_alert_total;
          verdictsGroup.appendChild(ambientBadge);
        }
        var totalDecisions = s.total_decisions != null ? s.total_decisions : s.total;
        // The recent line only earns its place when it says something the
        // all-time badges above it don't (a window smaller than the log).
        if (s.recent_verdict_counts && (totalDecisions == null || totalDecisions > s.recent_window)) {
          var recent = document.createElement("span");
          recent.className = "detail";
          var recentParts = ["PASS", "AUTH", "BLOCK"].map(function (verdict) {
            return verdict + " " + (s.recent_verdict_counts[verdict] || 0);
          });
          if (s.recent_ambient_alert_count) {
            recentParts.push(AMBIENT_ALERT_LABEL + " " + s.recent_ambient_alert_count);
          }
          recent.textContent = "recent " + s.recent_window + ": " + recentParts.join(" / ");
          verdictsGroup.appendChild(recent);
        }
        statsEl.appendChild(verdictsGroup);

        // Top reason codes - build_stats already computes this, this was the
        // only piece that never reached the page.
        if (s.top_reason_codes && s.top_reason_codes.length) {
          var reasonsGroup = makeStatGroup("stats-reasons", "top reasons (all time)");
          var reasonsList = document.createElement("span");
          reasonsList.className = "detail";
          reasonsList.textContent = s.top_reason_codes.map(function (pair) {
            return pair[0] + " (" + pair[1] + ")";
          }).join(", ");
          reasonsGroup.appendChild(reasonsList);
          statsEl.appendChild(reasonsGroup);
        }

        modeBadge.textContent = s.mode;
        var enforcementWord = ENFORCEMENT_WORD[s.enforcement] || s.enforcement;
        enforcementBadge.textContent = enforcementWord;
        enforcementBadge.title = ENFORCEMENT_TITLE[s.enforcement] || "";
        enforcementBadge.className = ENFORCEMENT_BADGE_CLASS[s.enforcement] || "badge badge-neutral";
        panelModeValue.textContent = s.mode + ", " + enforcementWord;
        setEnforcement(s.enforcement);
        currentModeName = s.mode;
        // Keep the (closed) mode selector's value in sync with reality - but
        // never while the user has the form open with an in-progress choice,
        // or a poll landing mid-edit would silently discard what they picked.
        if (!modeEditing && modeSelect.options.length) {
          modeSelect.value = s.mode;
        }
        // Text-only refresh - a background stats poll landing mid-edit must
        // never reset an in-progress downgrade arm (updateModeHint's job),
        // only keep the hint's own wording current.
        if (modeEditing) { refreshModeHint(); }

        // A visible freshness signal: when THIS browser last successfully
        // refreshed, not a server timestamp - stats.py computes no such field.
        var now = new Date();
        // "(local)" - this is the viewer's own wall clock, not the server's
        // and not UTC; never let it read as an unlabeled clock of unknown zone.
        statsUpdatedEl.textContent = "updated " +
          pad2(now.getHours()) + ":" + pad2(now.getMinutes()) + ":" + pad2(now.getSeconds()) + " (local)";
      }

      // Stats refresh on an interval, not just at page load - otherwise the
      // counters freeze at their load-time values while the live feed fills.
      var STATS_REFRESH_MS = 5000;
      function refreshStats() {
        return fetch("/api/stats", { headers: { "Authorization": "Bearer " + token } })
          .then(function (res) {
            if (!res.ok) { throw new Error("status " + res.status); }
            return res.json();
          })
          .then(renderStats)
          .catch(function () {
            setEnforcement(null);
            statsUpdatedEl.textContent = "couldn't refresh the totals ";
            var retryBtn = document.createElement("button");
            retryBtn.type = "button";
            retryBtn.className = "retry-link";
            retryBtn.textContent = "retry";
            retryBtn.addEventListener("click", refreshStats);
            statsUpdatedEl.appendChild(retryBtn);
          });
      }
      refreshStats();
      setInterval(refreshStats, STATS_REFRESH_MS);
      var totalsBtn = document.getElementById("totals-btn");
      totalsBtn.addEventListener("click", function () {
        statsEl.hidden = !statsEl.hidden;
        totalsBtn.setAttribute("aria-expanded", statsEl.hidden ? "false" : "true");
      });
      // The counters follow the feed: a new row re-fetches the stats right away
      // (trailing-debounced, so a backfill burst on connect costs one request)
      // instead of lagging up to STATS_REFRESH_MS behind the list.
      var statsSyncTimer = null;
      function syncStatsSoon() {
        clearTimeout(statsSyncTimer);
        statsSyncTimer = setTimeout(refreshStats, 150);
      }

      // Mode control: fetch the valid mode names once to populate the
      // selector, then let the user pick a new one. Raising strictness is
      // frictionless server-side; lowering it needs a possession-factor code
      // (2FA or password) in the same request - the server decides which is
      // required and verifies it, this page just forwards whatever the user
      // typed and shows the resulting error if any.
      fetch("/api/mode", { headers: { "Authorization": "Bearer " + token } })
        .then(function (res) {
          if (!res.ok) { throw new Error("status " + res.status); }
          return res.json();
        })
        .then(function (m) {
          modeSelect.textContent = "";
          modesOrder = m.modes || [];
          modesOrder.forEach(function (name) {
            var opt = document.createElement("option");
            opt.value = name;
            opt.textContent = MODE_LABELS[name] || name;
            modeSelect.appendChild(opt);
          });
          modeSelect.value = m.mode;
          currentModeName = m.mode;
        })
        .catch(function () {
          // No modes loaded -> leave the selector empty and the edit button
          // inert rather than let the user submit a change we can't populate.
          modeEditBtn.disabled = true;
          panelModeBtn.disabled = true;
        });

      // Raise (a stricter mode = a later position in modesOrder) is always
      // frictionless; lower needs a possession-factor code - purely a
      // function of array position, so a future mode added to SecurityMode
      // needs no change here.
      function computeModeDirection() {
        var chosenIdx = modesOrder.indexOf(modeSelect.value);
        var curIdx = modesOrder.indexOf(currentModeName);
        if (chosenIdx === -1 || curIdx === -1 || chosenIdx === curIdx) { return "none"; }
        return chosenIdx > curIdx ? "raise" : "lower";
      }

      // A downgrade is gated at least as hard as an Approve: Save restyles to
      // the BLOCK color and needs the same arm-then-confirm gesture (5s
      // window, visible countdown) before it actually submits. Raising stays
      // a single click. Server-side semantics are unchanged either way - this
      // is purely a client-side speed bump on top of the same POST.
      var modeArmed = false;
      var modeArmTimer = null;

      function cancelModeArm() {
        clearInterval(modeArmTimer);
        modeArmTimer = null;
        modeArmed = false;
      }

      function syncModeSaveButton() {
        cancelModeArm();
        var direction = computeModeDirection();
        modeSaveBtn.classList.toggle("danger", direction === "lower");
        modeSaveBtn.textContent = direction === "lower" ? ("Lower to " + modeSelect.value) : "Save";
      }

      // True whenever the popover has something a Cancel would actually
      // discard: a different mode picked (either direction), or a downgrade
      // mid-arm. Escape and an outside click both consult this - see
      // attemptCloseModeForm below.
      function pendingModeChange() {
        return modeArmed || computeModeDirection() !== "none";
      }

      // Split out of modeHintText() (round 8) so a blocked-dismiss hint (see
      // attemptCloseModeForm) can APPEND its own wording after this
      // consequence sentence instead of replacing it outright - a blocked
      // Escape used to wipe out the very "needs your 2FA code" / per-mode
      // consequence text the user still needed to see.
      function modeConsequenceText() {
        var direction = computeModeDirection();
        if (direction === "raise") {
          return "Raise: applies immediately.";
        }
        if (direction === "lower") {
          var consequence = MODE_DOWNGRADE_CONSEQUENCE[modeSelect.value];
          return "Lower: needs your 2FA code or password. " +
            (consequence || "This weakens the guard's step-up thresholds.");
        }
        return "";
      }

      // Split out of modeConsequenceText() (round 9) so the "you're still
      // safe" reassurance renders in the quieter --fg-2 tone (#mode-reassurance),
      // separate from the block-colored requirement/threshold sentence above -
      // a downgrade's real consequence and the floor that never moves with it
      // are different severities and read poorly painted the same color.
      function modeReassuranceText() {
        return computeModeDirection() === "lower"
          ? "Hard blocks (secrets, destructive commands, protected paths) stay in force regardless of mode."
          : "";
      }

      function modeHintText() {
        var text = modeConsequenceText();
        if (pendingModeChange()) {
          text += (text ? (/\\.$/.test(text) ? " " : ". ") : "") + "Unsaved change - Save or Cancel.";
        }
        return text;
      }

      // Only refreshes the hint's TEXT/color - never touches the arm timer,
      // so a blocked Escape/outside-click dismiss (see attemptCloseModeForm)
      // can surface the "Unsaved change" line without silently disarming an
      // in-progress downgrade confirmation. Round 7: while that blocked
      // dismiss's OWN wording is showing (modeDismissBlocked), this is a
      // no-op - a background stats poll landing mid-block (renderStats calls
      // this every 5s while modeEditing) must not silently overwrite
      // MODE_FORM_BLOCKED_DISMISS_HINT with the routine raise/lower text.
      function refreshModeHint() {
        // Independent of modeDismissBlocked below - the reassurance carries
        // no "unsaved change" wording, so a background poll refreshing it
        // mid-blocked-dismiss can't stomp on anything that guard protects.
        modeReassuranceEl.textContent = modeReassuranceText();
        if (modeDismissBlocked) { return; }
        modeHintEl.textContent = modeHintText();
        modeHintEl.classList.toggle("lowering", computeModeDirection() === "lower");
      }

      function updateModeHint() {
        // A different selection both invalidates any in-progress downgrade
        // arm AND clears a blocked-dismiss hint - the user just acted on the
        // form, so the stale warning no longer applies.
        modeDismissBlocked = false;
        syncModeSaveButton();
        refreshModeHint();
      }
      modeSelect.addEventListener("change", updateModeHint);

      // >=641px: left-align a popover under its trigger, clamped to 8px from
      // both viewport edges. <=640px: the CSS makes it a bottom sheet, so no
      // inline position may be left over.
      function anchorPopover(panel, trigger) {
        if (window.matchMedia && window.matchMedia("(max-width: 640px)").matches) {
          panel.style.top = "";
          panel.style.left = "";
          panel.style.right = "";
          return;
        }
        var rect = trigger.getBoundingClientRect();
        var maxLeft = document.documentElement.clientWidth - panel.offsetWidth - 8;
        var left = Math.max(8, Math.min(rect.left, maxLeft));
        panel.style.top = Math.max(8, rect.bottom + 8) + "px";
        panel.style.left = left + "px";
        panel.style.right = "auto";
        panel.style.setProperty("--tail-left", (rect.left + rect.width / 2 - left - 7) + "px");
      }
      function positionModeForm() { anchorPopover(modeForm, modeEditBtn); }
      // Keep the popover anchored while it is open (resize, scroll).
      window.addEventListener("resize", function () { if (!modeForm.hidden) { positionModeForm(); } });
      window.addEventListener("scroll", function () { if (!modeForm.hidden) { positionModeForm(); } }, { passive: true });

      var mainEl = document.querySelector("main");
      // NOT the whole <header>: #mode-edit-btn closes the form it opened, so
      // its group stays interactive while the other two go inert.
      var topbarRow1El = document.querySelector(".topbar-row1");
      var topbarUtilityGroupEl = document.getElementById("topbar-utility-group");
      var modeScrim = document.getElementById("mode-scrim");
      // Distinct from modeHintText()'s passive "Unsaved change - Save or
      // Cancel." (still shown while merely editing) - a BLOCKED dismiss
      // attempt needs its OWN wording, or setting the identical string again
      // is a silent no-op to aria-live (screen readers only announce a
      // CHANGE in textContent, and Escape-while-pending would otherwise just
      // re-assert text that was already there).
      var MODE_FORM_BLOCKED_DISMISS_HINT =
        "Unsaved change - use Cancel to discard or Save to apply";
      var modeNudgeTimer = null;
      function nudgeModeForm() {
        modeForm.classList.remove("nudge");
        void modeForm.offsetWidth; // restart the animation on a repeated blocked dismiss
        modeForm.classList.add("nudge");
        clearTimeout(modeNudgeTimer);
        modeNudgeTimer = setTimeout(function () { modeForm.classList.remove("nudge"); }, 300);
      }

      function openModeForm() {
        closeShortcuts();
        closeSettings();
        modeEditing = true;
        modeErrorEl.textContent = "";
        modeSuccessEl.textContent = "";
        modeCodeInput.value = "";
        modeForm.hidden = false;
        modeScrim.hidden = false;
        // While the popover is open the rest of the page is genuinely
        // unreachable (not just visually dimmed) - Tab, a stray click, and a
        // screen reader's virtual cursor all stay contained to the popover.
        mainEl.inert = true;
        topbarRow1El.inert = true;
        topbarUtilityGroupEl.inert = true;
        modeEditBtn.setAttribute("aria-expanded", "true");
        positionModeForm();
        updateModeHint();
        // Focus follows the disclosure: the next Tab must not land on the
        // theme/shortcuts buttons that sit between the trigger and the form.
        setTimeout(function () { modeSelect.focus(); }, 0);
      }

      function closeModeForm() {
        var wasOpen = !modeForm.hidden;
        modeEditing = false;
        modeForm.hidden = true;
        modeScrim.hidden = true;
        mainEl.inert = false;
        topbarRow1El.inert = false;
        topbarUtilityGroupEl.inert = false;
        modeCodeInput.value = "";
        modeErrorEl.textContent = "";
        modeSuccessEl.textContent = "";
        modeHintEl.textContent = "";
        modeHintEl.classList.remove("lowering");
        modeReassuranceEl.textContent = "";
        modeDismissBlocked = false;
        cancelModeArm();
        // Cancel (or any other path here) genuinely DISCARDS an unsaved pick -
        // reopening the popover before the next stats poll must not still
        // show the abandoned selection.
        if (currentModeName && modeSelect.options.length) {
          modeSelect.value = currentModeName;
        }
        modeEditBtn.setAttribute("aria-expanded", "false");
        // At <=640px the form was opened from the settings sheet.
        if (wasOpen) { (modeEditBtn.offsetParent ? modeEditBtn : settingsBtn).focus(); }
      }

      // One dismiss semantics for the popover: Escape (see the shared keydown
      // handler below) and an outside click both call this, and both get the
      // same answer - if nothing is unsaved, close for real; otherwise stay
      // open and surface the "Unsaved change" hint instead of silently
      // discarding a pending mode change - now with a visible nudge (a
      // blocked dismiss otherwise looked like nothing happened at all).
      function attemptCloseModeForm() {
        if (pendingModeChange()) {
          modeDismissBlocked = true;
          // Appends after the consequence sentence (round 8) - a blocked
          // dismiss must not silently erase the "needs your 2FA code" / raise
          // wording the user still needs, the same way a background stats
          // poll must not (see refreshModeHint's own modeDismissBlocked guard).
          var consequence = modeConsequenceText();
          modeHintEl.textContent = (consequence ? consequence + " " : "") +
            MODE_FORM_BLOCKED_DISMISS_HINT + ".";
          modeHintEl.classList.toggle("lowering", computeModeDirection() === "lower");
          nudgeModeForm();
          return false;
        }
        closeModeForm();
        return true;
      }

      modeEditBtn.addEventListener("click", function () {
        if (modeForm.hidden) { openModeForm(); } else { closeModeForm(); }
      });
      modeCancelBtn.addEventListener("click", closeModeForm);
      panelModeBtn.addEventListener("click", function (e) {
        // The light-dismiss listener below would close the form in the same click.
        e.stopPropagation();
        openModeForm();
      });

      // Light dismiss: a click outside the open popover attempts to close it,
      // same as Escape (attemptCloseModeForm handles the "pending change"
      // case identically either way). A BLOCKED attempt refocuses the
      // popover's first control instead of leaving focus wherever the click
      // landed (main/header are `inert` while open, so a click there would
      // otherwise drop focus to <body> with nothing announced).
      document.addEventListener("click", function (e) {
        if (modeForm.hidden) { return; }
        if (modeForm.contains(e.target) || modeEditBtn.contains(e.target)) { return; }
        var closed = attemptCloseModeForm();
        if (!closed) { modeSelect.focus(); }
      });

      // Focus containment: Tab/Shift+Tab cycles within the popover's own
      // controls while it is open, rather than escaping to the rest of the
      // page (a light-dismiss popover is still a dialog while focus is in it).
      modeForm.addEventListener("keydown", function (e) {
        if (e.key !== "Tab") { return; }
        var focusable = Array.prototype.slice
          .call(modeForm.querySelectorAll("select, input, button"))
          .filter(function (el) { return !el.disabled; });
        if (!focusable.length) { return; }
        var first = focusable[0];
        var last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      });

      function submitModeChange() {
        var chosen = modeSelect.value;
        if (!chosen) { return; }
        // The user just acted (Save) - a stale blocked-dismiss hint from an
        // earlier Escape/outside-click no longer applies either way, success
        // or failure both render their own message below.
        modeDismissBlocked = false;
        var body = { mode: chosen };
        if (modeCodeInput.value) { body.code = modeCodeInput.value; }
        modeErrorEl.textContent = "";
        modeSuccessEl.textContent = "";
        modeSaveBtn.disabled = true;
        fetch("/api/mode", {
          method: "POST",
          headers: {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json"
          },
          body: JSON.stringify(body)
        }).then(function (res) {
          return res.json().then(function (data) {
            return { ok: res.ok, data: data };
          });
        }).then(function (result) {
          modeSaveBtn.disabled = false;
          if (result.ok) {
            modeBadge.textContent = result.data.mode;
            refreshStats();
            // Confirm inline before closing, so a raise (frictionless, no
            // code) still gets the same visible acknowledgment as a gated
            // lower does - the save wasn't silently swallowed either way.
            modeSuccessEl.textContent = "Mode: " + result.data.mode + " - saved";
            setTimeout(closeModeForm, 2500);
          } else {
            // textContent only - never render a server error string as markup.
            modeErrorEl.textContent = (result.data && result.data.error) || "mode change failed";
            modeCodeInput.value = "";
          }
        }).catch(function () {
          modeSaveBtn.disabled = false;
          modeErrorEl.textContent = "network error - try again";
        });
      }

      modeSaveBtn.addEventListener("click", function () {
        if (computeModeDirection() === "lower" && !modeArmed) {
          // First press only arms: a countdown identical in shape to
          // Approve's, so lowering strictness never happens on one click.
          modeArmed = true;
          var remaining = 5;
          modeSaveBtn.textContent = "Confirm lower (" + remaining + ")";
          modeArmTimer = setInterval(function () {
            remaining -= 1;
            if (remaining <= 0) {
              syncModeSaveButton();
              return;
            }
            modeSaveBtn.textContent = "Confirm lower (" + remaining + ")";
          }, 1000);
          return;
        }
        cancelModeArm();
        submitModeChange();
      });

      // Every two-step button (Approve, Deny, lowering the mode) needs two
      // presses. A held Enter repeats keydown, and each repeat would click.
      document.addEventListener("keydown", function (e) {
        if (e.repeat && (e.key === "Enter" || e.key === " ") && e.target.tagName === "BUTTON") {
          e.preventDefault();
        }
      }, true);

      var pendingList = document.getElementById("pending-list");
      var PENDING_POLL_MS = 2000;
      // Live countdown to the DASHBOARD's own 90s authority horizon
      // (DashboardPrompter.DEFAULT_TIMEOUT_S) - NOT row.expires_at, which is
      // a separate, longer 120s DB TTL: the row itself still expires against
      // that TTL even after the dashboard has stopped waiting and fallen
      // through to the terminal/GUI channel instead.
      var DASHBOARD_AUTHORITY_S = 90;

      function pendingDeadlineMs(row) {
        var created = Date.parse(row.created_at);
        return isNaN(created) ? null : created + DASHBOARD_AUTHORITY_S * 1000;
      }

      // Truthful about what happens at 0: the challenge MOVES to the
      // terminal/GUI channel (DashboardPrompter raises PrompterUnavailableError
      // at the timeout, it does not deny) - never say "auto-denies" here.
      // Split (round 9) so the privacy note below can quote the same bare
      // "M:SS" clock inline, in its own sentence, instead of duplicating the
      // digit math.
      function formatRemainingClock(msRemaining) {
        var totalSeconds = Math.max(0, Math.round(msRemaining / 1000));
        var m = Math.floor(totalSeconds / 60);
        var s = totalSeconds % 60;
        return m + ":" + (s < 10 ? "0" : "") + s;
      }
      function formatCountdown(msRemaining) {
        return "answer within " + formatRemainingClock(msRemaining);
      }

      // Returns the cards that crossed the horizon on this tick.
      function tickCountdowns() {
        var now = Date.now();
        return Array.from(pendingCards.values()).filter(function (card) {
          if (card.deadlineMs === null || card.expired) { return false; }
          var remaining = card.deadlineMs - now;
          if (remaining > 0) {
            card.countdownEl.textContent = formatCountdown(remaining);
            card.privacyCountdownEl.textContent = formatRemainingClock(remaining);
            return false;
          }
          return !card.busy && expireCard(card);
        });
      }
      function movedText(cards) {
        if (!cards.length) { return ""; }
        if (cards.length > 1) { return cards.length + " approvals moved to your terminal."; }
        var what = cards[0].row.explanation || cards[0].row.action_type;
        return "Approval moved to your terminal: " + what + (/[.!?]$/.test(what) ? "" : ".");
      }
      setInterval(function () {
        var moved = tickCountdowns();
        if (moved.length) { syncWaiting(movedText(moved)); }
      }, 1000);

      function focusPendingHeading() { document.getElementById("pending-heading").focus(); }

      function resolveApproval(card, decision, totpCode) {
        // Disabling the focused button drops focus to <body>. Remember it, and
        // give it back once the request settles unless the user moved on.
        var focused = card.li.contains(document.activeElement) ? document.activeElement : null;
        function restoreFocus(target) {
          var now = document.activeElement;
          if (!focused || (now && now !== document.body && now !== focused)) { return; }
          if (target && !target.disabled) { target.focus(); } else { focusPendingHeading(); }
        }
        card.busy = true;
        syncCardButtons(card);
        card.errorEl.textContent = "";
        var body = { decision: decision };
        if (totpCode) { body.totp_code = totpCode; }
        fetch("/api/resolve/" + encodeURIComponent(card.row.id), {
          method: "POST",
          headers: {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json"
          },
          body: JSON.stringify(body)
        }).then(function (res) {
          if (res.ok) {
            // Say what happened before the card goes: a screen-reader user
            // otherwise only hears the next poll's "Nothing waiting on you".
            card.done = true;
            var done = document.createElement("div");
            done.className = "row-done";
            done.textContent = decision === "approved"
              ? "Approved - released to the agent."
              : "Denied - the action was blocked.";
            card.li.appendChild(done);
            syncWaiting(done.textContent);
            restoreFocus(null);
            setTimeout(function () { removeCard(card); syncWaiting(); }, 1500);
            return null;
          }
          return res.json().catch(function () { return {}; }).then(function (data) {
            throw new Error((data && data.error) || ("request failed (status " + res.status + ")"));
          });
        }).catch(function (err) {
          // Already resolved/expired elsewhere, a validation error, or a
          // network hiccup - the card becomes usable again unless something
          // else (its deadline, a failed refresh) still disables it.
          card.busy = false;
          syncCardButtons(card);
          card.errorEl.textContent = (err && err.message) || "couldn't resolve - try again";
          restoreFocus(focused);
          refreshPending();
        });
      }

      // The keyboard/touch path to what a code means: one "code - meaning"
      // line per code. A code with no known meaning still gets its own line.
      function buildGlossList(codes) {
        if (!codes || !codes.length) { return null; }
        var list = document.createElement("ul");
        list.className = "gloss-list";
        codes.forEach(function (code) {
          var item = document.createElement("li");
          item.textContent = REASON_DESCRIPTIONS[code]
            ? code + " - " + REASON_DESCRIPTIONS[code]
            : code;
          list.appendChild(item);
        });
        return list;
      }

      function makeEl(tag, className, text) {
        var el = document.createElement(tag);
        el.className = className;
        if (text) { el.textContent = text; }
        return el;
      }

      // A session is named by the first 8 characters of its id, everywhere on
      // the page; the full id never reaches the DOM. Two loaded ids that start
      // alike get a start..end form, then a number, so one label never names two sessions.
      var sessionLabels = new Map();
      function sessionLabel(id) {
        if (!id) { return "No session id"; }
        if (!sessionLabels.has(id)) {
          var used = Array.from(sessionLabels.values());
          var short = id.slice(0, 8);
          if (used.indexOf(short) !== -1) { short = id.slice(0, 4) + ".." + id.slice(-4); }
          var base = short;
          for (var n = 2; used.indexOf(short) !== -1; n += 1) { short = base + " (" + n + ")"; }
          sessionLabels.set(id, short);
        }
        return sessionLabels.get(id);
      }

      // What answering HERE takes. Only the code tiers ask the dashboard for
      // more than the two-step confirm; an unknown tier claims nothing.
      var TIER_ASKS = {
        soft_confirm: "asks for: your confirmation",
        local_auth: "asks for: your confirmation",
        two_factor: "asks for: 6-digit code",
        role_elevation: "asks for: 6-digit code (temporary extra access)"
      };

      // One entry per card on screen, keyed by approval id. A queued approval
      // is immutable once written, so cards are only ever added or removed,
      // never rebuilt: a rebuild would wipe a half-typed code or an armed
      // button. `busy`, `stale`, `expired` and `done` are independent reasons
      // to disable a card, so clearing one can never undo another.
      var pendingCards = new Map();
      var pendingStale = false;

      function isAnswerable(card) {
        return !(card.busy || card.stale || card.expired || card.done);
      }
      function syncCardButtons(card) {
        card.approveBtn.disabled = card.denyBtn.disabled = !isAnswerable(card);
        card.copyBtn.disabled = card.stale;
      }
      function firstAnswerableCard() {
        return Array.from(pendingCards.values()).filter(isAnswerable)[0] || null;
      }
      function waitingCards() {
        return Array.from(pendingCards.values()).filter(function (card) {
          return !card.expired && !card.done;
        });
      }

      // `said`: what just happened, announced together with what is left.
      function syncWaiting(said) {
        var waiting = waitingCards().length;
        document.title = (waiting ? "(" + waiting + ") " : "") + DASH_BASE_TITLE;
        updateGuardStatus(waiting, said);
        renderSessionsSoon();
      }

      function removeCard(card) {
        var hadFocus = card.li.contains(document.activeElement);
        card.li.remove();
        pendingCards.delete(card.row.id);
        if (hadFocus) { focusPendingHeading(); }
      }

      // Past the dashboard's own horizon the challenge has moved to the
      // terminal/GUI channel: one quiet line, below anything still answerable.
      function expireCard(card) {
        if (card.expired) { return false; }
        var hadFocus = card.li.contains(document.activeElement);
        card.expired = true;
        syncCardButtons(card);
        card.li.classList.add("expired");
        pendingList.appendChild(card.li);
        if (hadFocus) { focusPendingHeading(); }
        return true;
      }

      var TRIFECTA_CODES = ["lethal_trifecta", "correlated_trifecta"];
      var CARD_CONTEXT_ROWS = 4;
      // A trifecta verdict is about a sequence, so its card lists the loaded
      // rows of the same session that could be part of it. The API does not
      // say which ones were, so the heading does not claim that they were.
      function renderCardContext(card) {
        if (!card.contextEl) { return; }
        var before = Date.parse(card.row.created_at);
        var earlier = feedEntries.filter(function (entry) {
          return entry.session === card.row.session_id && !(entry.time > before) &&
            (entry.verdict !== "PASS" || entry.row.action_type === "network_request") &&
            !(entry.row.reason_codes || []).some(function (code) { return TRIFECTA_CODES.indexOf(code) !== -1; });
        }).slice(-CARD_CONTEXT_ROWS);
        card.contextEl.hidden = !earlier.length;
        card.contextEl.textContent = "";
        if (!earlier.length) { return; }
        card.contextEl.appendChild(makeEl("div", "", "Earlier in this session"));
        var list = document.createElement("ul");
        earlier.forEach(function (entry) {
          var item = document.createElement("li");
          item.appendChild(makeEl("span", verdictBadgeClass(entry.row), displayVerdict(entry.row)));
          item.appendChild(makeEl("span", "", rowHeadline(entry.row) + ", " + formatRelativeAge(entry.row.ts)));
          list.appendChild(item);
        });
        card.contextEl.appendChild(list);
      }

      function renderPending(rows) {
        // The empty state is CSS-only (`#pending-list:not(:empty) ~
        // #pending-empty`) - a list with no children is enough to reveal it.
        // Expire before removing: the server drops a row at the same 90s, and
        // an approval that moved must not read as one that was answered.
        var moved = tickCountdowns();
        var listed = new Set(rows.map(function (row) { return row.id; }));
        Array.from(pendingCards.values()).forEach(function (card) {
          // A resolving card stays until its own request settles.
          if (!listed.has(card.row.id) && !card.busy) { removeCard(card); }
        });
        rows.forEach(function (row) {
          if (pendingCards.has(row.id)) { return; }
          var card = buildPendingCard(row);
          pendingCards.set(row.id, card);
          pendingList.insertBefore(card.li, pendingList.querySelector("li.expired"));
          renderCardContext(card);
        });
        syncWaiting(movedText(moved.concat(tickCountdowns())));
      }

      function buildPendingCard(row) {
          var li = document.createElement("li");
          var card = {
            row: row, li: li, deadlineMs: pendingDeadlineMs(row),
            busy: false, stale: false, expired: false, done: false
          };

          var header = document.createElement("div");
          header.className = "row-header";
          header.appendChild(makeEl("span", VERDICT_BADGE_CLASS.AUTH, "AUTH"));

          var riskBadge = document.createElement("span");
          riskBadge.className = RISK_BADGE_CLASS[row.risk] || "badge badge-neutral";
          riskBadge.textContent = "RISK: " + (row.risk || "-").toUpperCase();
          header.appendChild(riskBadge);

          // textContent only - every field is row-derived and must render
          // literally, never as markup (mirrors the feed's discipline).
          header.appendChild(makeEl("span", "detail session", sessionLabel(row.session_id)));
          var summary = document.createElement("span");
          summary.className = "detail";
          summary.textContent = [
            row.action_type + (row.target_path_class ? " " + row.target_path_class : ""),
            TIER_ASKS[row.tier]
          ].filter(Boolean).join(", ");
          header.appendChild(summary);

          var countdown = document.createElement("span");
          countdown.className = "countdown";
          if (card.deadlineMs === null) {
            countdown.textContent = "moves to your terminal if unanswered here";
          }
          header.appendChild(countdown);
          card.countdownEl = countdown;
          li.appendChild(header);

          // Sentence first (primary), codes second.
          var explanation = document.createElement("div");
          explanation.className = "row-explanation";
          explanation.textContent = row.explanation || "";
          li.appendChild(explanation);

          li.appendChild(buildGlossList(row.reason_codes) ||
            makeEl("div", "gloss-list", "no reason codes recorded"));

          if ((row.reason_codes || []).some(function (code) { return TRIFECTA_CODES.indexOf(code) !== -1; }) &&
              row.session_id) {
            card.contextEl = makeEl("div", "card-context");
            card.contextEl.hidden = true;
            li.appendChild(card.contextEl);
          }

          // The card says what it deliberately does NOT show: only a
          // redacted class/summary ever reaches this screen, never the raw
          // command. `d` DENIES the action outright, so reading the raw
          // command means leaving the card alone until it falls through to
          // the terminal.
          var privacyNote = document.createElement("div");
          privacyNote.className = "privacy-note";
          privacyNote.appendChild(document.createTextNode(
            "The raw command stays in your terminal. To read it before " +
            "deciding, leave this card alone - it moves there in "));
          var privacyCountdown = document.createElement("span");
          privacyCountdown.className = "privacy-countdown";
          privacyCountdown.textContent = "a moment";
          card.privacyCountdownEl = privacyCountdown;
          privacyNote.appendChild(privacyCountdown);
          privacyNote.appendChild(document.createTextNode("."));
          li.appendChild(privacyNote);

          var totpInput = null;
          if (row.needs_totp) {
            var totpId = "totp-" + row.id;
            // A real VISIBLE label, not sr-only - a live second factor is
            // worth a moment's care, and title-casing "6-digit code" as
            // ordinary text costs nothing a screen reader user loses either.
            var totpLabel = document.createElement("label");
            totpLabel.className = "totp-label";
            totpLabel.setAttribute("for", totpId);
            totpLabel.textContent = "6-digit code";
            li.appendChild(totpLabel);

            totpInput = document.createElement("input");
            totpInput.id = totpId;
            // A masked field: this is a live second factor, and the dashboard is
            // exactly the screen that gets screen-shared and recorded.
            totpInput.type = "password";
            totpInput.inputMode = "numeric";
            totpInput.placeholder = "000000";
            totpInput.autocomplete = "off";
            li.appendChild(totpInput);
          }

          var actions = makeEl("div", "card-actions");
          var approveBtn = document.createElement("button");
          approveBtn.type = "button";
          approveBtn.className = "approve";
          approveBtn.textContent = "Approve";
          var armTimer = null;
          approveBtn.addEventListener("click", function () {
            if (approveBtn.dataset.armed === "1") {
              clearInterval(armTimer);
              approveBtn.dataset.armed = "";
              approveBtn.textContent = "Approve";
              resolveApproval(card, "approved", totpInput ? totpInput.value : null);
              return;
            }
            approveBtn.dataset.armed = "1";
            var remaining = 5;
            approveBtn.textContent = "Confirm approve (" + remaining + ")";
            armTimer = setInterval(function () {
              remaining -= 1;
              if (remaining <= 0) {
                clearInterval(armTimer);
                approveBtn.dataset.armed = "";
                approveBtn.textContent = "Approve";
                return;
              }
              approveBtn.textContent = "Confirm approve (" + remaining + ")";
            }, 1000);
          });
          actions.appendChild(approveBtn);

          var denyBtn = document.createElement("button");
          denyBtn.type = "button";
          denyBtn.className = "deny";
          denyBtn.textContent = "Deny";
          // Deny now gets the exact same arm-then-confirm gesture as Approve
          // (round 5) - a single click no longer denies outright.
          var denyArmTimer = null;
          denyBtn.addEventListener("click", function () {
            if (denyBtn.dataset.armed === "1") {
              clearInterval(denyArmTimer);
              denyBtn.dataset.armed = "";
              denyBtn.textContent = "Deny";
              resolveApproval(card, "denied", totpInput ? totpInput.value : null);
              return;
            }
            denyBtn.dataset.armed = "1";
            var remaining = 5;
            denyBtn.textContent = "Confirm deny (" + remaining + ")";
            denyArmTimer = setInterval(function () {
              remaining -= 1;
              if (remaining <= 0) {
                clearInterval(denyArmTimer);
                denyBtn.dataset.armed = "";
                denyBtn.textContent = "Deny";
                return;
              }
              denyBtn.textContent = "Confirm deny (" + remaining + ")";
            }, 1000);
          });
          actions.appendChild(denyBtn);

          var errorEl = document.createElement("div");
          errorEl.className = "row-error";
          errorEl.setAttribute("role", "alert");

          var copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "btn btn-copy";
          var copyBtnDefaultText = "Copy details";
          copyBtn.textContent = copyBtnDefaultText;
          var copyResetTimer = null;
          copyBtn.addEventListener("click", async function () {
            try {
              await navigator.clipboard.writeText(JSON.stringify({
                id: row.id,
                tier: row.tier,
                risk: row.risk,
                action_type: row.action_type,
                reason_codes: row.reason_codes,
                explanation: row.explanation
              }, null, 2));
              clearTimeout(copyResetTimer);
              copyBtn.textContent = "Copied";
              announce("Copied approval details to the clipboard.");
              copyResetTimer = setTimeout(function () {
                copyBtn.textContent = copyBtnDefaultText;
              }, 1200);
            } catch (e) {
              // Clipboard unavailable (permissions, insecure context, an
              // iframe, ...) - the card stays usable, but say so instead of
              // failing silently.
              errorEl.textContent = "Couldn't copy - select the text instead";
            }
          });
          actions.appendChild(copyBtn);
          li.appendChild(actions);
          li.appendChild(errorEl);

          // The one line an expired card collapses to (see expireCard).
          [
            makeEl("span", "expired-part " + VERDICT_BADGE_CLASS.AUTH, "AUTH"),
            makeEl("span", "expired-part expired-text", row.explanation || row.action_type),
            makeEl("span", "expired-part expired-note", "moved to your terminal - answer it there")
          ].forEach(function (part) { li.appendChild(part); });

          card.approveBtn = approveBtn;
          card.denyBtn = denyBtn;
          card.copyBtn = copyBtn;
          card.errorEl = errorEl;
          return card;
      }

      function markPendingStale() {
        pendingStale = true;
        renderGuard();
        pendingCards.forEach(function (card) {
          if (card.stale) { return; }
          card.stale = true;
          card.li.classList.add("stale");
          syncCardButtons(card);
          var note = document.createElement("div");
          note.className = "stale-note";
          note.textContent = "couldn't refresh - ";
          var retryBtn = document.createElement("button");
          retryBtn.type = "button";
          retryBtn.className = "retry-link";
          retryBtn.textContent = "retry";
          retryBtn.addEventListener("click", refreshPending);
          note.appendChild(retryBtn);
          card.li.appendChild(note);
        });
      }

      // Undoes only what markPendingStale did: a card that is also past its
      // deadline or mid-resolve stays disabled (see syncCardButtons).
      function clearPendingStale() {
        pendingStale = false;
        pendingCards.forEach(function (card) {
          if (!card.stale) { return; }
          card.stale = false;
          card.li.classList.remove("stale");
          syncCardButtons(card);
          var note = card.li.querySelector(".stale-note");
          if (note) { note.remove(); }
        });
      }

      function refreshPending() {
        return fetch("/api/pending", { headers: { "Authorization": "Bearer " + token } })
          .then(function (res) {
            if (!res.ok) { throw new Error("status " + res.status); }
            return res.json();
          })
          .then(function (rows) {
            clearPendingStale();
            renderPending(rows);
          })
          .catch(markPendingStale);
      }

      refreshPending();
      setInterval(refreshPending, PENDING_POLL_MS);
      // Two tabs open on the same dashboard: a background tab's poll timer
      // still runs, but a human switching back to it shouldn't wait up to
      // PENDING_POLL_MS to see what the OTHER tab already resolved - catch
      // up immediately the moment this tab becomes visible again.
      document.addEventListener("visibilitychange", function () {
        if (document.visibilityState === "visible") { refreshPending(); }
      });

      // Manual refresh for the stats + pending views; both functions are safe
      // to call at any time and no new endpoint is involved.
      var refreshBtn = document.getElementById("refresh-btn");
      function manualRefresh() {
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Refreshing...";
        // Both requests settle (success or failure swallowed by their own
        // .catch) before announcing, so the counts read are whatever's
        // actually current - lastTotalDecisions/lastPendingCountForFavicon,
        // the same values renderStats/renderPending just wrote.
        Promise.all([refreshStats(), refreshPending()]).then(function () {
          announce(
            "Refreshed - " + (lastTotalDecisions != null ? lastTotalDecisions : 0) +
            " decisions, " + lastPendingCountForFavicon + " pending"
          );
        });
        setTimeout(function () {
          refreshBtn.disabled = false;
          refreshBtn.textContent = "Refresh";
        }, 600);
      }
      refreshBtn.addEventListener("click", manualRefresh);

      // Find a BLOCK: verdict chips (desktop) / a <select> (<=640px, see
      // #feed-verdict-select) + a text filter over what's already on screen
      // (no new endpoint - the feed is already fully client-side). Default
      // view is "Needs attention" (BLOCK + AUTH, round 7) - a fresh
      // dashboard leads with what needs a human, not a wall of PASS noise;
      // "All" and "PASS" stay one explicit choice away. Persisted per
      // browser so a reload doesn't silently reset back to noise either.
      var DEFAULT_VERDICT_FILTER = "needs_attention";
      var VERDICT_FILTER_KEY = "doberman-dash-feed-verdict-filter";
      var VALID_VERDICT_FILTERS = ["", "needs_attention", "BLOCK", "AUTH", "PASS"];
      function readStoredVerdictFilter() {
        try {
          var stored = window.localStorage.getItem(VERDICT_FILTER_KEY);
          return VALID_VERDICT_FILTERS.indexOf(stored) !== -1 ? stored : null;
        } catch (e) {
          return null;
        }
      }
      function writeStoredVerdictFilter(value) {
        try { window.localStorage.setItem(VERDICT_FILTER_KEY, value); } catch (e) { /* privacy mode: won't persist */ }
      }

      var feedEntries = [];
      var seenRowIds = new Set();
      var activeVerdict = readStoredVerdictFilter();
      if (activeVerdict === null) { activeVerdict = DEFAULT_VERDICT_FILTER; }
      var activeQuery = "";

      function matchesFilter(entry) {
        if (activeVerdict === "needs_attention") {
          if (entry.verdict !== "BLOCK" && entry.verdict !== "AUTH") { return false; }
        } else if (activeVerdict && entry.verdict !== activeVerdict) {
          return false;
        }
        if (activeSession !== null && (entry.session || "") !== activeSession) { return false; }
        if (activeQuery && entry.searchText.indexOf(activeQuery) === -1) { return false; }
        return true;
      }

      var feedCountEl = document.getElementById("feed-count");
      var feedEmptyEl = document.getElementById("feed-empty");
      var feedNoMatchEl = document.getElementById("feed-nomatch");
      var feedNoMatchTextEl = document.getElementById("feed-nomatch-text");
      var feedClearFiltersBtn = document.getElementById("feed-clear-filters-btn");
      var filterChips = document.querySelectorAll(".filter-chip-group .filter-chip");
      var feedVerdictSelect = document.getElementById("feed-verdict-select");
      var feedFilterInput = document.getElementById("feed-filter");

      // The one string used whenever the DEFAULT filter is what's hiding
      // everything - whether the feed is genuinely empty so far, or it has
      // rows that are all PASS (filtered out by "Needs attention" itself).
      var ATTENTION_EMPTY_TEXT =
        "No blocks or approvals yet - Doberman's watching quietly (show All to see passes)";

      function isDefaultFilterActive() {
        return activeVerdict === DEFAULT_VERDICT_FILTER && !activeQuery && activeSession === null;
      }

      // A session picked while the default verdict filter hides all its rows.
      function isQuietSession() {
        return activeVerdict === DEFAULT_VERDICT_FILTER && !activeQuery && activeSession !== null;
      }

      function applyFeedFilter() {
        var shown = 0;
        feedEntries.forEach(function (entry) {
          var match = matchesFilter(entry);
          entry.li.hidden = !match;
          if (match) { shown += 1; }
        });
        var filtering = Boolean(activeVerdict || activeQuery) || activeSession !== null;
        feedCountEl.textContent = filtering && feedEntries.length
          ? shown + " of " + feedEntries.length + " shown"
          : "";
        var defaultActive = isDefaultFilterActive();
        // #feed-empty is CSS-shown only when the feed has never received a
        // single row (see `#feed:not(:empty) ~ #feed-empty`) - on the
        // default filter that state gets the attention-aware copy too, so a
        // brand-new dashboard never reads as a burned-out one.
        feedEmptyEl.textContent = defaultActive
          ? ATTENTION_EMPTY_TEXT
          : "No decisions yet. Doberman's watching quietly.";
        var noMatch = filtering && feedEntries.length > 0 && shown === 0;
        feedNoMatchEl.hidden = !noMatch;
        if (noMatch) {
          var filterCount = [activeVerdict, activeQuery, activeSession !== null].filter(Boolean).length;
          feedNoMatchTextEl.textContent = defaultActive
            ? ATTENTION_EMPTY_TEXT
            : isQuietSession()
              ? "No blocks or approvals in this session."
              : (filterCount > 1 ? "No decisions match these filters." : "No decisions match this filter.");
          feedClearFiltersBtn.textContent = defaultActive
            ? "Show all" : (isQuietSession() ? "Show its passes" : "Clear filters");
        }
        // The roving-focus row must never point at a row the filter just hid.
        if (activeFeedEntry && activeFeedEntry.li.hidden) { setActiveFeedEntry(null); }
      }

      // Sessions: a view over the rows already loaded, grouped by session id.
      // `null` is "all sessions"; "" is the group of rows with no id.
      var activeSession = null;
      var MAX_SESSION_TICKS = 12;
      var SESSIONS_SHOWN = 5;
      var showAllSessions = false;
      var sessionsEl = document.getElementById("sessions");
      var sessionsListEl = document.getElementById("sessions-list");
      var sessionsWindowEl = document.getElementById("sessions-window");
      var sessionsAllBtn = document.getElementById("sessions-all-btn");
      var sessionsMoreBtn = document.getElementById("sessions-more-btn");
      var sessionSelect = document.getElementById("session-select");
      var feedSessionChip = document.getElementById("feed-session-chip");
      var feedSessionChipText = document.getElementById("feed-session-chip-text");
      var sessionRows = new Map();
      var sessionSelectSignature = "";
      var sessionOptionKeys = [];
      var TICK_LETTER = { PASS: "P", AUTH: "A", BLOCK: "B" };

      function knownRole(role) { return role && role !== "unknown" ? role : ""; }

      function collectSessions() {
        var byKey = new Map();
        function group(key) {
          if (!byKey.has(key)) { byKey.set(key, { key: key, role: "", last: 0, entries: [], waiting: 0 }); }
          return byKey.get(key);
        }
        feedEntries.forEach(function (entry) {
          var session = group(entry.session || "");
          session.entries.push(entry);
          session.role = knownRole(entry.row.agent_role) || session.role;
          session.last = Math.max(session.last, entry.time || 0);
        });
        waitingCards().forEach(function (card) {
          var session = group(card.row.session_id || "");
          session.waiting += 1;
          session.last = Math.max(session.last, Date.parse(card.row.created_at) || 0);
        });
        return Array.from(byKey.values()).sort(function (a, b) {
          return Math.min(b.waiting, 1) - Math.min(a.waiting, 1) || b.last - a.last;
        });
      }

      function makeSessionRow(key) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "session-row";
        btn.addEventListener("click", function () {
          setSessionFilter(activeSession === key ? null : key);
        });
        var li = document.createElement("li");
        li.appendChild(btn);
        return { li: li, btn: btn };
      }

      function fillSessionRow(btn, session) {
        btn.textContent = "";
        btn.setAttribute("aria-pressed", activeSession === session.key ? "true" : "false");
        var name = makeEl("span", "session-id", sessionLabel(session.key));
        if (session.role) { name.appendChild(makeEl("span", "session-role", " " + session.role)); }
        btn.appendChild(name);
        btn.appendChild(makeEl("span", "session-age",
          session.last ? formatRelativeAge(new Date(session.last).toISOString()) : "-"));
        var ticks = makeEl("span", "session-ticks");
        var recent = session.entries.slice(-MAX_SESSION_TICKS);
        ticks.setAttribute("role", "img");
        ticks.setAttribute("aria-label", recent.length
          ? "last verdicts, oldest first: " + recent.map(function (entry) { return displayVerdict(entry.row); }).join(", ")
          : "no decisions loaded");
        recent.forEach(function (entry) {
          ticks.appendChild(makeEl("span",
            verdictBadgeClass(entry.row).replace("badge ", "tick "),
            isAmbientAlert(entry.row) ? "!" : (TICK_LETTER[entry.verdict] || "?")));
        });
        btn.appendChild(ticks);
        if (session.waiting) {
          btn.appendChild(makeEl("span", "session-waiting", session.waiting + " waiting"));
        }
      }

      function renderSessions() {
        var sessions = collectSessions();
        sessionsEl.hidden = !sessions.length;
        sessionsWindowEl.textContent = "from the last " + feedEntries.length +
          (feedEntries.length === 1 ? " decision" : " decisions");
        sessionsAllBtn.setAttribute("aria-pressed", activeSession === null ? "true" : "false");
        var shown = sessions.filter(function (session, i) {
          return showAllSessions || i < SESSIONS_SHOWN || session.key === activeSession;
        });
        sessionsMoreBtn.hidden = sessions.length <= SESSIONS_SHOWN;
        sessionsMoreBtn.textContent = showAllSessions ? "Show fewer" : "Show all " + sessions.length + " sessions";
        // Rows are kept and refilled, and only moved when the order changed,
        // so an arriving decision never eats a click or drops focus.
        var focused = document.activeElement;
        var keep = new Set(shown.map(function (session) { return session.key; }));
        sessionRows.forEach(function (row, key) {
          if (!keep.has(key)) { row.li.remove(); sessionRows.delete(key); }
        });
        shown.forEach(function (session, i) {
          if (!sessionRows.has(session.key)) { sessionRows.set(session.key, makeSessionRow(session.key)); }
          var row = sessionRows.get(session.key);
          fillSessionRow(row.btn, session);
          if (sessionsListEl.children[i] !== row.li) {
            sessionsListEl.insertBefore(row.li, sessionsListEl.children[i] || null);
          }
        });
        if (focused && focused !== document.activeElement && sessionsListEl.contains(focused)) { focused.focus(); }

        // <=640px: the same choice as one native select, refilled only when an
        // option really changed (an open picker must not be rebuilt).
        var options = [["all", "All sessions"]].concat(sessions.map(function (session, i) {
          return [String(i),
            sessionLabel(session.key) + (session.role ? " " + session.role : "") +
            (session.waiting ? ", " + session.waiting + " waiting" : "")];
        }));
        // An option's value is its index here, never its label.
        sessionOptionKeys = sessions.map(function (session) { return session.key; });
        var signature = JSON.stringify(options);
        if (signature !== sessionSelectSignature) {
          sessionSelectSignature = signature;
          sessionSelect.textContent = "";
          options.forEach(function (option) {
            var opt = document.createElement("option");
            opt.value = option[0];
            opt.textContent = option[1];
            sessionSelect.appendChild(opt);
          });
        }
        sessionSelect.value = activeSession === null
          ? "all" : String(sessionOptionKeys.indexOf(activeSession));
        pendingCards.forEach(renderCardContext);
      }

      var sessionsTimer = null;
      function renderSessionsSoon() {
        if (sessionsTimer) { return; }
        sessionsTimer = setTimeout(function () { sessionsTimer = null; renderSessions(); }, 50);
      }

      function setSessionFilter(key) {
        activeSession = key;
        feedSessionChip.hidden = key === null;
        feedSessionChipText.textContent = key === null ? "" : (key ? "Session " : "") + sessionLabel(key);
        applyFeedFilter();
        renderSessions();
      }

      sessionsAllBtn.addEventListener("click", function () { setSessionFilter(null); });
      sessionsMoreBtn.addEventListener("click", function () {
        showAllSessions = !showAllSessions;
        renderSessions();
      });
      sessionSelect.addEventListener("change", function () {
        var key = sessionOptionKeys[Number(sessionSelect.value)];
        setSessionFilter(key === undefined ? null : key);
      });
      feedSessionChip.addEventListener("click", function () {
        setSessionFilter(null);
        // The chip just disappeared; focus must not fall back to <body>.
        (sessionsAllBtn.offsetParent ? sessionsAllBtn : sessionSelect).focus();
      });

      // Single source of truth for BOTH verdict controls (the desktop chip
      // group and the <=640px <select>, see #feed-verdict-select) - whichever
      // one the viewport is showing, the other stays in sync so a resize
      // never leaves a stale pressed/selected state on the hidden one.
      function setVerdictFilter(verdict) {
        activeVerdict = verdict;
        filterChips.forEach(function (c) {
          c.setAttribute("aria-pressed", (c.dataset.verdict || "") === verdict ? "true" : "false");
        });
        feedVerdictSelect.value = verdict;
        writeStoredVerdictFilter(verdict);
        applyFeedFilter();
      }

      // Lands back on the app's DEFAULT view (Needs attention), not raw
      // "All" - clearing filters should return to something sane, not noise.
      function resetFeedFilters() {
        activeQuery = "";
        feedFilterInput.value = "";
        setSessionFilter(null);
        setVerdictFilter(DEFAULT_VERDICT_FILTER);
      }

      filterChips.forEach(function (chip) {
        chip.addEventListener("click", function () {
          setVerdictFilter(chip.dataset.verdict || "");
        });
      });
      feedVerdictSelect.addEventListener("change", function () {
        setVerdictFilter(feedVerdictSelect.value);
      });

      feedFilterInput.addEventListener("input", function () {
        activeQuery = feedFilterInput.value.trim().toLowerCase();
        applyFeedFilter();
      });

      feedClearFiltersBtn.addEventListener("click", function () {
        // The default filter itself is what's showing nothing - "Show all"
        // (verdict-only, matching the copy's own promise) rather than the
        // generic reset, which would just reselect the same empty filter.
        if (isDefaultFilterActive() || isQuietSession()) {
          setVerdictFilter("");
        } else {
          resetFeedFilters();
        }
        // Clearing the filter is meaningless if focus stays on a button
        // that's about to disappear (the no-match empty state hides right
        // here) - hand it back to the feed itself. Deferred a tick (same
        // pattern as openModeForm's modeSelect.focus()): this button's own
        // container just went `hidden`, and a real click's native blur-to-
        // body for a newly-unfocusable element can otherwise land AFTER this
        // handler returns, overriding a same-tick .focus() call here.
        setTimeout(function () { feedEl.focus(); }, 0);
      });

      // Reflect whichever filter (persisted, or the default) was chosen
      // before either control's own listener ever fires - also paints the
      // initial #feed-empty copy correctly before the first row ever
      // arrives.
      setVerdictFilter(activeVerdict);

      // #feed is `role="log" aria-live="off"` (round 6 - `role="log"` alone
      // implies a live region, so every arriving row was ALREADY being
      // announced individually, one at a time, with no way to turn it off).
      // This toggle (WCAG 2.1.4-style persistence, same pattern as the
      // shortcuts on/off toggle) gates a single DEBOUNCED summary instead:
      // arrivals within a rolling 2s window collapse into one announcement
      // ("3 new decisions: 2 BLOCK, 1 PASS").
      var ANNOUNCE_FEED_KEY = "doberman-dash-announce-feed";
      function announceFeedEnabled() {
        try {
          return window.localStorage.getItem(ANNOUNCE_FEED_KEY) !== "off";
        } catch (e) {
          return true;
        }
      }
      function writeAnnounceFeedEnabled(on) {
        try { window.localStorage.setItem(ANNOUNCE_FEED_KEY, on ? "on" : "off"); } catch (e) {}
      }
      var feedAnnounceToggleBtn = document.getElementById("feed-announce-toggle-btn");
      function renderFeedAnnounceToggle() {
        var on = announceFeedEnabled();
        feedAnnounceToggleBtn.textContent = "Announce new rows: " + (on ? "on" : "off");
        feedAnnounceToggleBtn.setAttribute("aria-pressed", on ? "true" : "false");
      }
      renderFeedAnnounceToggle();
      feedAnnounceToggleBtn.addEventListener("click", function () {
        writeAnnounceFeedEnabled(!announceFeedEnabled());
        renderFeedAnnounceToggle();
      });

      var FEED_ANNOUNCE_DEBOUNCE_MS = 2000;
      var VERDICT_ANNOUNCE_ORDER = ["BLOCK", "AUTH", "PASS"];
      var feedArrivalCounts = {};
      var feedArrivalTotal = 0;
      var feedAnnounceTimer = null;
      function queueFeedArrivalAnnouncement(verdict) {
        if (!announceFeedEnabled()) { return; }
        feedArrivalTotal += 1;
        feedArrivalCounts[verdict] = (feedArrivalCounts[verdict] || 0) + 1;
        if (feedAnnounceTimer) { return; }
        feedAnnounceTimer = setTimeout(function () {
          var counts = feedArrivalCounts;
          var total = feedArrivalTotal;
          feedArrivalCounts = {};
          feedArrivalTotal = 0;
          feedAnnounceTimer = null;
          var known = VERDICT_ANNOUNCE_ORDER.filter(function (v) { return counts[v]; });
          var rest = Object.keys(counts).filter(function (v) {
            return VERDICT_ANNOUNCE_ORDER.indexOf(v) === -1;
          });
          var parts = known.concat(rest).map(function (v) { return counts[v] + " " + v; });
          announce(
            total + " new decision" + (total === 1 ? "" : "s") + ": " + parts.join(", ")
          );
        }, FEED_ANNOUNCE_DEBOUNCE_MS);
      }

      // --- Feed roving focus (Up/Down/Home/End move REAL DOM focus, not just
      // a CSS class + aria-activedescendant - a screen reader hears each row
      // as focus actually lands on it). Enter/Space expands the active row's
      // explanation - see the shortcuts panel for the full key list. ---

      // Reversed (round 8): `feedEntries` is still pushed oldest-to-newest
      // (append order, unchanged), but the DOM itself now renders newest at
      // the top (see the "decision" SSE handler's insertBefore below) -
      // reversing here is what keeps Up/Down/Home/End and Escape's
      // first-visible-row recovery walking in the same order the rows are
      // actually laid out on screen.
      function visibleFeedEntries() {
        return feedEntries.filter(function (entry) { return !entry.li.hidden; }).reverse();
      }

      function setActiveFeedEntry(entry) {
        if (activeFeedEntry) { activeFeedEntry.li.classList.remove("active"); }
        activeFeedEntry = entry || null;
        if (!activeFeedEntry) { return; }
        activeFeedEntry.li.classList.add("active");
        activeFeedEntry.li.scrollIntoView({ block: "nearest" });
        activeFeedEntry.li.focus();
      }

      function moveActiveFeedEntry(delta) {
        var visible = visibleFeedEntries();
        if (!visible.length) { return; }
        var curPos = activeFeedEntry ? visible.indexOf(activeFeedEntry) : -1;
        var nextPos = curPos === -1
          ? (delta > 0 ? 0 : visible.length - 1)
          : Math.min(visible.length - 1, Math.max(0, curPos + delta));
        setActiveFeedEntry(visible[nextPos]);
      }

      function jumpActiveFeedEntry(toEnd) {
        var visible = visibleFeedEntries();
        if (!visible.length) { return; }
        setActiveFeedEntry(toEnd ? visible[visible.length - 1] : visible[0]);
      }

      function toggleActiveFeedExplanation() {
        if (!activeFeedEntry) { return; }
        var li = activeFeedEntry.li;
        // The row's own aria-expanded is the single source of truth; the
        // headline itself never changes.
        var expanded = li.getAttribute("aria-expanded") !== "true";
        li.setAttribute("aria-expanded", expanded ? "true" : "false");
        li.querySelector(".row-details").hidden = !expanded;
        // Round 9: scroll AFTER the row's height changes, not before - the
        // click path's setActiveFeedEntry() already scrolled based on the
        // row's PRE-expansion height, and Enter/Space here has no earlier
        // scroll at all. Next frame, once the browser has laid out the
        // newly-revealed content, is what actually keeps the headline (this
        // row's own first line) from being pushed out of view by its own growth.
        requestAnimationFrame(function () {
          li.scrollIntoView({ block: "nearest" });
        });
      }

      feedEl.addEventListener("keydown", function (e) {
        // "Show this session" inside an open row keeps its own Enter/Space.
        if (e.target.tagName === "BUTTON" && (e.key === "Enter" || e.key === " ")) { return; }
        if (e.key === "ArrowDown") { e.preventDefault(); moveActiveFeedEntry(1); }
        else if (e.key === "ArrowUp") { e.preventDefault(); moveActiveFeedEntry(-1); }
        else if (e.key === "Home") { e.preventDefault(); jumpActiveFeedEntry(false); }
        else if (e.key === "End") { e.preventDefault(); jumpActiveFeedEntry(true); }
        else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleActiveFeedExplanation(); }
      });
      // The scroller itself is tabindex="0" (in the tab order); a row is
      // tabindex="-1" (only reachable via roving focus, never via Tab). So
      // when the SCROLLER is what receives focus (a fresh Tab into it, not a
      // row already claiming it), hand focus straight on to the active row
      // (or the first one). `focus` doesn't bubble, so this only fires when
      // feedEl itself is the direct target - never on every row focus.
      feedEl.addEventListener("focus", function (e) {
        if (e.target !== feedEl) { return; }
        var visible = visibleFeedEntries();
        if (!visible.length) { return; }
        var target = activeFeedEntry && visible.indexOf(activeFeedEntry) !== -1
          ? activeFeedEntry
          : visible[0];
        setActiveFeedEntry(target);
      });

      // Two small non-modal panels, anchored under their triggers (bottom
      // sheets at <=640px) and only ever one open at a time.
      var settingsBtn = document.getElementById("settings-btn");
      var shortcutsBtn = document.getElementById("shortcuts-btn");
      var settingsPanel = document.getElementById("settings-panel");
      var shortcutsPanel = document.getElementById("shortcuts-panel");

      function openPanel(panel, btn) {
        panel.hidden = false;
        btn.setAttribute("aria-expanded", "true");
        anchorPopover(panel, btn);
        panel.focus();
      }
      function closePanel(panel, btn, keepFocus) {
        if (panel.hidden) { return; }
        panel.hidden = true;
        btn.setAttribute("aria-expanded", "false");
        if (!keepFocus) { (btn.offsetParent ? btn : settingsBtn).focus(); }
      }
      function openShortcuts() { closeSettings(); openPanel(shortcutsPanel, shortcutsBtn); }
      function closeShortcuts() { closePanel(shortcutsPanel, shortcutsBtn); }
      function openSettings() { closeShortcuts(); openPanel(settingsPanel, settingsBtn); }
      function closeSettings() { closePanel(settingsPanel, settingsBtn); }
      window.addEventListener("resize", function () {
        if (!shortcutsPanel.hidden) { anchorPopover(shortcutsPanel, shortcutsBtn); }
        if (!settingsPanel.hidden) { anchorPopover(settingsPanel, settingsBtn); }
      });
      shortcutsBtn.addEventListener("click", function () {
        if (shortcutsPanel.hidden) { openShortcuts(); } else { closeShortcuts(); }
      });
      settingsBtn.addEventListener("click", function () {
        if (settingsPanel.hidden) { openSettings(); } else { closeSettings(); }
      });
      document.getElementById("shortcuts-close-btn").addEventListener("click", closeShortcuts);
      document.getElementById("settings-close-btn").addEventListener("click", closeSettings);
      // An outside click closes a panel and leaves focus where it landed.
      document.addEventListener("click", function (e) {
        if (!shortcutsPanel.contains(e.target) && !shortcutsBtn.contains(e.target)) {
          closePanel(shortcutsPanel, shortcutsBtn, true);
        }
        if (!settingsPanel.contains(e.target) && !settingsBtn.contains(e.target)) {
          closePanel(settingsPanel, settingsBtn, true);
        }
      });

      // WCAG 2.1.4 (Character Key Shortcuts): every single-character,
      // no-modifier binding below (/, r, ?, a, d) must be turnable off. This
      // toggle is a real button (always reachable by click/Tab, gate-exempt
      // itself) and persists per browser like the theme toggle. Escape is
      // NOT gated - it's not a bare character key, and it's the only way to
      // close this very panel if shortcuts were just turned off from it.
      var SHORTCUTS_ENABLED_KEY = "doberman-dash-shortcuts-enabled";
      function shortcutsEnabled() {
        try {
          return window.localStorage.getItem(SHORTCUTS_ENABLED_KEY) !== "off";
        } catch (e) {
          return true;
        }
      }
      function writeShortcutsEnabled(on) {
        try { window.localStorage.setItem(SHORTCUTS_ENABLED_KEY, on ? "on" : "off"); } catch (e) {}
      }
      var shortcutsToggleBtn = document.getElementById("shortcuts-toggle-btn");
      var shortcutsPanelTitleEl = document.getElementById("shortcuts-panel-title");
      var shortcutsDlEl = document.getElementById("shortcuts-dl");
      function renderShortcutsToggle() {
        var on = shortcutsEnabled();
        shortcutsToggleBtn.textContent = "Shortcuts: " + (on ? "on" : "off");
        shortcutsToggleBtn.setAttribute("aria-pressed", on ? "true" : "false");
        // "off" alone on the toggle button was easy to miss against a full
        // dl of bindings that mostly still work (only the bare single-
        // character ones are actually gated) - dim the list and say so on
        // the panel's own title too.
        shortcutsPanelTitleEl.textContent = "Shortcuts" + (on ? "" : " (off)");
        shortcutsDlEl.classList.toggle("dimmed", !on);
      }
      renderShortcutsToggle();
      shortcutsToggleBtn.addEventListener("click", function () {
        writeShortcutsEnabled(!shortcutsEnabled());
        renderShortcutsToggle();
      });

      // Keyboard: / focuses the filter, r refreshes, ? toggles the shortcuts
      // panel, a/d act on the first answerable card (both arm-then-confirm),
      // Escape closes ONE thing per press - whichever is topmost (the mode
      // popover, then the shortcuts panel, then the filter) - never all of
      // them at once, and always works regardless of the toggle above.
      // Ignored while already typing in a field, except Escape which always
      // works.
      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape") {
          if (!modeForm.hidden) { attemptCloseModeForm(); return; }
          if (!shortcutsPanel.hidden) { closeShortcuts(); return; }
          if (!settingsPanel.hidden) { closeSettings(); return; }
          // The filter is not a trap: clear it and hand focus back to the
          // first VISIBLE row (the feed's newest, now that newest renders at
          // the top - see visibleFeedEntries) rather than leaving the user
          // stuck in the input or dropped on the last row. Clearing the text
          // query can still leave the verdict filter with nothing to show
          // (e.g. BLOCK with no BLOCK rows) - with no visible rows left,
          // there's nothing to jump to, so focus the feed container itself.
          if (document.activeElement === feedFilterInput) {
            feedFilterInput.value = "";
            activeQuery = "";
            applyFeedFilter();
            if (visibleFeedEntries().length) {
              jumpActiveFeedEntry(false);
            } else {
              setActiveFeedEntry(null);
              feedEl.focus();
            }
          }
          return;
        }
        if (!shortcutsEnabled()) { return; }
        // Ctrl+R, Cmd+D and friends belong to the browser.
        if (e.ctrlKey || e.metaKey || e.altKey) { return; }
        // The page behind the mode form is inert; a script click would not be.
        if (!modeForm.hidden) { return; }
        var tag = (document.activeElement && document.activeElement.tagName) || "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") { return; }
        if (e.key === "/") {
          e.preventDefault();
          feedFilterInput.focus();
        } else if (e.key === "r") {
          manualRefresh();
        } else if (e.key === "?") {
          if (shortcutsPanel.hidden) { openShortcuts(); } else { closeShortcuts(); }
        } else if (e.key === "a" || e.key === "d") {
          var firstCard = firstAnswerableCard();
          if (!firstCard) { return; }
          var actionBtn = e.key === "a" ? firstCard.approveBtn : firstCard.denyBtn;
          // Both only ARM and focus the button: the confirming press must
          // land on the button itself (Enter/Space/click), so a repeated
          // a/d can never approve or deny unseen - the two-step stays two
          // distinct gestures either way.
          if (actionBtn.dataset.armed === "1") { actionBtn.focus(); return; }
          actionBtn.click();
          actionBtn.focus();
        }
      });

      // Relative age for a feed row's timestamp (round 7) - client-computed
      // from the row's own UTC `ts` (an aware ISO 8601 string, always
      // offset-bearing - see doberman/storage/log.py's
      // `datetime.now(timezone.utc).isoformat()`), a time a human can
      // actually place ("3m ago", "2h ago", "yesterday 11:00") rather than a
      // bare HH:MM:SS with no zone. Refreshed on a timer (see
      // refreshFeedTimes) so an open tab doesn't silently go stale
      // ("3m ago" forever).
      function localDateKey(d) {
        return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate());
      }

      function formatRelativeAge(tsIso) {
        var thenMs = Date.parse(tsIso);
        if (isNaN(thenMs)) { return "-"; }
        var nowMs = Date.now();
        var diffS = Math.max(0, Math.round((nowMs - thenMs) / 1000));
        if (diffS < 60) { return "just now"; }
        var diffM = Math.round(diffS / 60);
        if (diffM < 60) { return diffM + "m ago"; }
        var diffH = Math.round(diffM / 60);
        if (diffH < 24) { return diffH + "h ago"; }
        var then = new Date(thenMs);
        var now = new Date(nowMs);
        var hm = pad2(then.getHours()) + ":" + pad2(then.getMinutes());
        var yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
        if (localDateKey(then) === localDateKey(yesterday)) { return "yesterday " + hm; }
        return then.getFullYear() + "-" + pad2(then.getMonth() + 1) + "-" + pad2(then.getDate()) + " " + hm;
      }

      // The absolute time a human can actually place: LOCAL wall-clock time
      // first (what the reader's own clock says this instant was), the raw
      // UTC value second and explicitly labeled - never an unlabeled UTC
      // clock passed off as local, or vice versa.
      function absoluteTimeTitle(tsIso) {
        var ms = Date.parse(tsIso);
        if (isNaN(ms)) { return ""; }
        var d = new Date(ms);
        var local = d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " +
          pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds()) + " local";
        var utc = String(tsIso)
          .replace("T", " ")
          .replace(/([+-]\\d\\d:\\d\\d|Z)$/, "")
          .replace(/\\.\\d+$/, "");
        return local + " (" + utc + " UTC)";
      }

      var FEED_TIME_REFRESH_MS = 30000;
      function refreshFeedTimes() {
        Array.prototype.forEach.call(feedEl.querySelectorAll(".row-time[data-ts]"), function (node) {
          node.textContent = formatRelativeAge(node.dataset.ts);
        });
        renderSessions();
      }
      setInterval(refreshFeedTimes, FEED_TIME_REFRESH_MS);

      // A PASS carries no headline from the server: name the action itself.
      function rowHeadline(row) {
        return row.headline || row.explanation ||
          row.action_type + (row.target_path_class ? " " + row.target_path_class : "");
      }

      // How an escalated row ended. human_confirmed answers one question only
      // (did a person approve it), so a 0 is never read as "denied": it also
      // covers a timeout and a remembered approval.
      function rowOutcome(row) {
        if (isAmbientAlert(row)) { return "not enforced"; }
        if (row.verdict !== "AUTH" && row.verdict !== "BLOCK") { return ""; }
        if (row.auth_path === "host_hook_monitor") { return "let through (monitor)"; }
        if (row.verdict === "BLOCK") { return ""; }
        if (row.human_confirmed == null) { return "outcome not recorded"; }
        if (!row.human_confirmed) { return "not approved by you"; }
        return row.auth_path === "proxy_elevation" || row.auth_path === "proxy_post_approval_gate"
          ? "approved, then refused" : "approved by you";
      }

      // EventSource cannot set request headers, so the token travels as a
      // query param here only (see doberman.dash.app._feed_token_matches).
      try {
        var source = new EventSource("/api/feed?token=" + encodeURIComponent(token));
        source.addEventListener("open", function () {
          conn.feed = "open";
          renderConnection();
        });
        source.addEventListener("error", function () {
          conn.feed = "dropped";
          renderConnection();
        });
        source.addEventListener("decision", function (evt) {
          var row;
          try {
            row = JSON.parse(evt.data);
          } catch (e) {
            return;
          }
          // Every reconnect replays the backfill, so a row already on screen
          // arrives again.
          if (row.id != null) {
            if (seenRowIds.has(row.id)) { return; }
            seenRowIds.add(row.id);
          }
          var li = document.createElement("li");
          li.id = "feed-row-" + (++feedRowCounter);
          // Roving-focus target (see setActiveFeedEntry) - reachable by
          // Up/Down/Home/End, never by Tab.
          li.tabIndex = -1;

          // Collapsed, a row is one line (two at <=640px): verdict, headline,
          // session, how it ended, when. textContent only - a row-derived
          // string must render literally, never as markup.
          var rowMain = document.createElement("div");
          rowMain.className = "row-main";

          var verdictEl = makeEl("span", "row-verdict");
          var badge = document.createElement("span");
          badge.className = verdictBadgeClass(row);
          badge.textContent = displayVerdict(row);
          verdictEl.appendChild(badge);
          rowMain.appendChild(verdictEl);

          var explanationEl = document.createElement("div");
          explanationEl.className = "row-explanation" + (row.verdict === "PASS" ? " quiet" : "");
          explanationEl.textContent = rowHeadline(row);
          rowMain.appendChild(explanationEl);

          // Only CRITICAL earns a place on the collapsed line; every other
          // risk is in the expansion.
          if (row.risk === "critical") {
            rowMain.appendChild(makeEl("span", RISK_BADGE_CLASS.critical, "CRITICAL"));
          }
          rowMain.appendChild(makeEl("span", "row-break"));
          rowMain.appendChild(makeEl("span", "row-session", sessionLabel(row.session_id)));
          var outcome = rowOutcome(row);
          rowMain.appendChild(makeEl("span", "row-outcome", outcome));

          var timeEl = document.createElement("span");
          timeEl.className = "row-time";
          if (row.ts) {
            timeEl.dataset.ts = row.ts;
            timeEl.textContent = formatRelativeAge(row.ts);
            timeEl.title = absoluteTimeTitle(row.ts);
          } else {
            timeEl.textContent = "-";
          }
          rowMain.appendChild(timeEl);
          li.appendChild(rowMain);

          // The expansion adds to the headline, it never replaces it.
          var details = makeEl("div", "row-details");
          details.hidden = true;
          if (row.explanation && row.explanation !== row.headline) {
            details.appendChild(makeEl("div", "row-explanation-full", row.explanation));
          }
          // "unknown" is a real SourceContext value, not an absent one, so the
          // origin (like the role) is only named when it is actually known.
          var facts = [
            "risk: " + (row.risk || "-"),
            row.action_type + (row.target_path_class ? " " + row.target_path_class : "")
          ];
          if (row.source_context && row.source_context !== "unknown") { facts.push("from: " + row.source_context); }
          if (knownRole(row.agent_role)) { facts.push("role: " + row.agent_role); }
          var detail = makeEl("div", "detail");
          facts.forEach(function (fact) { detail.appendChild(makeEl("span", "", fact)); });
          details.appendChild(detail);
          var glossListEl = buildGlossList(row.reason_codes);
          if (glossListEl) { details.appendChild(glossListEl); }
          var showSessionBtn = makeEl("button", "show-session",
            row.session_id ? "Show this session" : "Show rows with no session id");
          showSessionBtn.type = "button";
          showSessionBtn.addEventListener("click", function () { setSessionFilter(row.session_id || ""); });
          details.appendChild(showSessionBtn);
          li.appendChild(details);
          li.classList.add("has-explanation");
          li.setAttribute("aria-expanded", "false");

          // An accessible name independent of the visual layout above -
          // a screen reader hears this the moment roving focus lands here,
          // rather than having to walk the row's child nodes itself. The
          // headline LEADS, as it does visually.
          var accessibleReasons = row.reason_codes && row.reason_codes.length
            ? row.reason_codes.join(", ")
            : "no reason codes";
          li.setAttribute(
            "aria-label",
            (row.headline ? row.headline + ". " : "") +
            displayVerdict(row) + " " + row.action_type + " " +
            (row.target_path_class ? row.target_path_class + " " : "") +
            (outcome ? "- " + outcome + " " : "") +
            "- session " + sessionLabel(row.session_id) + " - " +
            (row.explanation || accessibleReasons)
          );

          // Rows render newest-first (round 8): each arrival is PREPENDED, so
          // the newest decision is always the first child - keep the
          // scrollable list pinned to that end (unless the user has scrolled
          // down to read older rows) so a freshly loaded dashboard opens on
          // the latest activity, not the oldest backfilled row.
          var nearTop = feedEl.scrollTop < 4;

          // Search must find the text a human can actually read on the row -
          // the explanation sentence and the glossed reason-code words, not
          // just the raw codes/action type (round 5).
          var reasonGlosses = (row.reason_codes || []).map(function (code) {
            return REASON_DESCRIPTIONS[code] || "";
          }).join(" ");
          var entry = {
            li: li,
            row: row,
            session: row.session_id || null,
            time: Date.parse(row.ts),
            verdict: row.verdict,
            searchText: (
              row.action_type + " " + (row.target_path_class || "") + " " +
              (row.source_context || "") + " " + (row.reason_codes || []).join(" ") + " " +
              reasonGlosses + " " + (row.explanation || "") + " " + (row.headline || "") + " " +
              sessionLabel(row.session_id) + " " + knownRole(row.agent_role) + " " + outcome
            ).toLowerCase()
          };
          feedEntries.push(entry);
          // Round 7: was a bare `li.hidden = !matchesFilter(entry);` - with
          // the default filter now ALWAYS active ("Needs attention" isn't
          // "no filter"), the "N of M shown" count/no-match text needs to
          // stay current as rows stream in, not just when the user touches
          // a filter control. applyFeedFilter() re-derives every row's
          // `hidden` too, so this remains the single source of truth.
          applyFeedFilter();

          // Rows expand by mouse and touch, not only by Enter: clicking/
          // tapping a row makes it the roving-focus active row
          // (so subsequent arrow keys continue from here) and toggles the
          // same .expanded state Enter/Space does.
          li.addEventListener("click", function (e) {
            // Selecting text or pressing the button inside an open row must
            // not collapse it.
            if (details.contains(e.target)) { return; }
            setActiveFeedEntry(entry);
            toggleActiveFeedExplanation();
          });

          // The empty state is CSS-only (`#feed:not(:empty) ~ #feed-empty`) -
          // inserting the first row is enough to reveal the real list.
          // Prepend, not append: newest-first (round 8).
          feedEl.insertBefore(li, feedEl.firstChild);
          while (feedEl.children.length > MAX_FEED_ROWS) {
            // The oldest entry is still feedEntries[0] (push order never
            // changed) and, now that the DOM is newest-first, the oldest row
            // is correspondingly the LAST child, not the first.
            var removedEntry = feedEntries.shift();
            feedEl.removeChild(feedEl.lastChild);
            if (activeFeedEntry === removedEntry) { setActiveFeedEntry(null); }
            feedRowsEverTruncated = true;
            feedRowsDroppedCount += 1;
          }
          // Idempotent, not a one-way latch: re-hides if the row count ever
          // drops back under the cap (it never rises back above it once
          // trimmed, so this only ever shows once truncation has actually
          // happened - never merely upon first reaching the cap).
          feedTruncatedEl.hidden = !feedRowsEverTruncated || feedEntries.length < MAX_FEED_ROWS;
          if (feedRowsEverTruncated) {
            feedTruncatedEl.textContent =
              "older rows not shown (" + feedRowsDroppedCount + ") - see doberman log";
          }
          if (nearTop) {
            feedEl.scrollTop = 0;
          }
          renderSessionsSoon();
          syncStatsSoon();
          queueFeedArrivalAnnouncement(row.verdict);
        });
      } catch (e) {
        // EventSource unsupported/blocked - the feed just stays empty.
      }
    })();
  </script>
</body>
</html>
"""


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
