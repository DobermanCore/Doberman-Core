from __future__ import annotations

import json
import re

import pytest
from starlette.testclient import TestClient

from doberman.auth.dashboard_prompter import DEFAULT_TIMEOUT_S
from doberman.dash.app import _HTML_SHELL, _feed_row, _render_shell, create_app
from doberman.policy.modes import SecurityMode


def _function(name: str) -> str:
    start = _HTML_SHELL.index(f"function {name}(")
    return _HTML_SHELL[start : _HTML_SHELL.index("\n      }\n", start)]


def test_page_is_self_contained(tmp_path):
    page = _render_shell(str(tmp_path))
    assert "%%DASH_" not in page
    assert page.count("data:font/woff2;base64,") == 2
    remote = re.findall(r"https?://[^\s\"')]+", page)
    assert set(remote) <= {"http://www.w3.org/2000/svg"}


def test_values_never_reach_the_page_as_markup():
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in _HTML_SHELL


def test_an_answer_takes_two_presses():
    arm = _function("armable")
    armed = arm[arm.index('if (btn.dataset.armed === "1") {') : arm.index("run();")]
    assert "if (performance.now() - armedAt < DOUBLE_CLICK_MS) { return; }" in armed
    assert arm.count("run()") == 1
    assert "if (!ready || ready()) { run(); }" in arm
    held = _HTML_SHELL[_HTML_SHELL.index('if (e.repeat && (e.key === "Enter" || e.key === " ")') :]
    assert "e.preventDefault();" in held[:200]


def test_a_key_arms_only_the_approval_on_screen():
    by_key = _function("armByKey")
    assert "recordVisible() && selected && selected.card && isAnswerable(selected.card)" in by_key
    opened = by_key[by_key.index("if (!showing) {") : by_key.index("const btn")]
    assert "return;" in opened and "click()" not in opened


def test_expired_stale_or_sending_approvals_cannot_be_answered():
    assert "!(card.busy || card.stale || card.expired || card.done)" in _HTML_SHELL
    assert "card.approve.disabled = card.deny.disabled = !isAnswerable(card);" in _HTML_SHELL


def test_the_next_approval_never_replaces_the_one_just_answered():
    assert "firstAnswerable" not in _function("dropCard")
    pending = _function("renderPending")
    assert "waitingCards().length === added.length" in pending
    assert "performance.now() - shownLeftAt >= SETTLE_MS" in pending
    assert "shownLeftAt = performance.now();" in _function("dropCard")


def test_lowering_the_mode_is_armed_first_and_leaving_reverts_it():
    assert 'if (modeDirection() === "lower" && !modeArmTimer) {' in _HTML_SHELL
    assert "performance.now() - modeArmedAt < DOUBLE_CLICK_MS) { return; }" in _HTML_SHELL
    assert "disarmMode();" in _function("syncModeChange")
    assert "resetModeChange();" in _function("setView")


def test_code_fields_are_masked():
    assert 'code.type = "password";' in _function("buildCard")
    assert re.search(r'id="mode-code" type="password"', _HTML_SHELL)


def test_on_guard_needs_a_known_enforcing_dial():
    assert 'return GUARD_TEXT[enforcement] || "Connecting";' in _HTML_SHELL
    assert "setEnforcement(null)" in _function("refreshStats")
    assert "AbortSignal.timeout(" in _function("api")


def test_an_approval_that_needs_a_code_is_not_called_approved():
    resolve = _function("resolve")
    assert "const sent = card.row.needs_totp" in resolve
    assert ': sent ? "Sent - Doberman checks the code before the action runs."' in resolve
    assert "released to the agent" not in resolve
    assert "/^\\d{6}$/.test(code.value.trim())" in _function("buildCard")


def test_shortcuts_ignore_browser_chords_and_a_half_made_mode_change():
    assert "if (!shortcutsOn() || e.ctrlKey || e.metaKey || e.altKey" in _HTML_SHELL
    assert 'if (view === "protection" && modeDirection() !== "none") { return; }' in _HTML_SHELL


def test_a_rejected_token_is_forgotten():
    health = _function("checkHealth")
    assert "if (err.status === 401) {" in health
    assert "window.sessionStorage.removeItem(TOKEN_KEY)" in health
    assert "Reopen the link that doberman dash printed" in _HTML_SHELL


def test_monitor_alerts_and_unrecorded_outcomes_are_not_overstated():
    assert 'return "ALERT";' in _function("displayVerdict")
    words = _function("outcome")
    for text in ("not enforced", "outcome not recorded", "not approved by you"):
        assert text in words
    assert "denied" not in words


def test_a_reconnect_does_not_repeat_rows():
    assert "if (seenIds.has(row.id)) { return; }" in _function("addRow")


def test_full_session_ids_are_never_shown():
    shown = [
        line
        for line in _HTML_SHELL.splitlines()
        if "session_id" in line and re.search(r"\bel\(", line)
    ]
    assert shown
    for line in shown:
        assert "sessionLabel(row.session_id)" in line or 'row.session_id ? "Show' in line, line


@pytest.mark.parametrize("scheme", [0, 1], ids=["light", "dark"])
def test_text_colours_pass_wcag_aa_on_every_surface(scheme):
    tokens = {
        name: values[scheme]
        for name, *values in re.findall(
            r"--([a-z0-9-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\)", _HTML_SHELL
        )
    }

    def luminance(colour: str) -> float:
        channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    def ratio(a: str, b: str) -> float:
        high, low = sorted((luminance(tokens[a]), luminance(tokens[b])), reverse=True)
        return (high + 0.05) / (low + 0.05)

    for text in ("ink", "ink-2", "ink-3", "pass", "auth", "block", "ambient"):
        for surface in ("rail", "bg", "panel", "raise", "sel"):
            assert ratio(text, surface) >= 4.5, (text, surface, round(ratio(text, surface), 2))
    for text in ("ink", "ink-2", "auth"):
        for surface in ("auth-bg", "auth-sel"):
            assert ratio(text, surface) >= 4.5, (text, surface, round(ratio(text, surface), 2))


def test_page_never_contains_the_token(tmp_path):
    token = "test-dash-token-0123456789"  # noqa: S105
    resp = TestClient(create_app(token, str(tmp_path))).get("/")
    assert resp.status_code == 200
    assert token not in resp.text


def test_project_name_is_on_the_page_and_in_the_live_title(tmp_path):
    page = _render_shell(str(tmp_path))
    assert page.count(f">{tmp_path.name}<") == 2
    assert 'document.title = (waitingCount ? "(" + waitingCount + ") " : "") + BASE_TITLE;' in page


def test_page_stops_answering_when_the_server_does():
    assert f"const DASHBOARD_AUTHORITY_S = {DEFAULT_TIMEOUT_S:g};" in _HTML_SHELL
    expire = _function("expire")
    assert "card.expired = true;" in expire
    assert "This question moved to your terminal. Answer it there." in expire
    assert "if (card.expired || card.done) { return false; }" in _function("tickCards")


def test_a_poll_keeps_the_approval_being_answered():
    pending = _function("renderPending")
    assert "rows.filter((row) => !cards.has(row.id))" in pending
    assert "!listed.has(card.row.id) && !card.busy" in pending


def test_waiting_approvals_are_announced_once_per_change():
    sync = _function("syncWaiting")
    assert "const changed = waitingCount !== announcedWaiting;" in sync
    assert "if (!changed && !said) { return; }" in sync
    assert sync.count("announce(") == 1


def test_new_rows_are_summed_up_not_read_one_by_one():
    feed = re.search(r'<ul id="feed"[^>]*>', _HTML_SHELL).group()
    assert "aria-live" not in feed and "role=" not in feed
    arrival = _function("queueArrival")
    assert "if (!announceOn()) { return; }" in arrival
    assert "arrivalTimer = arrivalTimer || setTimeout(" in arrival


def test_page_keeps_itself_fresh():
    assert "refreshStats();" in _function("drawSoon")
    assert "setInterval(refreshStats, 5000);" in _HTML_SHELL
    assert "setInterval(refreshPending, PENDING_POLL_MS);" in _HTML_SHELL
    assert 'document.visibilityState === "visible") { refreshPending(); }' in _HTML_SHELL


def test_rows_that_need_review_come_first_and_the_newest_leads():
    assert "let showAll = false;" in _HTML_SHELL
    assert 'entry.row.verdict === "PASS") { return false; }' in _function("matches")
    assert "shown = entries.filter(matches).reverse();" in _function("renderList")
    assert "entries.shift(); droppedRows += 1;" in _function("addRow")
    assert "Older rows: doberman log" in _function("renderList")


def test_search_covers_the_words_on_screen():
    entry = _function("buildEntry")
    text = entry[entry.index("entry.text = [") :]
    for part in ("headline(row)", "row.explanation", "outcome(row)", "REASON_DESCRIPTIONS[code]"):
        assert part in text


def test_copy_and_export_contain_only_the_redacted_row():
    assert "JSON.stringify(what, null, 2)" in _HTML_SHELL
    assert "const what = selected && (selected.card || selected.entry).row;" in _HTML_SHELL
    assert "shown.map((e) => JSON.stringify(e.row))" in _function("exportRows")


def test_every_mode_is_explained_and_lowering_says_what_it_does():
    start = _HTML_SHELL.index("const MODE_TEXT = {")
    text = _HTML_SHELL[start : _HTML_SHELL.index("};", start)]
    for mode in SecurityMode:
        assert f"\n        {mode.value}: " in text, mode
    assert "lets more through without asking" in _function("syncModeChange")
    assert (
        "Hard blocks (secrets, destructive commands, protected paths) stay in force" in _HTML_SHELL
    )


def test_code_fields_have_visible_labels():
    card = _function("buildCard")
    assert 'el("label", "", "6-digit code")' in card and "label.appendChild(code);" in card
    assert re.search(r"<label id=\"mode-code-row\">[^<]+<input[^>]*id=\"mode-code\"", _HTML_SHELL)


def test_the_list_is_one_tab_stop_with_a_visible_focus_ring():
    assert "btn.tabIndex = btn === stop ? 0 : -1;" in _function("renderSelection")
    assert ":focus-visible { outline: 2px solid var(--ink);" in _HTML_SHELL
    assert ".row:focus-visible { outline: none" not in _HTML_SHELL


def test_touch_targets_theme_and_motion_follow_the_reader():
    coarse = _HTML_SHELL[_HTML_SHELL.index("@media (pointer: coarse) {") :][:300]
    assert ".row" in coarse and ".btn" in coarse and "min-height: 44px" in coarse
    for theme in ("light", "dark"):
        assert f':root[data-theme="{theme}"] {{ color-scheme: {theme}; }}' in _HTML_SHELL
    assert "@media (prefers-reduced-motion: reduce)" in _HTML_SHELL


def test_settings_persist_per_browser():
    for control in ("announce-toggle", "shortcuts-toggle"):
        assert f'bindToggle("{control}", "doberman-dash-' in _HTML_SHELL
    assert "store.set(key, " in _function("bindToggle")
    assert 'store.set("doberman-dash-theme", theme)' in _HTML_SHELL


def test_hidden_elements_stay_hidden():
    assert "\n  [hidden] { display: none !important; }" in _HTML_SHELL


def test_page_has_no_em_dash():
    assert "\u2014" not in _HTML_SHELL


def test_an_approval_says_the_raw_command_is_in_the_terminal():
    assert "The raw command stays in your terminal." in _HTML_SHELL
    assert "Doberman never shows the raw command here" not in _HTML_SHELL


def _stored(verdict: str) -> dict:
    return {
        "id": 1,
        "ts": "2026-07-07T00:00:00+00:00",
        "agent_role": "cli",
        "action_type": "shell_exec",
        "target_path_class": None,
        "risk": "critical",
        "source_context": "user",
        "final_verdict": verdict,
        "decided_layer": "objective",
        "reason_codes_json": json.dumps(["destructive_command"]),
    }


def test_feed_row_headline_leads_a_block_and_is_empty_for_a_pass():
    assert "blocked" in _feed_row(_stored("BLOCK"))["headline"]
    assert _feed_row(_stored("PASS"))["headline"] == ""


def test_feed_row_explanation_omits_the_reasons_clause():
    explanation = _feed_row(_stored("BLOCK"))["explanation"]
    assert "Reasons:" not in explanation
    assert "Doberman decided BLOCK" in explanation
