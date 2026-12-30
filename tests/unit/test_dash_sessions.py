"""Dashboard sessions strip, triage cards and the three bugs fixed with them.

The served page is one inline script, so these pin the source of each rule; the
behaviour itself is exercised in a real browser before a release.
"""

from __future__ import annotations

import re

from starlette.testclient import TestClient

from doberman.dash.app import _HTML_SHELL, create_app


def _function(name: str) -> str:
    start = _HTML_SHELL.index(f"function {name}(")
    return _HTML_SHELL[start : _HTML_SHELL.index("\n      }", start)]


def _z_index(selector: str) -> int:
    start = _HTML_SHELL.index(selector + " {")
    rule = _HTML_SHELL[start : _HTML_SHELL.index("}", start)]
    match = re.search(r"z-index: (\d+)", rule)
    assert match, selector
    return int(match.group(1))


def test_mode_form_sheet_sits_above_its_own_scrim():
    """At 390px the form rendered under the scrim, so Save could not be tapped."""
    assert _z_index("  #mode-form") > _z_index("  #mode-scrim")


def test_popover_is_clamped_to_both_viewport_edges():
    """At 1440px the form's left edge was off screen."""
    block = _function("anchorPopover")
    assert "Math.max(" in block
    assert "Math.min(" in block


def test_a_good_poll_never_reenables_an_expired_or_resolving_card():
    """clearPendingStale used to enable every button on every 2s poll."""
    block = _function("clearPendingStale")
    assert "disabled = false" not in block
    assert "if (!card.stale) { return; }" in block
    assert "return !(card.busy || card.stale || card.expired || card.done);" in _HTML_SHELL
    assert "disabled = !isAnswerable(card);" in _function("syncCardButtons")


def test_keyboard_targets_the_first_answerable_card():
    assert "var firstCard = firstAnswerableCard();" in _HTML_SHELL
    assert "filter(isAnswerable)[0]" in _function("firstAnswerableCard")


def test_reconnect_backfill_does_not_duplicate_rows():
    """Every EventSource reconnect replays the last 50 decisions."""
    seen = _HTML_SHELL.index("if (seenRowIds.has(row.id)) { return; }")
    assert seen < _HTML_SHELL.index('li.id = "feed-row-"')


def test_session_ids_are_only_ever_shown_short():
    assert "id.slice(0, 8)" in _function("sessionLabel")
    # Every other use is grouping, never text, an attribute or a dataset key.
    for line in _HTML_SHELL.splitlines():
        if "session_id" in line and re.search(r"textContent|setAttribute|dataset|title", line):
            raise AssertionError(line)


def test_a_zero_human_confirmed_is_not_called_denied():
    """0 also covers a timeout and a remembered approval."""
    block = _function("rowOutcome")
    assert 'if (row.human_confirmed == null) { return "outcome not recorded"; }' in block
    assert 'if (!row.human_confirmed) { return "not approved by you"; }' in block
    assert "denied" not in block


def test_bare_key_shortcuts_ignore_browser_chords():
    assert "if (e.ctrlKey || e.metaKey || e.altKey) { return; }" in _HTML_SHELL


def test_bare_keys_cannot_arm_a_card_behind_the_mode_form():
    gate = _HTML_SHELL.index("if (!modeForm.hidden) { return; }\n        var tag")
    assert gate < _HTML_SHELL.index("var firstCard = firstAnswerableCard();")


def test_served_page_has_the_sessions_strip(tmp_path):
    html = TestClient(create_app("tok", str(tmp_path))).get("/").text
    assert 'id="sessions-list"' in html
    assert 'id="session-select"' in html
    assert ".innerHTML" not in html


def test_outcome_and_what_is_left_are_one_announcement():
    """The announcer holds one message: a second one in the same tick wins."""
    assert "syncWaiting(done.textContent);" in _function("resolveApproval")
    assert "announce(" not in _function("resolveApproval")
    assert "announce(" not in _function("expireCard")
    assert "announce(" not in _function("renderGuard")
    block = _function("updateGuardStatus")
    assert "count !== announcedWaiting" in block
    assert block.count("announce(") == 1


def test_on_guard_needs_a_loaded_enforcement_dial():
    assert "var currentEnforcement = null;" in _HTML_SHELL
    assert "setEnforcement(null);" in _function("refreshStats")
    block = _function("renderGuard")
    unknown = block.index("!ENFORCEMENT_GUARD_TEXT[currentEnforcement]")
    assert unknown < block.index("text = ENFORCEMENT_GUARD_TEXT[currentEnforcement];")


def test_session_labels_are_unique_and_never_option_values():
    assert "for (var n = 2; used.indexOf(short) !== -1; n += 1)" in _function("sessionLabel")
    assert "sessionOptionKeys[Number(sessionSelect.value)]" in _HTML_SHELL


def test_a_held_key_cannot_complete_a_two_step_button():
    start = _HTML_SHELL.index('if (e.repeat && (e.key === "Enter" || e.key === " ")')
    assert "e.preventDefault();" in _HTML_SHELL[start : start + 200]
