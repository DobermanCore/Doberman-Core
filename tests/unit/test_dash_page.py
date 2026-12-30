"""Guards on the dashboard page itself (``src/doberman/dash/page.html``).

CI has no browser, so these pin the few lines of the page that carry a safety or
an honesty promise. Layout and wording are free to change.
"""

from __future__ import annotations

import re

import pytest

from doberman.dash.app import _HTML_SHELL, _render_shell


def _function(name: str) -> str:
    start = _HTML_SHELL.index(f"function {name}(")
    return _HTML_SHELL[start : _HTML_SHELL.index("\n      }\n", start)]


def test_page_is_self_contained(tmp_path):
    page = _render_shell(str(tmp_path))
    assert "%%DASH_" not in page
    assert page.count("data:font/woff2;base64,") == 2
    # A dashboard for a local security tool must not call out. The SVG namespace is a name.
    remote = re.findall(r"https?://[^\s\"')]+", page)
    assert set(remote) <= {"http://www.w3.org/2000/svg"}


def test_values_never_reach_the_page_as_markup():
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in _HTML_SHELL


def test_an_answer_takes_two_presses():
    arm = _function("armable")
    assert 'if (btn.dataset.armed === "1") { rest(); run(); return; }' in arm
    assert arm.count("run()") == 1
    # A held key repeats; it may arm a button but not confirm it.
    assert 'if (e.repeat && (e.key === "Enter" || e.key === " ")' in _HTML_SHELL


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
    assert "waitingCards().length === added.length" in _function("renderPending")


def test_lowering_the_mode_is_armed_first_and_leaving_reverts_it():
    assert 'if (modeDirection() === "lower" && !modeArmTimer) {' in _HTML_SHELL
    assert "resetModeChange();" in _function("setView")


def test_code_fields_are_masked():
    assert 'code.type = "password";' in _function("buildCard")
    assert re.search(r'id="mode-code" type="password"', _HTML_SHELL)


def test_on_guard_needs_a_known_enforcing_dial():
    assert 'return GUARD_TEXT[enforcement] || "Connecting";' in _HTML_SHELL
    assert "setEnforcement(null)" in _function("refreshStats")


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
