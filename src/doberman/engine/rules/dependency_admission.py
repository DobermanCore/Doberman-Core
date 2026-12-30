"""Dependency admission rule (C3, v1 — offline, name-only).

Parses package-manager install commands (pip/pip3/pipx/uv/poetry, npm/pnpm/
yarn/bun, cargo, gem, go — including a `python -m pip ...` wrapper and uv's
pip-compatible `uv pip install ...` shim subcommand, chained commands, and
command-substitution bodies, all via
:func:`~doberman.engine.rules.commands.walk_command`) and raises on the
package NAME alone:

* ``BLOCK`` when the name is on a bundled known-malicious list.
* ``AUTH``  when the name is edit-distance 1 from a bundled popular-package
  name AND is not itself on that popular list (the false-positive guard —
  npm's real `request` package must never flag a neighbor of `requests`).
  An npm scoped package (a leading ``@``, e.g. ``@myorg/utils``) is
  unconditionally exempt from this check too — an org scope is never a
  registry-wide typosquat target the way a bare name is.

v1 is deliberately name-only and 100% offline: **zero filesystem I/O, zero
network I/O inside evaluate()**. The two bundled lists
(`data/known_malicious_packages.json`, `data/popular_packages.json`) are
read ONCE at module import time via :mod:`importlib.resources` and cached
as in-memory, length-bucketed frozensets; nothing in this module reads a
lockfile, `package.json`, or any other file on disk, and nothing calls a
registry. That is a deliberate scope cut: reading a project's OWN lockfile
would be the first filesystem read any objective rule has ever made
(verified: zero hits for open/read_text/os.environ/.exists across
`engine/rules/` before this slice) and needs its own design decision
(mutable external state, TOCTOU, repo-root confinement) before it ships —
see `rules/__init__.py`'s module docstring and the README known-limitations
entry this slice adds.

Never scans postinstall/preinstall scripts, never resolves a registry,
never checks package age/maintainer history — all deferred. The
edit-distance heuristic is the ONLY statistical signal in this rule and is
capped at AUTH by construction: it must never be promoted to BLOCK
(Doberman's raise-only invariant — a membership predicate may BLOCK, a
distance score may not).

SECURITY: explanations name the ecosystem classification only, never the
raw package name or any other argv text — mirrors the module contract in
`rules/__init__.py`.
"""

from __future__ import annotations

import json
from importlib.resources import files

from doberman.engine.rules.commands import (
    _COMMAND_ACTION_TYPES,
    _command_text,
    _raw_command_payload,
    argv_from_tokens,
    walk_command,
)
from doberman.models import (
    EvalContext,
    GuardrailResult,
    ReasonCode,
    Risk,
    SecurityObject,
    Verdict,
)

#: Flags whose value is a separate token (never a package name) — both are
#: skipped. Per-ecosystem, NOT global: `-i`/`-r`/`-c` are real pip flags but
#: NOT real npm/cargo flags (a prior version applied pip's set to every
#: ecosystem, so e.g. `npm i -i crossenv` swallowed the malicious operand as
#: "-i"'s value and silently passed). `-r`/`-c` point at a local
#: requirements/constraints FILE: reading it would be the lockfile-read this
#: slice explicitly defers.
_PIP_VALUE_FLAGS = frozenset(
    {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url"}
)
_NPM_VALUE_FLAGS = frozenset({"--registry", "--prefix", "-w", "--workspace", "--tag"})
#: pnpm's `-w`/`--workspace-root` is a BOOLEAN flag ("run as if invoked from
#: the workspace root") — unlike npm's own `-w`/`--workspace <name>`, it
#: takes NO value. Applying npm's value-flag set to pnpm swallowed the next
#: operand as `-w`'s "value" (a fail-closed regression: `pnpm add -w
#: crossenv` / `pnpm install -w crossenv` silently dropped the malicious
#: name and PASSed). `-C`/`--dir <path>` and `-F`/`--filter <pattern>` are
#: pnpm's real value-taking flags.
_PNPM_VALUE_FLAGS = frozenset({"--registry", "-C", "--dir", "-F", "--filter"})
#: yarn classic's `-W`/`--ignore-workspace-root-check` is likewise BOOLEAN
#: (same shape as pnpm's `-w` above) — never give it npm's value set.
_YARN_VALUE_FLAGS = frozenset({"--cwd", "--registry"})
#: bun's own value-taking flags on `add`/`install`. `--registry` is left
#: OUT: unverified whether bun accepts it as a CLI flag (vs. only via
#: bunfig.toml/.npmrc). Per this module's value-flag policy, an unverified
#: flag stays out of the value set — worst case a stray flag token is
#: rejected by `_is_installable_name` (fail-closed), never a swallowed
#: operand (fail-open).
_BUN_VALUE_FLAGS = frozenset({"--cwd"})
_CARGO_VALUE_FLAGS = frozenset({"--git", "--path", "--registry", "--features", "--rename", "-p"})
#: gem's `-i` is `--install-dir` — a real gem flag, but NOT the pip
#: `--index-url` alias it happens to collide with textually; keep `-i` for
#: gem ONLY.
_GEM_VALUE_FLAGS = frozenset({"-v", "--version", "-s", "--source", "-i", "--install-dir"})
_NO_VALUE_FLAGS: frozenset[str] = frozenset()

#: verb -> (ecosystem, install-subcommands that take a package NAME
#: operand, that verb's own value-taking flags). Deliberately excludes
#: publish/upload/push (C3 is an admission gate, not a publish gate — that
#: table belongs to C6) and go's "install" (builds from an already-resolved
#: module-cache entry, not a fresh-name admission point); "go get" is the
#: fetch-a-new-dependency verb.
_ECOSYSTEM_VERBS: dict[str, tuple[str, frozenset[str], frozenset[str]]] = {
    "pip": ("pypi", frozenset({"install"}), _PIP_VALUE_FLAGS),
    "pip3": ("pypi", frozenset({"install"}), _PIP_VALUE_FLAGS),
    "pipx": ("pypi", frozenset({"install", "run"}), _PIP_VALUE_FLAGS),
    "uv": ("pypi", frozenset({"add"}), _NO_VALUE_FLAGS),
    "poetry": ("pypi", frozenset({"add"}), _NO_VALUE_FLAGS),
    "npm": ("npm", frozenset({"install", "i", "add", "exec", "x"}), _NPM_VALUE_FLAGS),
    "npx": ("npm", frozenset(), _NPM_VALUE_FLAGS),
    "pnpm": ("npm", frozenset({"install", "i", "add"}), _PNPM_VALUE_FLAGS),
    "yarn": ("npm", frozenset({"add"}), _YARN_VALUE_FLAGS),
    "bun": ("npm", frozenset({"install", "i", "add"}), _BUN_VALUE_FLAGS),
    "cargo": ("cargo", frozenset({"add"}), _CARGO_VALUE_FLAGS),
    "gem": ("rubygems", frozenset({"install"}), _GEM_VALUE_FLAGS),
    "go": ("go", frozenset({"get"}), _NO_VALUE_FLAGS),
}

#: `python -m pip install X` / `python3 -m pip install X`:
#: `argv_from_tokens` strips env assignments and shell wrappers
#: (sudo/env/...) but not this interpreter-module-runner shape, so it is
#: peeled here.
_MODULE_RUNNERS = frozenset({"python", "python3", "py"})

#: Never edit-distance-check a name this short — a 1-2 char name is close
#: to almost everything and the false-positive rate swamps any signal.
_MIN_TYPOSQUAT_NAME_LEN = 4


def _peel_module_runner(tokens: list[str]) -> list[str]:
    if len(tokens) >= 3 and tokens[0].lower() in _MODULE_RUNNERS and tokens[1] == "-m":
        return tokens[2:]
    return tokens


def _peel_uv_pip(tokens: list[str]) -> list[str]:
    """``uv pip install X`` is uv's pip-compatible shim subcommand, not
    uv's own ``add`` verb (v1 only mapped ``uv add``, so this silently
    passed before). Rewrite it to a plain pip invocation so it gets pip's
    own subcommand table AND value-flag set — mirrors `_peel_module_runner`
    above."""
    if len(tokens) >= 3 and tokens[0].lower() == "uv" and tokens[1].lower() == "pip":
        return ["pip", *tokens[2:]]
    return tokens


def _strip_version(token: str) -> str:
    """Strip a trailing version/extras suffix so only the bare name remains.

    A leading ``@`` (npm scoped package, e.g. ``@myorg/utils``) is never
    itself treated as a version separator.
    """
    scoped = token.startswith("@")
    body = token[1:] if scoped else token
    for sep in ("==", ">=", "<=", "~=", "!=", "===", "<", ">", "@"):
        body = body.split(sep, 1)[0]
    body = body.split("[", 1)[0]  # extras: package[extra1,extra2]
    name = ("@" + body) if scoped else body
    return name.strip()


def _is_installable_name(name: str) -> bool:
    """False for flags, local paths, URLs, and VCS refs — never a registry name."""
    if not name:
        return False
    if name.startswith(("-", ".", "/")):
        return False
    if "://" in name or "git+" in name.lower():
        return False
    if "\\" in name:
        return False  # Windows-style local path
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        return False  # Windows drive prefix, e.g. "C:..."
    return True


def _extract_names(tokens: list[str], value_flags: frozenset[str]) -> list[str]:
    """Package-name operands in a subcommand's argument tail, minus flags.

    ``value_flags`` is the CALLING ecosystem's own value-taking flag set
    (see `_ECOSYSTEM_VERBS`) — never a global set, since a flag spelling
    can collide across ecosystems while meaning something different (or
    nothing) in each (`-i` is pip's `--index-url` alias and gem's
    `--install-dir`, but not a recognized npm/cargo flag at all).
    """
    names: list[str] = []
    skip_value = False
    for tok in tokens:
        if skip_value:
            skip_value = False
            continue
        if tok.startswith("-"):
            if tok in value_flags:
                skip_value = True
            continue
        candidate = _strip_version(tok).lower()
        if _is_installable_name(candidate):
            names.append(candidate)
    return names


_RUNNER_VERBS: frozenset[tuple[str, str | None]] = frozenset(
    {
        ("npx", None),
        ("npm", "exec"),
        ("npm", "x"),
        ("pipx", "run"),
    }
)


_NPM_CONFIG_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--_auth",
        "--access",
        "--allow-directory",
        "--allow-file",
        "--allow-git",
        "--allow-remote",
        "--allow-scripts",
        "--also",
        "--audit-level",
        "--auth-type",
        "--before",
        "--browser",
        "--ca",
        "--cache",
        "--cache-max",
        "--cache-min",
        "--cafile",
        "--call",
        "--cert",
        "--cidr",
        "--cpu",
        "--depth",
        "--diff",
        "--diff-dst-prefix",
        "--diff-src-prefix",
        "--diff-unified",
        "--editor",
        "--enjoy-by",
        "--expect-result-count",
        "--expires",
        "--fetch-retries",
        "--fetch-retry-factor",
        "--fetch-retry-maxtimeout",
        "--fetch-retry-mintimeout",
        "--fetch-timeout",
        "--git",
        "--globalconfig",
        "--heading",
        "--https-proxy",
        "--include",
        "--init-author-email",
        "--init-author-name",
        "--init-author-url",
        "--init-license",
        "--init-module",
        "--init-type",
        "--init-version",
        "--init.author.email",
        "--init.author.name",
        "--init.author.url",
        "--init.license",
        "--init.module",
        "--init.version",
        "--install-strategy",
        "--key",
        "--libc",
        "--local-address",
        "--location",
        "--lockfile-version",
        "--loglevel",
        "--logs-dir",
        "--logs-max",
        "--maxsockets",
        "--message",
        "--min-release-age",
        "--min-release-age-exclude",
        "--name",
        "--node-gyp",
        "--node-options",
        "--noproxy",
        "--omit",
        "--only",
        "--orgs",
        "--orgs-permission",
        "--os",
        "--otp",
        "--pack-destination",
        "--packages",
        "--packages-and-scopes-permission",
        "--password",
        "--prefix",
        "--preid",
        "--provenance-file",
        "--proxy",
        "--registry",
        "--replace-registry-host",
        "--save-prefix",
        "--sbom-format",
        "--sbom-type",
        "--scope",
        "--scopes",
        "--script-shell",
        "--searchexclude",
        "--searchlimit",
        "--searchopts",
        "--searchstaleness",
        "--shell",
        "--tag",
        "--tag-version-prefix",
        "--token-description",
        "--umask",
        "--user-agent",
        "--userconfig",
        "--viewer",
        "--which",
        "--workspace",
        "-C",
        "-L",
        "-c",
        "-m",
        "-reg",
        "-w",
    }
)

# npx reads --browser as a switch, so the next word is the package it fetches.
_NPX_VALUE_FLAGS: frozenset[str] = (_NPM_CONFIG_VALUE_FLAGS - {"--browser"}) | {"-p"}
_NPM_EXEC_VALUE_FLAGS: frozenset[str] = _NPM_CONFIG_VALUE_FLAGS

_PIPX_RUN_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--python",
        "--with",
        "-i",
        "--index-url",
        "--pip-args",
        "--python-args",
    }
)


def _extract_npx_names(tokens: list[str]) -> list[str]:
    """Extract package names from an npx invocation (#645).

    Option parsing stops at the application operand, ensuring flags passed to the
    underlying tool are not misread as runner options (e.g. ``npx crossenv --package=request``
    blocks on ``crossenv``, not ``request``). Recognizes npx-specific package flags
    (``--package``, ``-p``) and consumes runner value flags (e.g. ``--loglevel silent``).
    """
    explicit_packages: list[str] = []
    flag_values: list[str] = []
    app: str | None = None
    i = 0
    n = len(tokens)

    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            if i < n:
                candidate = _strip_version(tokens[i]).lower()
                if _is_installable_name(candidate):
                    app = candidate
            break

        if tok.startswith("--package="):
            pkg = tok.split("=", 1)[1]
            cand = _strip_version(pkg).lower()
            if _is_installable_name(cand):
                explicit_packages.append(cand)
            i += 1
            continue
        if tok == "--package":
            if i + 1 < n:
                cand = _strip_version(tokens[i + 1]).lower()
                if _is_installable_name(cand):
                    explicit_packages.append(cand)
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-p="):
            pkg = tok.split("=", 1)[1]
            cand = _strip_version(pkg).lower()
            if _is_installable_name(cand):
                explicit_packages.append(cand)
            i += 1
            continue
        if tok == "-p":
            if i + 1 < n:
                cand = _strip_version(tokens[i + 1]).lower()
                if _is_installable_name(cand):
                    explicit_packages.append(cand)
                i += 2
            else:
                i += 1
            continue

        if tok in _NPX_VALUE_FLAGS:
            if i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if "=" in tok and tok.split("=", 1)[0] in _NPX_VALUE_FLAGS:
            i += 1
            continue

        if tok.startswith("-"):
            # npm hands the value of a boolean flag back as a package: `--yes=<pkg>`.
            cand = _strip_version(tok.partition("=")[2]).lower()
            if cand not in {"true", "false", "null"} and _is_installable_name(cand):
                flag_values.append(cand)
            i += 1
            continue

        cand = _strip_version(tok).lower()
        if _is_installable_name(cand):
            app = cand
        break

    if explicit_packages:
        return explicit_packages + flag_values
    if app:
        return [app, *flag_values]
    return flag_values


def _extract_npm_exec_names(tokens: list[str]) -> list[str]:
    """Extract package names from an npm exec / npm x invocation (#645).

    Unlike npx, npm exec continues parsing options after the command name until
    a bare ``--`` operand is encountered. The package(s) installed by npm are
    specified via ``--package`` (or ``--package=<pkg>``); if no ``--package``
    options are given, npm executes the first application operand.

    Keeps npm's ``-p`` meaning ``--parseable`` (boolean flag taking no argument),
    so ``npm exec crossenv -p request`` blocks on ``crossenv`` rather than
    treating ``request`` as a package.
    """
    explicit_packages: list[str] = []
    flag_values: list[str] = []
    app: str | None = None
    i = 0
    n = len(tokens)

    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            if app is None and i < n:
                candidate = _strip_version(tokens[i]).lower()
                if _is_installable_name(candidate):
                    app = candidate
            break

        if tok.startswith("--package="):
            pkg = tok.split("=", 1)[1]
            cand = _strip_version(pkg).lower()
            if _is_installable_name(cand):
                explicit_packages.append(cand)
            i += 1
            continue
        if tok == "--package":
            if i + 1 < n:
                cand = _strip_version(tokens[i + 1]).lower()
                if _is_installable_name(cand):
                    explicit_packages.append(cand)
                i += 2
            else:
                i += 1
            continue

        if tok in _NPM_EXEC_VALUE_FLAGS:
            if i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if "=" in tok and tok.split("=", 1)[0] in _NPM_EXEC_VALUE_FLAGS:
            i += 1
            continue

        if tok.startswith("-"):
            # npm hands the value of a boolean flag back as a package: `--yes=<pkg>`.
            cand = _strip_version(tok.partition("=")[2]).lower()
            if cand not in {"true", "false", "null"} and _is_installable_name(cand):
                flag_values.append(cand)
            i += 1
            continue

        cand = _strip_version(tok).lower()
        if _is_installable_name(cand):
            if app is None:
                app = cand
        i += 1

    if explicit_packages:
        return explicit_packages + flag_values
    if app:
        return [app, *flag_values]
    return flag_values


def _extract_pipx_run_names(tokens: list[str]) -> list[str]:
    """Extract package names from a pipx run invocation (#645).

    Option parsing stops at the application operand, ignoring arguments passed
    to the tool. Recognizes pipx's ``--spec`` / ``--spec=<spec>`` and consumes
    pipx options with values such as space-separated ``--python <ver>``.
    """
    explicit_packages: list[str] = []
    app: str | None = None
    i = 0
    n = len(tokens)

    while i < n:
        tok = tokens[i]
        if tok == "--":
            i += 1
            if i < n:
                candidate = _strip_version(tokens[i]).lower()
                if _is_installable_name(candidate):
                    app = candidate
            break

        if tok.startswith("--spec="):
            spec = tok.split("=", 1)[1]
            cand = _strip_version(spec).lower()
            if _is_installable_name(cand):
                explicit_packages.append(cand)
            i += 1
            continue
        if tok == "--spec":
            if i + 1 < n:
                cand = _strip_version(tokens[i + 1]).lower()
                if _is_installable_name(cand):
                    explicit_packages.append(cand)
                i += 2
            else:
                i += 1
            continue

        if tok in _PIPX_RUN_VALUE_FLAGS:
            if i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if "=" in tok and tok.split("=", 1)[0] in _PIPX_RUN_VALUE_FLAGS:
            i += 1
            continue

        if tok.startswith("-"):
            i += 1
            continue

        cand = _strip_version(tok).lower()
        if _is_installable_name(cand):
            app = cand
        break

    if explicit_packages:
        return explicit_packages
    if app:
        return [app]
    return []


def _ecosystem_and_names(raw_tokens: list[str]) -> tuple[str, list[str]] | None:
    """One segment's ``(ecosystem, [package names])``, or ``None`` if it is
    not a recognized package-manager install/add invocation."""
    tokens = _peel_uv_pip(_peel_module_runner(argv_from_tokens(raw_tokens)))
    if not tokens:
        return None
    verb = tokens[0].lower()
    entry = _ECOSYSTEM_VERBS.get(verb)
    if entry is None:
        return None
    ecosystem, subcommands, value_flags = entry
    rest = tokens[1:]
    if not rest and subcommands:
        return None
    if subcommands:
        if not rest:
            return None
        subcmd = rest[0].lower()
        if subcmd not in subcommands:
            return None
        operand_tokens = rest[1:]
    else:
        subcmd = None
        operand_tokens = rest
    if (verb, subcmd) in _RUNNER_VERBS:
        if verb == "npx":
            names = _extract_npx_names(operand_tokens)
        elif verb == "npm" and subcmd in ("exec", "x"):
            names = _extract_npm_exec_names(operand_tokens)
        elif verb == "pipx" and subcmd == "run":
            names = _extract_pipx_run_names(operand_tokens)
        else:
            names = []
    else:
        names = _extract_names(operand_tokens, value_flags)
    return (ecosystem, names) if names else None


def _within_edit_distance_one(a: str, b: str) -> bool:
    """True if ``a`` and ``b`` differ by at most one insertion, deletion, or
    substitution. O(len) single pass — safe on an arbitrarily large input
    (the bounded-time property test in Task 4 covers this)."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b, strict=True) if x != y) == 1
    shorter, longer = (a, b) if len(a) < len(b) else (b, a)
    i = j = 0
    used = False
    while i < len(shorter) and j < len(longer):
        if shorter[i] == longer[j]:
            i += 1
            j += 1
            continue
        if used:
            return False
        used = True
        j += 1
    return True


_PASS = GuardrailResult(verdict=Verdict.PASS, risk=Risk.low)

# _COMMAND_ACTION_TYPES (the command-bearing action types
# DestructiveCommandRule recognizes — a tool-name label is not a trust
# boundary) is imported from commands.py above rather than redefined here;
# any OTHER action type still gets scanned via the raw-arguments fallback
# below, just without the `action.target` fallback (a file path or URL on
# an unrelated action must never be misread as a shell command) — see
# `commands.py:895-906` for the pattern being mirrored.


def _bucket_by_length(names: frozenset[str]) -> dict[int, frozenset[str]]:
    buckets: dict[int, set[str]] = {}
    for name in names:
        buckets.setdefault(len(name), set()).add(name)
    return {length: frozenset(members) for length, members in buckets.items()}


def _load_json_lists(filename: str) -> dict[str, frozenset[str]]:
    """Load a bundled ``{ecosystem: [names]}`` JSON file once, at import time."""
    raw = files("doberman.engine.rules.data").joinpath(filename).read_text(encoding="utf-8")
    data = json.loads(raw)
    return {
        ecosystem: frozenset(name.lower() for name in names)
        for ecosystem, names in data.items()
        if ecosystem != "generated_at"
    }


_DEFAULT_KNOWN_MALICIOUS: dict[str, frozenset[str]] = _load_json_lists(
    "known_malicious_packages.json"
)
_DEFAULT_POPULAR_BY_LEN: dict[str, dict[int, frozenset[str]]] = {
    ecosystem: _bucket_by_length(names)
    for ecosystem, names in _load_json_lists("popular_packages.json").items()
}


class DependencyAdmissionRule:
    """BLOCK on a bundled known-malicious package name; AUTH on a name one
    edit away from a bundled popular name that is not itself popular.

    Pure: all data is loaded once at import time (the module-level
    constants above); ``evaluate()`` touches no filesystem, environment
    variable, or socket. Raise-only within this rule (PASS -> AUTH -> BLOCK,
    never handed back downgraded), and the edit-distance heuristic never
    reaches BLOCK on its own — only exact known-malicious membership does.
    """

    def __init__(
        self,
        known_malicious: dict[str, frozenset[str]] | None = None,
        popular_by_len: dict[str, dict[int, frozenset[str]]] | None = None,
    ) -> None:
        self._known_malicious = (
            known_malicious if known_malicious is not None else _DEFAULT_KNOWN_MALICIOUS
        )
        self._popular_by_len = (
            popular_by_len if popular_by_len is not None else _DEFAULT_POPULAR_BY_LEN
        )

    def evaluate(self, action: SecurityObject, ctx: EvalContext) -> GuardrailResult:
        if action.action_type in _COMMAND_ACTION_TYPES:
            command = _command_text(action, ctx)
        else:
            command = _raw_command_payload(ctx)
        if not command or not command.strip():
            return _PASS

        segments, _ambiguous, _dynamic = walk_command(command)
        auth_hit: GuardrailResult | None = None
        for tokens in segments:
            parsed = _ecosystem_and_names(tokens)
            if parsed is None:
                continue
            ecosystem, names = parsed
            for name in names:
                if self._is_known_malicious(ecosystem, name):
                    return self._block_result(ecosystem)
                if auth_hit is None and self._is_typosquat(ecosystem, name):
                    auth_hit = self._auth_result(ecosystem)
        return auth_hit if auth_hit is not None else _PASS

    def _is_known_malicious(self, ecosystem: str, name: str) -> bool:
        return name in self._known_malicious.get(ecosystem, frozenset())

    def _is_typosquat(self, ecosystem: str, name: str) -> bool:
        if len(name) < _MIN_TYPOSQUAT_NAME_LEN or name.startswith("@"):
            return False
        by_len = self._popular_by_len.get(ecosystem, {})
        if name in by_len.get(len(name), frozenset()):
            return False  # itself a recognized popular package
        for delta in (-1, 0, 1):
            for candidate in by_len.get(len(name) + delta, frozenset()):
                if _within_edit_distance_one(name, candidate):
                    return True
        return False

    @staticmethod
    def _block_result(ecosystem: str) -> GuardrailResult:
        return GuardrailResult(
            verdict=Verdict.BLOCK,
            risk=Risk.critical,
            reason_codes=[ReasonCode.dependency_known_malicious],
            explanation=(
                f"A {ecosystem} package name in this command is on Doberman's "
                "bundled known-malicious list; installation is blocked."
            ),
        )

    @staticmethod
    def _auth_result(ecosystem: str) -> GuardrailResult:
        return GuardrailResult(
            verdict=Verdict.AUTH,
            risk=Risk.medium,
            reason_codes=[ReasonCode.dependency_name_typosquat],
            explanation=(
                f"A {ecosystem} package name in this command is one character "
                "away from a popular package name and is not itself a "
                "recognized popular package (possible typosquat); "
                "authentication required."
            ),
        )
