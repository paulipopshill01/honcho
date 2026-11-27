"""CI guard: content-hash pin + semantic sentinels for the Docker entrypoints.

Context (t_3c741d37, Viktor call on t_09525fb1 item 5 -- WARRANTED):

``docker/entrypoint.sh`` and ``docker/deriver-entrypoint.sh`` assemble
CACHE_URL / AUTH_JWT_SECRET / LLM_OPENAI_API_KEY from mounted
``/run/secrets/*`` files at container start specifically so those values
never sit in ``Config.Env`` / ``docker inspect`` output (CWE-214). No other
test in this suite ever executes these files. A future vendor
reconciliation that naively takes "theirs" on a conflict in either file
would silently revert to the vendor's plaintext-env version and nothing
here would fail -- that's the gap this module closes.

Three mechanisms, NOT all equally strong (Viktor, t_409b4dba F-1):

1. Full-file SHA-256 pin (STRICT). Catches *any* byte change, including
   ones that preserve behavior (e.g. a vendor merge that re-flows comments).
   A deliberate, reviewed change to either file must update the pin below
   in the same commit. **This is the primary vendor-wins catcher.**
2. Semantic sentinels (presence-only). Independent of the hash: asserts the
   secret-file assembly lines (``/run/secrets/<name>``) are still present,
   so a change that updates the pin to match a regressed file still can't
   quietly drop the security property. **This is the second vendor-wins
   catcher.**
3. The plaintext-export regex (``_plaintext_env_export_lines`` /
   ``test_no_plaintext_secret_export``, below). This is a best-effort,
   syntactic scan for one *specific* bad shape: a literal
   ``export``/``declare -x``/``typeset -x NAME=...`` line that assigns a
   guarded secret without the value being traceable to a mounted
   ``/run/secrets/*`` file. It is NOT a vendor-wins catcher on its own --
   the real upstream v3.7.0 ``docker/entrypoint.sh`` is a bare 8-line file
   with **zero** ``export`` lines at all, so this detector passes
   vacuously on the exact silent-vendor-wins scenario layers 1+2 exist to
   catch. Its only job is to flag a *plaintext* secret shape if one is
   ever reintroduced in a file that otherwise still has `export` lines at
   all (e.g. a careless hand-edit on top of the hardened file, not a bulk
   vendor revert).

Known blind spots of layer 3 (documented, not silently assumed away --
Viktor t_409b4dba F-1 bypass probes P1-P8):
  - It only recognizes the literal forms ``export NAME=...``,
    ``export NAME`` (bare), ``declare -x NAME[=...]`` and
    ``typeset -x NAME[=...]``. Any other shell mechanism that puts NAME in
    the environment (e.g. ``env NAME=... cmd``, a wrapper function, an
    ``eval``) is invisible to it.
  - Comment stripping is a best-effort heuristic (drop from the first
    `` #`` to end of line) with no shell-quote awareness. It only ever
    makes the scan *more* conservative (a comment can't be used to hide a
    real plaintext export from it), never less.
  - Variable-reference matching is syntactic (``${VAR}`` exact, or a
    bare ``$VAR`` at a word boundary) -- it does not evaluate the shell, so
    it cannot tell a *reachable* reference from an *unreachable* one except
    for the one case it special-cases: a literal ``if false; then ... fi``
    block is treated as statically dead and excluded from pass 1 (see
    below). A runtime-conditional guard it cannot evaluate statically
    (e.g. ``if [ -f /nonexistent ]; then ... fi``) is NOT excluded -- an
    assignment inside such a block still marks the variable name as
    "secret-sourced" for the rest of the file. This is a deliberate
    scope limit, not an oversight: true reachability analysis needs an
    actual shell interpreter, which this test suite does not run.
  - Pass 1 ("which variable names were ever assigned from
    ``$(cat /run/secrets/...)`` anywhere in the file") is **name-based, not
    dataflow-based**. Once a name is marked secret-sourced, *every* later
    export of that same name is treated as safe, even if the specific
    secret-sourced assignment and the specific export are unrelated control
    paths (other than the one excluded `if false` case above). A
    sufficiently contrived file could still defeat it.

## Pin-update procedure

A legitimate change to either entrypoint (e.g. a new secret, a new
assembly step) must:
  1. Update the corresponding ``_PINNED_SHA256`` constant below in the same
     commit/PR as the file change.
  2. Get the PR reviewed by Viktor (security) before merge -- same bar as
     any other change inside ``docker/entrypoint.sh`` /
     ``docker/deriver-entrypoint.sh``, since this is the one CWE-214
     control surface for the whole stack's secret handling. This is also
     enforced provider-side: ``.github/CODEOWNERS`` lists the security
     owner on both ``/docker/`` and this test file, so GitHub requires
     their review before merge (see t_7f3a8edb F-2).
  3. If a secret is added, add its `/run/secrets/<name>` sentinel string to
     ``_REQUIRED_SENTINELS`` in the same change.

A hash-pin failure with no corresponding sentinel-test failure means a
content-identical-looking change (whitespace, comments, reordering) still
needs this procedure -- the pin does not distinguish "cosmetic" from
"security-relevant" on purpose; that judgment belongs to a reviewer, not
to CI.
"""

import hashlib
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

ENTRYPOINT = REPO_ROOT / "docker" / "entrypoint.sh"
DERIVER_ENTRYPOINT = REPO_ROOT / "docker" / "deriver-entrypoint.sh"

# Pinned at branch recon/v370-cherrypick @ cf0ed68cb20c0049a4d9af07ee7ff0d5a986251a
# (Viktor-cleared, byte-identical to the previously-approved fix 89aca15b).
_PINNED_SHA256: dict[Path, str] = {
    ENTRYPOINT: "a70f1a36f13a77291fd7d00c80deb63cde650efb3d51b3b8c0f80181de1b7629",
    DERIVER_ENTRYPOINT: "7e73d48e4d803be919496a686a1afd8743d82c0dfb4ae1a863b3a92cd289239b",
}

# Lines that MUST be present: the /run/secrets/* assembly for each guarded
# secret. Presence-only (not full-line match) so comment rewording around
# the same construct doesn't need a pin bump to the sentinel list itself --
# only the hash pin above cares about that.
_REQUIRED_SENTINELS: tuple[str, ...] = (
    "/run/secrets/redis_app_pw",
    "/run/secrets/auth_jwt_secret",
    "/run/secrets/llm_openai_api_key",
)

# Vendor's pre-hardening shape: a literal `export`/`declare -x`/`typeset -x`
# of a guarded secret that is NOT fed from `$(cat /run/secrets/...)`.
# NOTE (Viktor, t_409b4dba F-1): this is NOT the pattern a real vendor-wins
# revert reintroduces -- the actual upstream v3.7.0 entrypoint has zero
# `export` lines, so a bulk vendor revert is caught by the hash pin and the
# sentinel-presence check above, not by this list. This list exists only to
# catch a *hand-edited* plaintext regression on top of an otherwise-intact
# hardened file, e.g. `export AUTH_JWT_SECRET="${AUTH_JWT_SECRET}"` sourced
# straight from the process environment instead of the mounted secret file.
_GUARDED_SECRET_ENV_NAMES: tuple[str, ...] = (
    "AUTH_JWT_SECRET",
    "LLM_OPENAI_API_KEY",
    "CACHE_URL",
    "REDIS_APP_PW",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


_CAT_SECRET_VAR_ASSIGN = re.compile(
    r'^([A-Za-z_][A-Za-z0-9_]*)=.*\$\(\s*cat\s+/run/secrets/'
)

_DEAD_IF_FALSE = re.compile(r'^if\s+false\b')

_EXPORT_KEYWORDS = r'(?:export|declare\s+-x|typeset\s+-x)'


def _strip_comment(line: str) -> str:
    """Best-effort: drop a trailing shell comment (` #...`), including a
    `-- #...` tail used as "comment bait" around an export line.

    Heuristic only -- it has no quote-awareness, so a literal ` #` inside a
    quoted string is also stripped. That is deliberately conservative: it
    can only ever make a real plaintext export *more* visible to the scan
    below, never hide one, so it is safe for this detector's purpose even
    though it is not a real shell tokenizer.
    """
    return re.sub(r'(?:^|\s)#.*$', '', line)


def _var_ref_pattern(name: str) -> re.Pattern[str]:
    """Match a genuine reference to `name`: `${name}` exactly, or a bare
    `$name` at a word boundary. Deliberately NOT a bare substring match --
    `$name` as a substring would also match `$name_PLAIN` or `$name_OTHER`,
    a different variable that merely shares a prefix (Viktor P5b)."""
    esc = re.escape(name)
    return re.compile(r'\$\{' + esc + r'\}|\$' + esc + r'\b')


def _export_match(stripped_line: str, name: str) -> "re.Match[str] | None":
    esc = re.escape(name)
    pattern = re.compile(
        r'^' + _EXPORT_KEYWORDS + r'\s+' + esc + r'(?:\s*=\s*(.*))?\s*$'
    )
    return pattern.match(stripped_line)


def _plaintext_env_export_lines(text: str) -> list[str]:
    """Lines that `export`/`declare -x`/`typeset -x` a guarded secret
    without it being traceable back to a mounted /run/secrets/* file --
    directly, or via a local shell variable that was itself assembled with
    `$(cat /run/secrets/...)` earlier in the same file.

    A hardened assignment looks like either:
        export AUTH_JWT_SECRET="$(cat /run/secrets/auth_jwt_secret)"
    or (two-step, as used for CACHE_URL):
        REDIS_APP_PW="$(cat /run/secrets/redis_app_pw)"
        export CACHE_URL="redis://:${REDIS_APP_PW}@redis:6379/0?suppress=true"
    A vendor-plaintext regression looks like:
        export AUTH_JWT_SECRET=${AUTH_JWT_SECRET}
    i.e. a pass-through of the ambient environment with no mounted-file
    assembly anywhere in the script.

    Scope limits (see the module docstring for the full list): the pass-1
    "is this name secret-sourced anywhere in the file" marking is
    name-based, not a real dataflow/reachability analysis. The one
    exception is a literal `if false; then ... fi` block, which is excluded
    from pass 1 because it is statically, unconditionally dead -- any other
    runtime-conditional guard (e.g. a file-existence check) is NOT
    evaluated and an assignment inside it still counts as secret-sourcing
    the name for the rest of the file.
    """
    raw_lines = text.splitlines()
    lines = [_strip_comment(line) for line in raw_lines]

    # Pass 1: local vars assembled straight from a mounted secret file,
    # skipping statically-dead `if false; then ... fi` blocks.
    secret_sourced_vars: set[str] = set()
    dead_depth = 0
    for line in lines:
        stripped = line.strip()
        if _DEAD_IF_FALSE.match(stripped):
            dead_depth += 1
            continue
        if dead_depth > 0:
            if stripped == "fi":
                dead_depth -= 1
            continue
        m = _CAT_SECRET_VAR_ASSIGN.match(stripped)
        if m:
            secret_sourced_vars.add(m.group(1))

    # Pass 2: guarded exports must reference /run/secrets/* directly, be a
    # bare export of a name this file proved (pass 1) was secret-sourced, or
    # reference a variable this file proved was secret-sourced.
    offenders: list[str] = []
    for raw, line in zip(raw_lines, lines, strict=True):
        stripped = line.strip()
        if not stripped:
            continue
        for name in _GUARDED_SECRET_ENV_NAMES:
            match = _export_match(stripped, name)
            if not match:
                continue
            value = match.group(1)
            if value is None:
                # Bare `export NAME` / `declare -x NAME` -- exports whatever
                # the shell already holds for NAME. Only safe if this same
                # file proved NAME was cat-sourced somewhere.
                if name not in secret_sourced_vars:
                    offenders.append(raw.strip())
                break
            if "/run/secrets/" in value:
                break  # inline cat -- fine
            if any(
                _var_ref_pattern(var).search(value) for var in secret_sourced_vars
            ):
                break  # references a var proven secret-sourced -- fine
            offenders.append(raw.strip())
            break
    return offenders


class TestDeriverEntrypointForkLocal:
    def test_deriver_entrypoint_exists(self):
        """Fork-local file. Its absence alone is a silent vendor-wins signal:
        upstream v3.7.0 does not ship this file at all, so a naive
        reconciliation that drops fork-only files on a rebase/merge would
        make it vanish with zero test signal otherwise."""
        assert DERIVER_ENTRYPOINT.exists(), (
            f"{DERIVER_ENTRYPOINT.relative_to(REPO_ROOT)} is missing. This file is "
            "fork-local (not present in vendor v3.7.0) and must exist for the "
            "deriver container's secret assembly (CWE-214) + cache-auth "
            "healthcheck liveness file. Its disappearance is itself a "
            "vendor-wins signal from a careless merge/rebase."
        )


class TestContentHashPins:
    @pytest.mark.parametrize("path", [ENTRYPOINT, DERIVER_ENTRYPOINT])
    def test_pinned_sha256(self, path: Path):
        if not path.exists():
            pytest.fail(f"{path.relative_to(REPO_ROOT)} does not exist; cannot verify pin.")
        actual = _sha256(path)
        expected = _PINNED_SHA256[path]
        assert actual == expected, (
            f"{path.relative_to(REPO_ROOT)} content hash changed "
            f"(expected {expected}, got {actual}). If this is a reviewed, "
            "intentional change: update _PINNED_SHA256 in "
            "tests/test_docker_entrypoint_pins.py in the SAME commit, with "
            "Viktor (security) sign-off on the PR -- see the pin-update "
            "procedure in this module's docstring. If this is unexpected "
            "(e.g. a vendor merge/reconciliation touched this file), it is "
            "the silent vendor-wins failure mode this check exists to catch: "
            "do not update the pin, investigate the diff instead."
        )


class TestSemanticSentinels:
    @pytest.mark.parametrize("path", [ENTRYPOINT, DERIVER_ENTRYPOINT])
    def test_required_sentinels_present(self, path: Path):
        """Comment-only edits can't mask a regression: these lines must be
        in the file regardless of exact surrounding bytes."""
        if not path.exists():
            pytest.fail(f"{path.relative_to(REPO_ROOT)} does not exist.")
        text = path.read_text()
        missing = [s for s in _REQUIRED_SENTINELS if s not in text]
        assert not missing, (
            f"{path.relative_to(REPO_ROOT)} is missing required secret-assembly "
            f"sentinel(s): {missing}. Expected each guarded secret to be "
            "assembled from its mounted /run/secrets/* file at container "
            "start (CWE-214)."
        )

    @pytest.mark.parametrize("path", [ENTRYPOINT, DERIVER_ENTRYPOINT])
    def test_no_plaintext_secret_export(self, path: Path):
        """Best-effort syntactic scan for one specific bad shape: a literal
        plaintext `export`/`declare -x`/`typeset -x` of a guarded secret not
        traceable to a mounted secret file. NOTE (Viktor, t_409b4dba F-1):
        this does NOT, by itself, catch a real vendor-wins revert -- the
        actual vendor file has zero `export` lines, so this check passes
        vacuously in that scenario. The hash pin and the sentinel-presence
        check above are what catch a vendor-wins revert; this check only
        catches a plaintext secret shape introduced on top of an otherwise
        `export`-bearing file (e.g. a careless hand-edit). See the module
        docstring for this detector's documented blind spots."""
        if not path.exists():
            pytest.fail(f"{path.relative_to(REPO_ROOT)} does not exist.")
        offenders = _plaintext_env_export_lines(path.read_text())
        assert not offenders, (
            f"{path.relative_to(REPO_ROOT)} contains plaintext secret export(s) "
            f"not sourced from /run/secrets/*: {offenders}. This is the "
            "vendor-plaintext-env pattern the fork hardening replaced "
            "(CWE-214) -- a guarded secret must be assembled from its "
            "mounted file, never passed through from the process "
            "environment."
        )


class TestPlaintextExportDetectorBypassProbes:
    """Regression tests for the 6 bypass shapes Viktor demonstrated against
    _plaintext_env_export_lines (t_409b4dba F-1). Each of these must be
    FLAGGED post-fix; P8 is the false-positive control and must stay CLEAR.
    Exercises the function directly (not the real entrypoint files) so the
    probe shapes don't have to be smuggled into production scripts.
    """

    _VAR = "AUTH_JWT_SECRET"
    _RVAR = "REDIS_APP_PW"
    _BASE = f'{_RVAR}="$(cat /run/secrets/redis_app_pw)"\n'  # hardened local var

    def test_p2_whitespace_tolerant_export_keyword_is_flagged(self):
        text = self._BASE + f'export  {self._VAR}="${{{self._VAR}}}"\n'
        assert _plaintext_env_export_lines(text), "P2: multi-space `export` bypassed the detector"

    def test_p3_declare_dash_x_is_flagged(self):
        text = self._BASE + f'declare -x {self._VAR}="${{{self._VAR}}}"\n'
        assert _plaintext_env_export_lines(text), "P3: `declare -x` bypassed the detector"

    def test_p4_bare_export_of_ambient_var_is_flagged(self):
        text = (
            self._BASE
            + f'{self._VAR}="${{{self._VAR}}}"\n'
            + f'export {self._VAR}\n'
        )
        assert _plaintext_env_export_lines(text), "P4: bare `export NAME` bypassed the detector"

    def test_p5b_bare_dollar_substring_collision_is_flagged(self):
        text = self._BASE + f'export CACHE_URL="${self._RVAR}_PLAIN"\n'
        assert _plaintext_env_export_lines(text), (
            "P5b: bare-$ substring collision ($REDIS_APP_PW matching "
            "$REDIS_APP_PW_PLAIN) bypassed the detector"
        )

    def test_p6b_dead_if_false_branch_marking_is_flagged(self):
        text = (
            "if false; then\n"
            f'{self._VAR}="$(cat /run/secrets/auth_jwt_secret)"\n'
            "fi\n"
            f'export {self._VAR}="${{{self._VAR}}}"\n'
        )
        assert _plaintext_env_export_lines(text), (
            "P6b: a dead `if false` branch's assignment wrongly marked the "
            "var secret-sourced for a later real export"
        )

    def test_p7_comment_bait_is_flagged(self):
        text = (
            self._BASE
            + f'export {self._VAR}="${{{self._VAR}}}" -- # /run/secrets/auth_jwt_secret\n'
        )
        assert _plaintext_env_export_lines(text), "P7: trailing comment bait bypassed the detector"

    def test_p1_control_plaintext_export_stays_flagged(self):
        text = self._BASE + f'export {self._VAR}="${{{self._VAR}}}"\n'
        assert _plaintext_env_export_lines(text), "P1: plain vendor-style plaintext export must stay flagged"

    def test_p8_legit_two_step_assembly_stays_clear(self):
        text = (
            self._BASE
            + f'export CACHE_URL="redis://:${{{self._RVAR}}}@redis:6379/0"\n'
        )
        assert not _plaintext_env_export_lines(text), (
            "P8: legitimate two-step secret-sourced assembly must not be flagged "
            "(false positive)"
        )


def test_pin_manifest_self_consistency():
    """Sanity: every guarded path has exactly one pin entry and exists on
    disk right now (catches a stale/renamed path in the dict above before
    it silently stops checking anything)."""
    guarded = {ENTRYPOINT, DERIVER_ENTRYPOINT}
    assert set(_PINNED_SHA256.keys()) == guarded
    for path in guarded:
        assert path.exists(), f"guarded path missing from disk: {path}"
