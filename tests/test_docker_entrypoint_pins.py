"""CI guard: content-hash pin + semantic sentinels for the Docker entrypoints.

Context (t_3c741d37, Viktor call on t_09525fb1 item 5 — WARRANTED):

``docker/entrypoint.sh`` and ``docker/deriver-entrypoint.sh`` assemble
CACHE_URL / AUTH_JWT_SECRET / LLM_OPENAI_API_KEY from mounted
``/run/secrets/*`` files at container start specifically so those values
never sit in ``Config.Env`` / ``docker inspect`` output (CWE-214). No other
test in this suite ever executes these files. A future vendor
reconciliation that naively takes "theirs" on a conflict in either file
would silently revert to the vendor's plaintext-env version and nothing
here would fail -- that's the gap this module closes.

Two layers, both required (either one alone is bypassable):

1. Full-file SHA-256 pin (STRICT). Catches *any* byte change, including
   ones that preserve behavior (e.g. a vendor merge that re-flows comments).
   A deliberate, reviewed change to either file must update the pin below
   in the same commit.
2. Semantic sentinels. Independent of the hash, so a change that updates
   the pin to match new bytes still can't quietly drop the security
   property: we assert the secret-file assembly lines are present and that
   no plaintext `export SECRET=` pattern (the vendor's pre-hardening shape)
   has been reintroduced. This is what gives a precise failure message
   instead of just "hash mismatch" when someone edits the logic.

## Pin-update procedure

A legitimate change to either entrypoint (e.g. a new secret, a new
assembly step) must:
  1. Update the corresponding ``_PINNED_SHA256`` constant below in the same
     commit/PR as the file change.
  2. Get the PR reviewed by Viktor (security) before merge -- same bar as
     any other change inside ``docker/entrypoint.sh`` /
     ``docker/deriver-entrypoint.sh``, since this is the one CWE-214
     control surface for the whole stack's secret handling.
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

# Vendor's pre-hardening shape: a literal `export NAME=` of a guarded secret
# that is NOT fed from `$(cat /run/secrets/...)`. A real vendor-wins revert
# reintroduces exactly this pattern (plaintext env assignment), e.g.
# `export AUTH_JWT_SECRET="${AUTH_JWT_SECRET}"` sourced straight from the
# process environment instead of the mounted secret file.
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


def _plaintext_env_export_lines(text: str) -> list[str]:
    """Lines that `export` a guarded secret without it being traceable back
    to a mounted /run/secrets/* file -- directly, or via a local shell
    variable that was itself assembled with `$(cat /run/secrets/...)`
    earlier in the same file.

    A hardened assignment looks like either:
        export AUTH_JWT_SECRET="$(cat /run/secrets/auth_jwt_secret)"
    or (two-step, as used for CACHE_URL):
        REDIS_APP_PW="$(cat /run/secrets/redis_app_pw)"
        export CACHE_URL="redis://:${REDIS_APP_PW}@redis:6379/0?suppress=true"
    A vendor-plaintext regression looks like:
        export AUTH_JWT_SECRET=${AUTH_JWT_SECRET}
    i.e. a pass-through of the ambient environment with no mounted-file
    assembly anywhere in the script.
    """
    lines = text.splitlines()

    # Pass 1: local vars assembled straight from a mounted secret file.
    secret_sourced_vars: set[str] = set()
    for line in lines:
        m = _CAT_SECRET_VAR_ASSIGN.match(line.strip())
        if m:
            secret_sourced_vars.add(m.group(1))

    # Pass 2: guarded exports must reference /run/secrets/* directly, or a
    # variable this file proved (pass 1) was sourced from one.
    offenders: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith("export "):
            continue
        for name in _GUARDED_SECRET_ENV_NAMES:
            if not stripped.startswith(f"export {name}="):
                continue
            if "/run/secrets/" in stripped:
                break  # inline cat -- fine
            if any(
                f"${{{var}}}" in stripped or f"${var}" in stripped
                for var in secret_sourced_vars
            ):
                break  # references a var proven secret-sourced -- fine
            offenders.append(stripped)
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
        """The vendor's pre-hardening shape: `export SECRET=` sourced
        straight from the ambient environment instead of a mounted secret
        file. This is the exact pattern a silent vendor-wins revert
        reintroduces, and it's independent of the hash pin so it still
        fires even if someone updates the pin to match a regressed file."""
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


def test_pin_manifest_self_consistency():
    """Sanity: every guarded path has exactly one pin entry and exists on
    disk right now (catches a stale/renamed path in the dict above before
    it silently stops checking anything)."""
    guarded = {ENTRYPOINT, DERIVER_ENTRYPOINT}
    assert set(_PINNED_SHA256.keys()) == guarded
    for path in guarded:
        assert path.exists(), f"guarded path missing from disk: {path}"
