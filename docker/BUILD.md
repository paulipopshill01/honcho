# Building honcho images — clean-context discipline

## Why this file exists

F-1 (Medium, CWE-345 / CWE-669, Viktor attestation `t_49f3decf`, 2026-11-27):
a bare `__pycache__` pattern in `.dockerignore` only matched the context
ROOT, so nested `__pycache__`/`*.pyc` under `src/`, `migrations/`,
`scripts/`, `tests/` etc. passed through `COPY` into the image untouched.
237 host-compiled `.pyc` files — including 3 orphans of already-deleted
modules and 2 stale-mtime files — shipped inside a production image. The
bytes were proven faithful to pinned source that time, but the channel lets
**unreviewed host state** (stale branches, half-finished edits, test debris,
a forged-header pyc) enter a build silently, every time, by design flaw
rather than luck.

The `.dockerignore` fix (`**/__pycache__`, `**/*.pyc`, `**/*.pyo`) and the
Dockerfile's defense-in-depth `RUN find ... -delete` step close the direct
channel. This document closes the *process* gap: never build from a dirty
working tree.

## Required: build from a clean tree

Pick one of the two approaches below for every build that produces an image
that will be deployed, pinned, or attested.

### Option A — git-archive context (preferred, reproducible)

```sh
# Export exactly the tracked, committed tree at a known ref — no untracked
# files, no stale build artifacts, no working-tree drift can enter the
# build context no matter what .dockerignore does or forgets to do.
git archive --format=tar HEAD | docker build -t honcho-api:<tag> -f Dockerfile -
```

This pipes a tarball of `HEAD` straight into the Docker build; the daemon
never sees your actual working directory, so `.dockerignore` is a backstop,
not the only line of defense.

### Option B — documented pre-build clean of the working tree

If you must build from a checked-out working tree (e.g. local iteration
before committing), clean it first:

```sh
git status --short              # confirm nothing unexpected is untracked
git clean -xdn                  # DRY RUN — review what would be removed
git clean -xdf                  # remove all untracked/ignored files, confirmed
docker build -t honcho-api:<tag> -f Dockerfile .
```

Never skip the dry run (`-n`) review before the real `git clean -xdf` — it
deletes untracked files with no undo. Do not run this against a tree with
uncommitted work you care about.

## Verification after every build

Confirm no stray `.pyc`/`__pycache__` reached the image (venv pycs from
`uv sync --frozen` under `/app/.venv` are expected and excluded below):

```sh
docker run --rm honcho-api:<tag> \
  find /app -path /app/.venv -prune -o -name '*.pyc' -print -o -name '__pycache__' -print
```

Expect **zero output**. Any line printed is a regression of F-1 and must be
investigated before the image ships.

## Re-attestation requirement

Per standing security doctrine: any rebuild that moves bytes past a
previously pinned image digest (see `/root/.hermes/cron/pinned-images.sha256`)
voids the prior attestation. Route every rebuild to Viktor for a fresh
attestation — do not reuse an old attestation against new bytes.
