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

**Nuance (N-1, Viktor review `t_a622a612`, 2026-11-27):** the git-archive
path does **not** apply `.dockerignore` to *tracked* files — it only skips
untracked/ignored ones by construction. Empirically, a tracked
`junk/deep/__pycache__/x.pyc` entered the build context via
`git archive --format=tar HEAD | docker build -f Dockerfile -` despite
matching `**/__pycache__` (dir-context mode excludes the same path fine).
Honcho is safe here because the Dockerfile's cleanup `RUN` still scrubs the
four `COPY` dirs regardless of how bytecode got into the context — but
never `git add -f` bytecode or other ignored debris: the archive path will
ship it straight through with no `.dockerignore` backstop at all.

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

**Provenance note (R-1, Viktor review `t_a622a612`, 2026-11-27):** a
zero-line scan only proves what it was run against. When citing a test
build as verification evidence, record (a) which tree/commit the image was
built from and (b) which layer produced the clean result — a context-level
test (clean `.dockerignore`, no cleanup `RUN`) proves something different
from a cleanup-`RUN` test (dirty context, relies on the `RUN` to scrub), and
an image built from a pre-fix tree proves neither. Don't let a clean scan
on the wrong tree or the wrong layer stand in for proof of the actual fix.

## Re-attestation requirement

Per standing security doctrine: any rebuild that moves bytes past a
previously pinned image digest (see `/root/.hermes/cron/pinned-images.sha256`)
voids the prior attestation. Route every rebuild to Viktor for a fresh
attestation — do not reuse an old attestation against new bytes.
