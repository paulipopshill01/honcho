"""Guard: catches silent deletion/rename of the entrypoint pin-manifest module.

``tests/test_docker_entrypoint_pins.py`` is the CWE-214 guard for
``docker/entrypoint.sh`` and ``docker/deriver-entrypoint.sh`` (see that
module's docstring). If that file were ever deleted or renamed, pytest
would simply stop collecting it -- no RED, no signal, nothing fails. This
file is deliberately separate so a deletion of the guard module itself
still fails the suite (t_7f3a8edb F-2 item 5, Viktor t_409b4dba).

Parses the guard module's source with ``ast`` instead of importing it, so
this check works even if some unrelated change in that module made it
fail to import -- the thing being asserted here is narrower: that the file
exists and still declares a 2-entry pin manifest, not that it fully works.
"""

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GUARD_MODULE = REPO_ROOT / "tests" / "test_docker_entrypoint_pins.py"


def test_pin_guard_module_exists_with_two_pins():
    assert GUARD_MODULE.exists(), (
        f"{GUARD_MODULE.relative_to(REPO_ROOT)} is missing. This module is the "
        "CWE-214 guard for docker/entrypoint.sh and docker/deriver-entrypoint.sh "
        "-- its disappearance must fail CI, not pass silently."
    )

    tree = ast.parse(GUARD_MODULE.read_text(), filename=str(GUARD_MODULE))
    pin_dict: ast.Dict | None = None
    for node in ast.walk(tree):
        value: ast.expr | None = None
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_PINNED_SHA256"
            for target in node.targets
        ) or isinstance(node, ast.AnnAssign) and isinstance(
            node.target, ast.Name
        ) and node.target.id == "_PINNED_SHA256":
            value = node.value
        if isinstance(value, ast.Dict):
            pin_dict = value
            break

    assert pin_dict is not None, (
        f"Could not find a `_PINNED_SHA256 = {{...}}` dict literal in "
        f"{GUARD_MODULE.relative_to(REPO_ROOT)}. If the manifest was "
        "refactored, update this guard to match the new shape -- it must "
        "still assert exactly 2 pinned entrypoints."
    )
    assert len(pin_dict.keys) == 2, (
        f"{GUARD_MODULE.relative_to(REPO_ROOT)}'s _PINNED_SHA256 must pin "
        f"exactly 2 entrypoints (entrypoint.sh + deriver-entrypoint.sh), "
        f"found {len(pin_dict.keys)}."
    )
