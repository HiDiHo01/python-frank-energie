"""Regression checks for deterministic workflow dependency installation."""

import re
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_PIN = re.compile(r"^[A-Za-z0-9_.-]+==[^\s]+")
_HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")


def _workflow(name: str) -> dict:
    """Load a checked-in workflow without executing any of its steps."""
    return yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("workflow", "job", "lock"),
    [
        ("publish-to-pypi.yml", "build-and-publish", ".github/workflows/requirements-build.lock"),
        ("docs.yml", "build", "requirements-docs.lock"),
        ("release.yaml", "release", ".github/workflows/requirements-legacy.lock"),
    ],
)
def test_workflow_requires_locked_binary_dependencies(workflow: str, job: str, lock: str) -> None:
    """Require exact versions and hashes, and disallow source distributions."""
    steps = _workflow(workflow)["jobs"][job]["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert f"--only-binary=:all: --require-hashes -r {lock}" in commands
    lines = (_ROOT / lock).read_text(encoding="utf-8").splitlines()
    requirements = [
        line.strip()
        for line in "\n".join(lines).replace("\\\n", "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert requirements
    for requirement in requirements:
        assert _PIN.match(requirement)
        assert _HASH.search(requirement)


def test_distribution_is_checked_before_publication() -> None:
    """Require isolated, locked build tools and metadata verification before upload."""
    steps = _workflow("publish-to-pypi.yml")["jobs"]["build-and-publish"]["steps"]
    names = [step["name"] for step in steps]
    assert names.index("Install build tools") < names.index("Build the package")
    assert names.index("Build the package") < names.index("Verify package metadata")
    assert names.index("Verify package metadata") < names.index("Publish to PyPI")
    build = steps[names.index("Build the package")]
    assert "python -m build --no-isolation" in build["run"]
    metadata = steps[names.index("Verify package metadata")]
    assert metadata["run"].strip() == "python -m twine check dist/*"
    publish = steps[names.index("Publish to PyPI")]
    assert publish["uses"].startswith("pypa/gh-action-pypi-publish@")


@pytest.mark.parametrize(("workflow", "job"), [("linting.yaml", "precommit"), ("run_query.yml", "run-query")])
def test_poetry_install_binary_policy(workflow: str, job: str) -> None:
    """Apply the binary policy to all Poetry operations, not only setup."""
    definition = _workflow(workflow)["jobs"][job]
    assert definition["env"]["POETRY_INSTALLER_ONLY_BINARY"] == ":all:"
    commands = "\n".join(step.get("run", "") for step in definition["steps"])
    assert "poetry check --lock" in commands
    assert "poetry lock\n" not in commands
    assert "pip install -e" not in commands
