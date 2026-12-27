"""Protect runtime imports when installing a wheel without development extras."""

from importlib.metadata import requires

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


def test_dateutil_is_declared_as_a_runtime_dependency() -> None:
    """The models module imports dateutil even without development dependencies."""
    requirements = [Requirement(value) for value in requires("python-frank-energie") or []]
    assert any(
        canonicalize_name(requirement.name) == "python-dateutil" and requirement.marker is None
        for requirement in requirements
    )
