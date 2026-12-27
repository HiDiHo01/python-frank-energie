"""Guard the release-note templates against Release Drafter 8 regressions."""

import re
from pathlib import Path

import yaml

_CONFIG = Path(__file__).resolve().parents[1] / ".github/release-drafter.yml"
_LEGACY_CHANGE_VARIABLES = re.compile(
    r"\$(?:CATEGORY|TITLE|NUMBERS|NUMBER|AUTHORS|AUTHOR|AUTHOR_URL|BODY|URL|BASE_REF_NAME|HEAD_REF_NAME)\b"
)


def test_release_drafter_change_templates_use_supported_variables() -> None:
    """Reject removed variables and preserve the generic change reference and authors."""
    config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
    for key in ("change-template", "pr-template", "commit-template"):
        if key in config:
            assert not _LEGACY_CHANGE_VARIABLES.search(config[key]), key

    template = config["change-template"]
    assert "$CHANGE_REFERENCE" in template
    assert "$CHANGE_TITLE" in template
    assert "$CHANGE_AUTHORS" in template
    # Release Drafter supplies the '#' and '@' in these rendered variables.
    assert "#$CHANGE_REFERENCE" not in template
    assert "@$CHANGE_AUTHORS" not in template
