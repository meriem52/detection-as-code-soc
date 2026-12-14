"""Quality gate for Sigma rules. Run with: pytest -v"""
import re
import uuid
from pathlib import Path

import pytest
import yaml

RULES_DIR = Path(__file__).resolve().parent.parent / "detections" / "sigma"
RULE_FILES = sorted(RULES_DIR.rglob("*.yml"))

REQUIRED = ["title", "id", "status", "description", "author", "date",
            "tags", "logsource", "detection", "falsepositives", "level"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
TECHNIQUE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
TACTICS = {
    "attack.reconnaissance", "attack.resource_development", "attack.initial_access",
    "attack.execution", "attack.persistence", "attack.privilege_escalation",
    "attack.defense_evasion", "attack.credential_access", "attack.discovery",
    "attack.lateral_movement", "attack.collection", "attack.command_and_control",
    "attack.exfiltration", "attack.impact",
}


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_rules_exist():
    assert RULE_FILES, "No Sigma rules found"


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.name)
def test_rule_quality(path):
    rule = load(path)
    for key in REQUIRED:
        assert key in rule, f"{path.name}: missing field '{key}'"
    uuid.UUID(str(rule["id"]))
    assert rule["level"] in LEVELS
    tags = [str(t).lower() for t in rule["tags"]]
    assert any(TECHNIQUE.match(t) for t in tags), "needs an ATT&CK technique tag"
    assert any(t in TACTICS for t in tags), "needs an ATT&CK tactic tag"
    assert rule["falsepositives"], "document at least one false positive"
    assert "condition" in rule["detection"]


def test_unique_ids_and_titles():
    rules = [load(p) for p in RULE_FILES]
    ids = [r["id"] for r in rules]
    titles = [r["title"] for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule ids"
    assert len(titles) == len(set(titles)), "duplicate rule titles"
