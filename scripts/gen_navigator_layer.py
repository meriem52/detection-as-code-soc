#!/usr/bin/env python3
"""Generate an ATT&CK Navigator layer (format 4.5) from the technique tags of the Sigma rules.

Usage: python scripts/gen_navigator_layer.py
Load docs/attack-navigator/layer.json at https://mitre-attack.github.io/attack-navigator/
"""
import json
import re
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "detections" / "sigma"
OUT = ROOT / "docs" / "attack-navigator" / "layer.json"
TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")


def collect():
    techniques = defaultdict(list)
    for path in sorted(RULES_DIR.rglob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        for tag in rule.get("tags", []):
            m = TECHNIQUE.match(str(tag).lower())
            if m:
                techniques[m.group(1).upper()].append(rule["title"])
    return techniques


def build_layer(techniques):
    return {
        "name": "Detection coverage (Sigma rules)",
        "versions": {"attack": "16", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Auto-generated from rule tags by scripts/gen_navigator_layer.py",
        "gradient": {"colors": ["#ffffff", "#31a354"], "minValue": 0, "maxValue": 3},
        "techniques": [
            {"techniqueID": tid, "score": len(titles), "comment": "; ".join(titles)}
            for tid, titles in sorted(techniques.items())
        ],
    }


def main():
    techniques = collect()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build_layer(techniques), indent=2), encoding="utf-8")
    print(f"{len(techniques)} techniques covered -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
