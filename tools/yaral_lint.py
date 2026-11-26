#!/usr/bin/env python3
"""
yaral_lint — lint YARA-L 2.0 detection rules and generate MITRE ATT&CK coverage.

Zero dependencies (Python 3.10+ standard library only) so it runs anywhere:
a laptop, a CI runner, or an air-gapped SOC jump box.

Usage:
    python tools/yaral_lint.py rules
    python tools/yaral_lint.py rules --strict
    python tools/yaral_lint.py rules --coverage docs/COVERAGE.md --navigator navigator/attack-layer.json

Exit code is 1 if any rule has errors (or warnings, with --strict).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

REQUIRED_META = [
    "author",
    "description",
    "severity",
    "status",
    "mitre_attack_tactic",
    "mitre_attack_technique",
    "false_positives",
    "reference",
    "created",
    "version",
]
SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
STATUSES = {"stable", "experimental", "deprecated"}
TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]
SECTION_ORDER = ["meta", "events", "match", "outcome", "condition", "options"]

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
RULE_RE = re.compile(r"^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", re.M)
SECTION_RE = re.compile(r"^\s*(meta|events|match|outcome|condition|options)\s*:\s*$", re.M)
META_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$')
NAME_STYLE_RE = re.compile(r"^[a-z][a-z0-9_]*$")


@dataclass
class Rule:
    name: str
    path: Path
    meta: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    source: str = ""

    # "Multiple" is allowed for broad alert-forwarding rules (EDR/DLP severity
    # rules). It is excluded from ATT&CK coverage so the numbers stay honest.
    @property
    def techniques(self) -> list[str]:
        return [t for t in split_list(self.meta.get("mitre_attack_technique", "")) if t != MULTIPLE]

    @property
    def tactics(self) -> list[str]:
        return [t for t in split_list(self.meta.get("mitre_attack_tactic", "")) if t != MULTIPLE]


MULTIPLE = "Multiple"


def split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def parse_rule(path: Path) -> Rule:
    text = path.read_text(encoding="utf-8")
    names = RULE_RE.findall(text)
    rule = Rule(name=names[0] if names else path.stem, path=path, source=text)

    if len(names) != 1:
        rule.errors.append(f"expected exactly one 'rule <name> {{' declaration, found {len(names)}")
    if rule.name != path.stem:
        rule.errors.append(f"rule name '{rule.name}' must match file name '{path.stem}'")
    if not NAME_STYLE_RE.match(rule.name):
        rule.errors.append("rule name must be lower_snake_case")
    if not text.rstrip().endswith("}"):
        rule.errors.append("rule body must end with a closing '}'")

    sections = [(m.group(1), m.start(), m.end()) for m in SECTION_RE.finditer(text)]
    order = [s[0] for s in sections]
    for required in ("meta", "events", "condition"):
        if required not in order:
            rule.errors.append(f"missing required section '{required}:'")
    for name in set(order):
        if order.count(name) > 1:
            rule.errors.append(f"section '{name}:' appears more than once")
    ranks = [SECTION_ORDER.index(s) for s in order]
    if ranks != sorted(ranks):
        rule.errors.append(f"sections out of order: {order} (expected order {SECTION_ORDER})")

    def block(section: str) -> str:
        for i, (name, _start, end) in enumerate(sections):
            if name == section:
                stop = sections[i + 1][1] if i + 1 < len(sections) else len(text)
                return text[end:stop]
        return ""

    # --- meta ---------------------------------------------------------------
    for raw in block("meta").splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        m = META_RE.match(line)
        if not m:
            rule.errors.append(f"unparseable meta line: {line!r}")
            continue
        key, value = m.group(1), m.group(2)
        if key in rule.meta:
            rule.errors.append(f"duplicate meta key '{key}'")
        rule.meta[key] = value

    for key in REQUIRED_META:
        if not rule.meta.get(key, "").strip():
            rule.errors.append(f"missing or empty meta '{key}'")

    sev = rule.meta.get("severity")
    if sev and sev not in SEVERITIES:
        rule.errors.append(f"severity '{sev}' not in {sorted(SEVERITIES)}")
    status = rule.meta.get("status")
    if status and status not in STATUSES:
        rule.errors.append(f"status '{status}' not in {sorted(STATUSES)}")
    for t in rule.techniques:
        if not TECH_RE.match(t):
            rule.errors.append(f"invalid ATT&CK technique id '{t}' (expected T1234 or T1234.001)")
    for t in rule.tactics:
        if t not in TACTICS:
            rule.errors.append(f"unknown ATT&CK tactic '{t}'")
    created = rule.meta.get("created")
    if created:
        try:
            date.fromisoformat(created)
        except ValueError:
            rule.errors.append(f"created '{created}' is not an ISO date (YYYY-MM-DD)")
    ref = rule.meta.get("reference", "")
    if ref and not ref.startswith("https://"):
        rule.warnings.append("reference should be an https:// URL")

    # --- logic sections -----------------------------------------------------
    outcome = block("outcome")
    if "outcome" not in order:
        rule.warnings.append("no outcome section: analysts get no context fields in the alert")
    elif "$risk_score" not in outcome:
        rule.warnings.append("outcome has no $risk_score: SecOps risk analytics cannot rank this alert")

    if "match" in order and "outcome" in order:
        # In multi-event rules every outcome must be aggregated.
        for raw in outcome.splitlines():
            line = raw.strip()
            m = re.match(r"^\$\w+\s*=\s*(.+)$", line)
            if m and re.search(r"\$\w+\.", m.group(1)) and not re.match(
                r"^(max|min|sum|count|count_distinct|array|array_distinct|avg|stddev|earliest|latest)\(",
                m.group(1),
            ):
                rule.errors.append(f"outcome must be aggregated in a rule with a match section: {line!r}")

    if not block("condition").strip():
        rule.errors.append("condition section is empty")

    return rule


# --- reports ------------------------------------------------------------------

def attack_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def write_coverage(rules: list[Rule], out: Path, root: Path) -> None:
    active = [r for r in rules if r.meta.get("status") != "deprecated"]
    by_tactic: dict[str, list[str]] = defaultdict(list)
    by_tech: dict[str, list[str]] = defaultdict(list)
    for r in active:
        for tactic in r.tactics:
            by_tactic[tactic].append(r.name)
        for tech in r.techniques:
            by_tech[tech].append(r.name)

    techniques = sorted(by_tech)
    lines = [
        "# Detection Coverage",
        "",
        "> Auto-generated by `tools/yaral_lint.py`. Do not edit by hand — run",
        "> `python tools/yaral_lint.py rules --coverage docs/COVERAGE.md --navigator navigator/attack-layer.json`.",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Rules | {len(active)} |",
        f"| Stable | {sum(1 for r in active if r.meta.get('status') == 'stable')} |",
        f"| Experimental | {sum(1 for r in active if r.meta.get('status') == 'experimental')} |",
        f"| ATT&CK techniques covered | {len(techniques)} |",
        f"| ATT&CK tactics covered | {len(by_tactic)} / {len(TACTICS)} |",
        "",
        "Load [`navigator/attack-layer.json`](../navigator/attack-layer.json) into the",
        "[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for a heat-map view.",
        "",
        "## Coverage by tactic",
        "",
        "| Tactic | Rules |",
        "|---|---|",
    ]
    for tactic in TACTICS:
        if tactic not in by_tactic:
            lines.append(f"| {tactic} | — *(gap: contributions welcome)* |")
        else:
            lines.append(f"| {tactic} | {', '.join(f'`{n}`' for n in sorted(by_tactic[tactic]))} |")

    lines += [
        "",
        "## Coverage by technique",
        "",
        "| Technique | Rules |",
        "|---|---|",
    ]
    for tech in techniques:
        lines.append(f"| [{tech}]({attack_url(tech)}) | {', '.join(f'`{n}`' for n in sorted(by_tech[tech]))} |")

    lines += [
        "",
        "## Rule catalog",
        "",
        "| Rule | Area | Severity | Status | Techniques |",
        "|---|---|---|---|---|",
    ]
    for r in sorted(rules, key=lambda r: (str(r.path.parent), r.name)):
        rel = r.path.relative_to(root).as_posix()
        area = r.path.parent.relative_to(root).as_posix()
        lines.append(
            f"| [`{r.name}`](../{rel}) | {area} | {r.meta.get('severity', '')} | "
            f"{r.meta.get('status', '')} | {', '.join(r.techniques)} |"
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_json(rules: list[Rule], out: Path, root: Path) -> None:
    """Machine-readable catalog used by the web gallery (docs/index.html) and badges."""
    active = [r for r in rules if r.meta.get("status") != "deprecated"]
    catalog = {
        "stats": {
            "rules": len(active),
            "stable": sum(1 for r in active if r.meta.get("status") == "stable"),
            "experimental": sum(1 for r in active if r.meta.get("status") == "experimental"),
            "techniques": len({t for r in active for t in r.techniques}),
            "areas": len({r.path.parent.relative_to(root).as_posix() for r in active}),
        },
        "rules": [
            {
                "name": r.name,
                "path": r.path.relative_to(root).as_posix(),
                "area": r.path.parent.relative_to(root / "rules").as_posix(),
                "severity": r.meta.get("severity", ""),
                "status": r.meta.get("status", ""),
                "platform": r.meta.get("platform", ""),
                "description": r.meta.get("description", "").replace('\\"', '"'),
                "false_positives": r.meta.get("false_positives", "").replace('\\"', '"'),
                "tactics": split_list(r.meta.get("mitre_attack_tactic", "")),
                "techniques": split_list(r.meta.get("mitre_attack_technique", "")),
                "source": r.source,
            }
            for r in sorted(rules, key=lambda r: r.path.relative_to(root).as_posix())
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def write_navigator(rules: list[Rule], out: Path) -> None:
    tech_rules: dict[str, list[str]] = defaultdict(list)
    for r in rules:
        if r.meta.get("status") == "deprecated":
            continue
        for t in r.techniques:
            tech_rules[t].append(r.name)
    max_score = max((len(v) for v in tech_rules.values()), default=1)
    layer = {
        "name": "open-yaral-detections coverage",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques covered by open-yaral-detections YARA-L rules. Score = number of rules.",
        "techniques": [
            {
                "techniqueID": t,
                "score": len(names),
                "comment": ", ".join(sorted(names)),
                "enabled": True,
                "showSubtechniques": True,
            }
            for t, names in sorted(tech_rules.items())
        ],
        "gradient": {"colors": ["#c6dbef", "#08519c"], "minValue": 0, "maxValue": max_score},
        "legendItems": [],
        "showTacticRowBackground": True,
        "selectSubtechniquesWithParent": False,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules_dir", type=Path, help="directory containing .yaral rules (searched recursively)")
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    ap.add_argument("--coverage", type=Path, help="write a Markdown coverage report to this path")
    ap.add_argument("--navigator", type=Path, help="write an ATT&CK Navigator layer JSON to this path")
    ap.add_argument("--json", type=Path, help="write a JSON rule catalog (for the web gallery) to this path")
    args = ap.parse_args()

    files = sorted(args.rules_dir.rglob("*.yaral"))
    if not files:
        print(f"no .yaral files found under {args.rules_dir}", file=sys.stderr)
        return 1

    rules = [parse_rule(f) for f in files]
    seen: dict[str, Path] = {}
    for r in rules:
        if r.name in seen:
            r.errors.append(f"duplicate rule name, also defined in {seen[r.name]}")
        seen.setdefault(r.name, r.path)

    n_err = n_warn = 0
    for r in rules:
        for e in r.errors:
            print(f"ERROR   {r.path.as_posix()}: {e}")
        for w in r.warnings:
            print(f"WARNING {r.path.as_posix()}: {w}")
        n_err += len(r.errors)
        n_warn += len(r.warnings)

    root = args.rules_dir.resolve().parent
    for r in rules:
        r.path = r.path.resolve()
    if args.coverage:
        write_coverage(rules, args.coverage, root)
        print(f"wrote {args.coverage}")
    if args.navigator:
        write_navigator(rules, args.navigator)
        print(f"wrote {args.navigator}")
    if args.json:
        write_json(rules, args.json, root)
        print(f"wrote {args.json}")

    print(f"\n{len(rules)} rules checked: {n_err} error(s), {n_warn} warning(s)")
    return 1 if n_err or (args.strict and n_warn) else 0


if __name__ == "__main__":
    sys.exit(main())
