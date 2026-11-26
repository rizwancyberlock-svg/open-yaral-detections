# Contributing

Thanks for helping defenders! New rules, tuning improvements, false-positive reports and parser notes are all welcome.

## Adding a rule

1. Copy [`templates/rule_template.yaral`](templates/rule_template.yaral) into the right folder under `rules/`.
2. Name the file exactly like the rule: `rule win_foo_bar { ... }` → `win_foo_bar.yaral`.
   Prefix by area: `win_`, `lnx_`, `auth_`, `aws_`, `azure_`, `entra_`, `m365_`, `gcp_`, `net_`, `fgt_`, `asa_`, `umb_`, `edr_`, `cs_`, `s1_`, `mde_`, `web_`, `f5_`, `fweb_`, `hd_`, `azwaf_`, `dam_`, `dlp_`, `cyberark_`, `arcon_`, `pam_`, `hsm_`, `ctm_`.
3. Fill in **all** required metadata. Be honest in `false_positives` — that's what analysts read at 3 a.m.
4. Include an `outcome` section with `$risk_score` and the fields an analyst needs to triage without pivoting.
5. If the rule has a `match` section, every outcome must be aggregated (`max`, `count`, `array_distinct`, ...).
6. Test it in Google SecOps (**Rules Editor → Run Test**) and mention the result in your PR (e.g. "7 days, 3 detections, all true positive").
7. Run the linter and regenerate coverage:

   ```bash
   python tools/yaral_lint.py rules --strict --coverage docs/COVERAGE.md --navigator navigator/attack-layer.json --json docs/rules.json
   ```
8. Commit the regenerated `docs/COVERAGE.md`, `docs/rules.json` and `navigator/attack-layer.json` with your rule. CI fails if they are stale.

## ATT&CK mapping

Map to the most specific technique you can. Broad alert-forwarding rules (e.g. "EDR high severity") may use `Multiple`; they are excluded from coverage numbers so the stats stay honest.

## Status levels

| Status | Meaning |
|---|---|
| `stable` | Uses standard UDM fields populated by Google-maintained parsers. |
| `experimental` | Depends on custom parsing or hasn't been tested widely. |
| `deprecated` | Kept for reference; excluded from coverage. |

## Ground rules

- Defensive content only. No offensive tooling or live malicious infrastructure.
- Never include real customer data, hostnames, IPs or credentials in rules or examples.
- Be kind in reviews.
