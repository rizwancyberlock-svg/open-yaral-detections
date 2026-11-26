## What does this change?

<!-- New rule / tuning / bug fix / docs -->

## Detection details

- **Rule(s):**
- **ATT&CK technique(s):**
- **Log source(s):**

## Testing

<!-- e.g. "Run Test over 7 days in SecOps: 3 detections, all true positive" -->

## Checklist

- [ ] File name matches rule name
- [ ] All required metadata filled in, including honest `false_positives`
- [ ] `outcome` includes `$risk_score` and triage fields
- [ ] Ran `python tools/yaral_lint.py rules --strict --coverage docs/COVERAGE.md --navigator navigator/attack-layer.json --json docs/rules.json`
- [ ] No real customer data, IPs or hostnames
