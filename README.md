<div align="center">

# 🛡️ open-yaral-detections

### The largest open-source YARA-L 2.0 detection library for Google Security Operations

**312 ATT&CK-mapped rules · 35 product areas · 7 dashboards · searchable web gallery · CI-linted detection-as-code**

[![Lint](https://github.com/rizwancyberlock-svg/open-yaral-detections/actions/workflows/lint.yml/badge.svg)](https://github.com/rizwancyberlock-svg/open-yaral-detections/actions/workflows/lint.yml)
![Rules](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Frizwancyberlock-svg%2Fopen-yaral-detections%2Fmain%2Fdocs%2Frules.json&query=%24.stats.rules&label=rules&color=blue)
![ATT&CK](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Frizwancyberlock-svg%2Fopen-yaral-detections%2Fmain%2Fdocs%2Frules.json&query=%24.stats.techniques&label=ATT%26CK%20techniques&color=red)
![License](https://img.shields.io/badge/license-MIT-green)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

**[🔎 Browse the rule gallery](https://rizwancyberlock-svg.github.io/open-yaral-detections/)** · [Coverage report](docs/COVERAGE.md) · [Dashboards](dashboards/) · [Contribute](CONTRIBUTING.md)

</div>

---

## Why this exists

Sigma, KQL and SPL have thousands of community rules; **YARA-L has very few**. Google SecOps teams end up re-writing the same detections from scratch, and almost nobody publishes rules for the "unsexy" enterprise stack: **database activity monitoring, DLP, PAM vaults and HSMs**.

This library fixes three problems SOC teams describe again and again:

| Problem | What you get here |
|---|---|
| **"We don't know what we actually detect."** | Every rule is mapped to MITRE ATT&CK. CI regenerates a [coverage report](docs/COVERAGE.md), an [ATT&CK Navigator layer](navigator/attack-layer.json) and a [searchable gallery](https://rizwancyberlock-svg.github.io/open-yaral-detections/) on every change. |
| **"Our alerts are noisy and lack context."** | Every rule documents known false positives, carries a `$risk_score`, and returns analyst-ready `outcome` fields. Pair it with the **[SOC triage playbooks](https://github.com/rizwancyberlock-svg/soc-triage-playbooks)**. |
| **"Rules break silently / we're locked to one SIEM."** | Detection-as-code with a zero-dependency linter. Need KQL, SPL or AQL? Translate any rule with **[rosetta-siem](https://github.com/rizwancyberlock-svg/rosetta-siem)**. |

## Coverage at a glance

| Area | Products | Rules |
|---|---|---:|
| 🪟 **Windows & Active Directory** | Sysmon, Security EventLog (incl. AD CS and Kerberos), any EDR process / file / registry telemetry | 71 |
| 🐧 **Linux** | auditd, EDR, syslog | 21 |
| 🔑 **Identity (vendor-neutral)** | Any IdP normalized to `USER_LOGIN` | 9 |
| 🪪 **Entra ID** | Entra audit & sign-ins, ID Protection, service principals / AI agents | 17 |
| 📧 **Microsoft 365 & Defender for Office 365** | Exchange Online, SharePoint/OneDrive, Teams, Purview DLP, MDO email | 17 |
| 🛡️ **Microsoft Defender** | Defender for Cloud Apps, Defender for Cloud (incl. AI threat protection), Defender for Identity, Defender XDR | 10 |
| ☁️ **Azure** | Activity Log, Azure DevOps, Azure AI services | 23 |
| ☁️ **AWS** | CloudTrail (incl. Amazon Bedrock) | 25 |
| ☁️ **Google Cloud** | Cloud Audit Logs | 8 |
| 🔥 **Firewalls & DNS** | FortiGate, Cisco ASA/FTD, Cisco Umbrella, generic NGFW/flow | 32 |
| 🧬 **EDR / XDR** | CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint | 13 |
| 🌐 **WAF / Web** | F5 BIG-IP ASM, FortiWeb, Haltdos, Azure App Gateway/Front Door WAF, generic | 23 |
| 🗄️ **Databases** | IBM Guardium DAM, Azure SQL auditing | 14 |
| 📤 **DLP** | Symantec, Forcepoint, Purview, Netskope, Digital Guardian | 8 |
| 🧰 **PAM** | CyberArk, ARCON, generic | 11 |
| 🔐 **HSM / Key Management** | Thales Luna, Thales CipherTrust Manager | 9 |
| 🖥️ **Virtualization** | VMware ESXi | 2 |
| 🧑‍💻 **DevOps** | GitHub audit log | 2 |

Status: **211 stable** (standard UDM fields from Google-maintained parsers) · **101 experimental** (depend on vendor/custom parser mappings - see [FIELD_MAPPING](docs/FIELD_MAPPING.md)).

### Highlights

| Rule | Why it matters | Severity |
|---|---|---|
| `auth_spray_then_success` | Password spray **that found a valid password** | CRITICAL |
| `win_mass_file_modification` | Behavioural ransomware encryption detection | CRITICAL |
| `win_inhibit_system_recovery` | Shadow-copy deletion - ransomware's last step | CRITICAL |
| `entra_federation_settings_changed` | Golden SAML / malicious IdP backdoor | CRITICAL |
| `aws_cloudtrail_tampering` | Attacker cutting your cloud audit trail | CRITICAL |
| `dam_os_command_execution` | xp_cmdshell / COPY FROM PROGRAM from the database | CRITICAL |
| `hsm_luna_zeroize_or_factory_reset` | Destruction of all key material on an HSM | CRITICAL |
| `cyberark_bulk_password_retrieval` | Vault harvesting of privileged credentials | HIGH |
| `net_dns_tunneling_long_subdomain` | DNS tunneling / Cobalt Strike DNS beacons | HIGH |
| `win_new_account_then_privileged_group` | Account created and made admin within the hour (multi-event correlation) | HIGH |
| `azure_access_keys_harvesting` | Keys listed across many Azure services - bypasses Entra ID entirely | HIGH |
| `o365_phish_delivered_to_inbox` | Phish that Defender saw but still delivered | HIGH |
| `mdi_domain_compromise_alert` | DCSync, forged tickets, DCShadow from Defender for Identity | CRITICAL |

## Dashboards

Seven native-dashboard designs with copy-paste YARA-L queries ([dashboards/](dashboards/)):
SOC Executive Overview · Identity Threats · Endpoint & EDR · Network & Perimeter · Multi-Cloud Control Plane · **Privileged Access & Crypto (PAM/DAM/HSM)** · Log Source Health.

## Repository layout

```
rules/
├── windows/  linux/  identity/
├── cloud/        aws/ azure/ entra_id/ m365/ gcp/
├── email/        defender_o365/
├── cloudapps/    mdca/
├── defender/     cloud/ identity/
├── network/      generic/ fortigate/ cisco_asa/ cisco_umbrella/
├── edr/          crowdstrike/ sentinelone/ defender_xdr/ generic/
├── web/          generic/ f5/ fortiweb/ haltdos/ azure_waf/
├── database/     guardium/ azure_sql/
├── dlp/
├── pam/          cyberark/ arcon/ generic/
└── hsm/          thales_luna/ ciphertrust/
dashboards/              # 7 SecOps dashboards (44 charts)
docs/index.html          # Web gallery (GitHub Pages)
docs/COVERAGE.md         # Auto-generated coverage report
docs/FIELD_MAPPING.md    # UDM field notes for vendor parsers
navigator/               # ATT&CK Navigator layer
tools/yaral_lint.py      # Linter + coverage + gallery generator
```

## Quick start

**Deploy a rule:** SecOps → **Detection → Rules & Detections → Rules Editor → New** → paste a `.yaral` file (or click **Copy rule** in the [gallery](https://rizwancyberlock-svg.github.io/open-yaral-detections/)) → **Run Test** over the last 7 days → enable **Live**, then **Alerting** once the volume looks right.

**Lint & regenerate artifacts:**
```bash
python tools/yaral_lint.py rules --strict \
  --coverage docs/COVERAGE.md \
  --navigator navigator/attack-layer.json \
  --json docs/rules.json
```
Python 3.10+ standard library only - no `pip install`.

**View the ATT&CK heat-map:** [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) → Open Existing Layer → upload `navigator/attack-layer.json`.

## Rule standard

Every rule carries this metadata (enforced by CI):

```yaral
meta:
  author = "..."
  description = "What it detects and WHY it matters"
  severity = "INFO | LOW | MEDIUM | HIGH | CRITICAL"
  status = "stable | experimental | deprecated"
  platform = "..."
  data_source = "..."
  mitre_attack_tactic = "Credential Access"
  mitre_attack_technique = "T1110.003"
  false_positives = "Known benign causes and how to tune them"
  reference = "https://..."
  created = "YYYY-MM-DD"
  version = "1.0"
```

## Part of a defender toolkit

| Repo | What it does |
|---|---|
| [siem-onboarding-kit](https://github.com/rizwancyberlock-svg/siem-onboarding-kit) | Onboard the log sources these rules need, and size them |
| **open-yaral-detections** (you are here) | Detect in Google SecOps |
| [sentinel-kql-detections](https://github.com/rizwancyberlock-svg/sentinel-kql-detections) | Detect in Microsoft Sentinel (191 validated KQL rules) |
| [soc-triage-playbooks](https://github.com/rizwancyberlock-svg/soc-triage-playbooks) | Investigate & respond to each alert |
| [rosetta-siem](https://github.com/rizwancyberlock-svg/rosetta-siem) | Translate rules between YARA-L, KQL, SPL and AQL |

## Roadmap

- [ ] Sample UDM test events per rule + replay harness
- [ ] Okta, Google Workspace, Palo Alto, Zscaler, Kubernetes packs
- [ ] Composite (alert-of-alerts) rules using SecOps risk scoring
- [ ] Pre-translated KQL / SPL / AQL versions generated by rosetta-siem

## Disclaimer

Provided as-is for defensive use. **Always Run Test in your own environment before enabling alerting** - parsers, log sources and baselines differ between organizations.

## Author

Built and maintained by **Rizwan Ahmed** - Security Engineer focused on SIEM/SOAR, Database Activity Monitoring and HSM / key management.

⭐ **If this library saved you time, star it** so other defenders can find it.
