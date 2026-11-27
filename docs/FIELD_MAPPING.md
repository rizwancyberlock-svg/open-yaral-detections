# Field mapping notes

Most rules here use standard UDM fields populated by Google-maintained parsers (Windows Event Log, Sysmon, CrowdStrike, Defender for Endpoint, GCP Cloud Audit Logs, Okta, Entra ID, ...).

The **experimental** rules for IBM Guardium and Thales Luna HSM depend on how your parser maps those logs. Before enabling them, run a UDM search to confirm the fields below are populated, and adjust the rule if your parser uses different fields.

## IBM Guardium (DAM) — `dam_bulk_data_access_single_user`

| Rule field | Expected content | Guardium source |
|---|---|---|
| `metadata.product_name` | contains `Guardium` | static in parser |
| `principal.user.userid` | Database user | `DB User Name` |
| `principal.ip` | Client IP | `Client IP` |
| `target.hostname` | Database server | `Server IP` / `Server Host Name` |
| `target.resource.name` | Object accessed (table/view) | `Object Name` |
| `target.resource.attribute.labels["SQL Verb"]` | `SELECT`, `UPDATE`, ... | `Verb` / `SQL Verb` |

Quick check in UDM search:
```
metadata.product_name = /guardium/ nocase
```
Tips:
- Configure a Guardium policy rule that logs full SQL for sensitive objects and forwards it over syslog (CEF/LEEF) to the SecOps forwarder.
- If your parser puts the verb elsewhere (e.g. `target.process.command_line` holding the full SQL), replace the verb line with
  `$q.target.process.command_line = /^\s*select\s/ nocase`.

## Thales Luna HSM — `hsm_luna_repeated_login_failures`

| Rule field | Expected content | Luna audit source |
|---|---|---|
| `metadata.product_name` | contains `Luna` | static in parser |
| `metadata.event_type` | `USER_LOGIN` | login / `C_Login` audit records |
| `security_result.action` | `BLOCK` on failure | result code ≠ `CKR_OK` (e.g. `CKR_PIN_INCORRECT`) |
| `principal.ip` | Client (NTLS) IP | client address |
| `target.hostname` | HSM appliance | appliance hostname |
| `target.resource.name` | Partition | partition name / serial |
| `target.user.userid` | Role (Crypto Officer / Crypto User) | role |

Tips:
- Enable audit logging on the appliance (`audit config`) for access/login categories and forward with `syslog remotehost add`.
- No out-of-the-box parser? Map these fields in a custom parser (CBN) — the rule only needs the fields above.

### Additional Guardium labels used by the DAM rules

| Rule field | Expected content |
|---|---|
| `target.resource.attribute.labels["SQL"]` | Full SQL statement text |
| `target.resource.attribute.labels["SQL Verb"]` | `SELECT`, `DROP`, `GRANT` ... |
| `target.resource.attribute.labels["Source Program"]` | Client program (sqlplus, SSMS, JDBC ...) |

If your parser stores the SQL text elsewhere (for example `target.process.command_line`), search-and-replace the `labels["SQL"]` field in the `dam_*` rules.

## Thales CipherTrust Manager — `ctm_*`

| Rule field | Expected content |
|---|---|
| `metadata.product_name` | contains `CipherTrust` or `KeySecure` |
| `metadata.product_event_type` / `metadata.description` | Audit action (e.g. `Destroy Key`, `Export Key`, `Create User`) |
| `principal.user.userid`, `principal.ip` | Administrator / API client |
| `target.resource.name` | Key / object name |

## DLP — `dlp_*`

| Rule field | Expected content |
|---|---|
| `metadata.product_name` | matches DLP, Data Loss, Forcepoint, Purview, Netskope or Digital Guardian (case-insensitive) |
| `principal.user.userid` | User who triggered the incident |
| `security_result.severity` | Incident severity |
| `security_result.rule_name` | DLP policy / rule name |
| `security_result.action` | `BLOCK`, `ALLOW`, `ALLOW_WITH_MODIFICATION` (user override) |
| `network.email.to`, `target.url`, `target.hostname`, `target.file.full_path` | Channel-specific destination |

## PAM — `cyberark_*`, `arcon_*`

| Rule field | Expected content |
|---|---|
| `metadata.vendor_name` | `CyberArk` / `ARCON` |
| `metadata.product_event_type` or `metadata.description` | Activity name or message ID (CyberArk `295` = Retrieve password) |
| `principal.user.userid` | Vault user performing the action |
| `target.user.userid` | Privileged account accessed |
| `target.resource.name` | Safe / target system |

`pam_bypass_direct_admin_login` additionally needs a **CIDR reference list named `pam_jump_hosts`** containing your PSM / jump-server subnets. Create it under *Investigation → Reference Lists* before enabling the rule, or it will not compile.

## Haltdos — `hd_*`

Haltdos has no Google-maintained parser. Build a custom parser that maps attack/source IP to `principal.ip`, protected site to `target.hostname`, the action to `security_result.action`, and the attack type to `metadata.product_event_type`.

## Microsoft Defender for Office 365 / Exchange Online - `o365_*`

Email events (Defender XDR / Microsoft Graph integration) are expected as `metadata.event_type = "EMAIL_TRANSACTION"` with:

| Rule field | Expected content |
|---|---|
| `network.email.from`, `network.email.to`, `network.email.subject` | Sender, recipients, subject |
| `network.direction` | `INBOUND` / `OUTBOUND` |
| `security_result.category` | `MAIL_PHISHING`, `SOFTWARE_MALICIOUS` (verdict) |
| `security_result.action` | `ALLOW` when delivered, `BLOCK` when blocked/quarantined |
| `about.file.full_path`, `about.file.sha256` | Attachment name and hash |

Exchange admin operations (Unified Audit Log via the Office 365 parser) use `metadata.product_event_type` = cmdlet / operation name (`Set-Mailbox`, `MailItemsAccessed`, `DlpRuleMatch`...). Cmdlet parameters may land in `target.resource.attribute.labels["Parameters"]`, `security_result.description` or `metadata.description` depending on parser version - the forwarding rule checks all three.

## Defender for Cloud Apps, Defender for Cloud, Defender for Identity, Entra ID Protection

Alert-forwarding rules match `metadata.product_name`, `security_result.severity`, `security_result.rule_name` and `security_result.summary`. Run a UDM search on `metadata.product_name` first to confirm how each Defender product name appears in your tenant, and adjust the `/.../` product regex if needed.

## Azure SQL auditing - `azure_sql_*`

SQL audit events (SQLSecurityAuditEvents via diagnostic settings) are expected with the login outcome in `security_result.action`, the client in `principal.ip`, and the statement text in `target.process.command_line` or `target.resource.attribute.labels["statement"]`.

## Windows event data fields (AD CS, Kerberos, directory changes)

Several Active Directory rules read values that live in the Windows `EventData` block. Parsers differ in where they keep them, so these rules are `experimental`. Confirm your WINEVTLOG parser output, then adjust the field paths if needed.

| Rule | Event | EventData field | UDM field used |
|---|---|---|---|
| `win_adcs_certificate_with_san` | 4886 / 4887 | `Attributes` | `additional.fields["Attributes"]` or `security_result.description` |
| `win_asrep_roasting_no_preauth` | 4768 | `PreAuthType` | `additional.fields["PreAuthType"]` |
| `win_kerberos_delegation_modified` | 5136 | `AttributeLDAPDisplayName` | `additional.fields["AttributeLDAPDisplayName"]` or `target.resource.attribute.labels` |

## VMware ESXi

| Concept | UDM field |
|---|---|
| ESXi host | `principal.hostname` |
| hostd / vobd message text | `metadata.description` (or `security_result.summary`) |
| Shell command (shell.log) | `target.process.command_line` |
| Product | `metadata.product_name` contains `ESX` / `VMware` |

## GitHub audit log

| Concept | UDM field |
|---|---|
| Audit action (`git.clone`, `repo.access`, `org.add_member`) | `metadata.product_event_type` |
| Actor | `principal.user.userid` |
| Repository | `target.resource.name` |
| Vendor | `metadata.vendor_name` = `GitHub` |
