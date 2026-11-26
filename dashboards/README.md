# Google SecOps Dashboards

Ready-to-build dashboards for Google Security Operations **native dashboards**. Every chart is a YARA-L 2.0 statistics query (`match` / `outcome` / `order` / `limit`), so you can paste it into a dashboard chart or run it in **Search** to preview it.

| Dashboard | Who it's for | Charts |
|---|---|---|
| [SOC Executive Overview](01-soc-executive-overview.md) | SOC manager, CISO | 7 |
| [Identity Threat Monitoring](02-identity-threats.md) | Identity / IAM team, Tier-1 | 7 |
| [Endpoint & EDR Health](03-endpoint-edr.md) | Endpoint / EDR engineers | 6 |
| [Network & Perimeter](04-network-perimeter.md) | Network security | 6 |
| [Multi-Cloud Control Plane](05-cloud-control-plane.md) | Cloud security | 6 |
| [Privileged Access & Crypto (PAM / DAM / HSM)](06-privileged-access-crypto.md) | Data & crypto security | 7 |
| [Log Source Health](07-log-source-health.md) | Detection engineering | 5 |

## How to build one

1. **Dashboards → New dashboard** and give it the name from the file.
2. For each chart: **Add chart → Query**, paste the query, then pick the chart type shown in the table.
3. Set the dashboard time range (24 hours is a good default; trends use 7-30 days).
4. Optional: add a dashboard filter on `principal.hostname` or `target.user.userid` for drill-down.

> Queries use standard UDM fields. For vendor-specific panels (Guardium, Luna, ARCON) check `docs/FIELD_MAPPING.md` - your parser may use different fields.
