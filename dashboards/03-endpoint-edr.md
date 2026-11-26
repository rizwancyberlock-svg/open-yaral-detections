# Endpoint & EDR Health

What's executing on endpoints, which LOLBins are busy, and whether EDR is actually blocking.

| # | Chart | Type |
|---|---|---|
| 1 | EDR detections by vendor and severity | Stacked bar |
| 2 | Detections allowed (not remediated) | Table |
| 3 | Top LOLBin executions | Bar |
| 4 | Encoded / hidden PowerShell by host | Table |
| 5 | Rare parent → child process pairs | Table |
| 6 | Top threat names | Table |

### 1. EDR detections by vendor and severity
```
security_result.severity != "UNKNOWN_SEVERITY"
metadata.vendor_name = /crowdstrike|sentinel ?one|microsoft/ nocase
$vendor = metadata.vendor_name
$severity = security_result.severity
match:
  $vendor, $severity
outcome:
  $detections = count(metadata.id)
order:
  $detections desc
```

### 2. Detections allowed (not remediated)
```
security_result.category = "SOFTWARE_MALICIOUS"
security_result.action = "ALLOW"
$host = principal.hostname
match:
  $host
outcome:
  $detections = count(metadata.id)
  $threats = array_distinct(security_result.threat_name)
  $products = array_distinct(metadata.product_name)
order:
  $detections desc
```

### 3. Top LOLBin executions
```
metadata.event_type = "PROCESS_LAUNCH"
target.process.file.full_path = /\\(rundll32|regsvr32|mshta|certutil|bitsadmin|msbuild|installutil|wmic|cmstp|odbcconf|regasm)\.exe$/ nocase
$binary = target.process.file.full_path
match:
  $binary
outcome:
  $executions = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
order:
  $executions desc
```

### 4. Encoded / hidden PowerShell by host
```
metadata.event_type = "PROCESS_LAUNCH"
target.process.file.full_path = /\\(powershell|pwsh)\.exe$/ nocase
target.process.command_line = /(\s[-\/]e[a-z]*\s+[A-Za-z0-9+\/=]{20,}|-w(indowstyle)?\s+h(idden)?)/ nocase
$host = principal.hostname
match:
  $host
outcome:
  $executions = count(metadata.id)
  $parents = array_distinct(principal.process.file.full_path)
order:
  $executions desc
limit:
  20
```

### 5. Rare parent → child process pairs (hunting)
```
metadata.event_type = "PROCESS_LAUNCH"
$parent = principal.process.file.full_path
$child = target.process.file.full_path
match:
  $parent, $child
outcome:
  $count = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
order:
  $count asc
limit:
  50
```

### 6. Top threat names
```
security_result.threat_name != ""
$threat = security_result.threat_name
match:
  $threat
outcome:
  $detections = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
order:
  $hosts desc
limit:
  20
```
