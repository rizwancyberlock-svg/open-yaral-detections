# Multi-Cloud Control Plane

AWS CloudTrail, Azure Activity, GCP Audit and Entra ID administration side by side.

| # | Chart | Type |
|---|---|---|
| 1 | Control-plane events by cloud | Stacked bar |
| 2 | High-risk operations (logging, IAM, keys) | Table |
| 3 | Top actors by write operations | Table |
| 4 | Access-denied by principal (enumeration) | Table |
| 5 | New credentials created | Table |
| 6 | Console logins by country | Table |

### 1. Control-plane events by cloud
```
metadata.vendor_name = /amazon|aws|microsoft|google/ nocase
$day = timestamp.get_date(metadata.event_timestamp.seconds)
$vendor = metadata.vendor_name
match:
  $day, $vendor
outcome:
  $events = count(metadata.id)
order:
  $day asc
```

### 2. High-risk operations
```
metadata.product_event_type = /^(StopLogging|DeleteTrail|DeleteDetector|DeleteFlowLogs|ScheduleKeyDeletion|DeleteBucketPublicAccessBlock|LeaveOrganization|CreateAccessKey|UpdateAssumeRolePolicy)$|diagnosticsettings\/delete|roleassignments\/write|runcommand|CreateServiceAccountKey|SetIamPolicy|DeleteSink|Set federation settings|Consent to application/ nocase
$operation = metadata.product_event_type
$actor = principal.user.userid
match:
  $operation, $actor
outcome:
  $events = count(metadata.id)
  $source_ips = array_distinct(principal.ip)
order:
  $events desc
```

### 3. Top actors by write operations
```
metadata.product_event_type = /(Create|Delete|Put|Update|Attach|Modify|write|delete|insert|patch|Set)/
$actor = principal.user.userid
$actor != ""
match:
  $actor
outcome:
  $operations = count(metadata.id)
  $distinct_ops = count_distinct(metadata.product_event_type)
order:
  $operations desc
limit:
  20
```

### 4. Access-denied by principal (enumeration)
```
metadata.vendor_name = /amazon|aws/ nocase
security_result.action = "BLOCK"
$actor = principal.user.userid
match:
  $actor
outcome:
  $denied = count(metadata.id)
  $distinct_ops = count_distinct(metadata.product_event_type)
order:
  $distinct_ops desc
limit:
  15
```

### 5. New credentials created
```
metadata.product_event_type = /^(CreateAccessKey|CreateLoginProfile|google\.iam\.admin\.v1\.CreateServiceAccountKey|Add service principal credentials)$/ nocase
$actor = principal.user.userid
$operation = metadata.product_event_type
match:
  $actor, $operation
outcome:
  $count = count(metadata.id)
  $targets = array_distinct(target.resource.name)
order:
  $count desc
```

### 6. Console logins by country
```
metadata.product_event_type = "ConsoleLogin"
$country = principal.location.country_or_region
$result = security_result.action
match:
  $country, $result
outcome:
  $logins = count(metadata.id)
  $users = count_distinct(principal.user.userid)
order:
  $logins desc
```
