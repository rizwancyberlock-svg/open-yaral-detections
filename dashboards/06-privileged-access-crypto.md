# Privileged Access & Crypto (PAM / DAM / HSM)

A dashboard nobody else publishes: CyberArk / ARCON vault activity, Guardium database monitoring and Thales Luna / CipherTrust key custody.

| # | Chart | Type |
|---|---|---|
| 1 | PAM password retrievals by user | Bar |
| 2 | PAM login failures by source | Table |
| 3 | Guardium SQL verbs by DB server | Stacked bar |
| 4 | Top DB users by statements | Table |
| 5 | Guardium policy violations | Table |
| 6 | HSM / KMS operations by type | Table |
| 7 | HSM login failures by client | Table |

### 1. PAM password retrievals by user
```
metadata.vendor_name = /cyber-?ark|arcon/ nocase
(
  metadata.product_event_type = /retrieve password|password.*(view|reveal)|^295$/ nocase or
  metadata.description = /retrieve password|password.*(view|reveal)/ nocase
)
$user = principal.user.userid
match:
  $user
outcome:
  $retrievals = count(metadata.id)
  $accounts = count_distinct(target.user.userid)
order:
  $accounts desc
limit:
  15
```

### 2. PAM login failures by source
```
metadata.vendor_name = /cyber-?ark|arcon/ nocase
metadata.event_type = "USER_LOGIN"
security_result.action = "BLOCK"
$src = principal.ip
match:
  $src
outcome:
  $failures = count(metadata.id)
  $users = array_distinct(target.user.userid)
order:
  $failures desc
```

### 3. Guardium SQL verbs by DB server
```
metadata.product_name = /guardium/ nocase
$server = target.hostname
$verb = target.resource.attribute.labels["SQL Verb"]
match:
  $server, $verb
outcome:
  $statements = count(metadata.id)
order:
  $statements desc
```

### 4. Top DB users by statements
```
metadata.product_name = /guardium/ nocase
$db_user = principal.user.userid
match:
  $db_user
outcome:
  $statements = count(metadata.id)
  $servers = count_distinct(target.hostname)
  $objects = count_distinct(target.resource.name)
order:
  $statements desc
limit:
  20
```

### 5. Guardium policy violations
```
metadata.product_name = /guardium/ nocase
security_result.rule_name != ""
$rule = security_result.rule_name
$severity = security_result.severity
match:
  $rule, $severity
outcome:
  $violations = count(metadata.id)
  $users = array_distinct(principal.user.userid)
order:
  $violations desc
```

### 6. HSM / KMS operations by type
```
metadata.product_name = /luna|ciphertrust|keysecure/ nocase
$operation = metadata.product_event_type
match:
  $operation
outcome:
  $events = count(metadata.id)
  $clients = count_distinct(principal.ip)
order:
  $events desc
```

### 7. HSM login failures by client
```
metadata.product_name = /luna|ciphertrust|keysecure/ nocase
metadata.event_type = "USER_LOGIN"
security_result.action = "BLOCK"
$client = principal.ip
match:
  $client
outcome:
  $failures = count(metadata.id)
  $partitions = array_distinct(target.resource.name)
order:
  $failures desc
```
