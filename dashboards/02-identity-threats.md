# Identity Threat Monitoring

Spot password spraying, brute force, impossible travel and risky admin activity across AD, Entra ID, VPN and SaaS.

| # | Chart | Type |
|---|---|---|
| 1 | Failed vs successful logins per hour | Line |
| 2 | Top spraying sources (distinct users targeted) | Bar |
| 3 | Login success by country | Geo map / table |
| 4 | Accounts locked out | Table |
| 5 | Interactive logins by service accounts | Table |
| 6 | Entra ID admin activity | Table |
| 7 | MFA method changes | Table |

### 1. Failed vs successful logins per hour
```
metadata.event_type = "USER_LOGIN"
$hour = timestamp.get_timestamp(metadata.event_timestamp.seconds, "%Y-%m-%d %H:00")
$action = security_result.action
match:
  $hour, $action
outcome:
  $logins = count(metadata.id)
order:
  $hour asc
```

### 2. Top spraying sources
```
metadata.event_type = "USER_LOGIN"
security_result.action = "BLOCK"
$src = principal.ip
match:
  $src
outcome:
  $distinct_users = count_distinct(target.user.userid)
  $failures = count(metadata.id)
order:
  $distinct_users desc
limit:
  10
```

### 3. Successful logins by country
```
metadata.event_type = "USER_LOGIN"
security_result.action = "ALLOW"
$country = principal.location.country_or_region
$country != ""
match:
  $country
outcome:
  $logins = count(metadata.id)
  $users = count_distinct(target.user.userid)
order:
  $logins desc
```

### 4. Accounts locked out (Windows 4740)
```
metadata.product_event_type = "4740"
$user = target.user.userid
match:
  $user
outcome:
  $lockouts = count(metadata.id)
  $last_dc = array_distinct(principal.hostname)
order:
  $lockouts desc
limit:
  25
```

### 5. Interactive logins by service accounts
```
metadata.event_type = "USER_LOGIN"
security_result.action = "ALLOW"
target.user.userid = /^(svc|sa|srv)[_.-]/ nocase
(
  extensions.auth.mechanism = "INTERACTIVE" or
  extensions.auth.mechanism = "REMOTE_INTERACTIVE"
)
$user = target.user.userid
match:
  $user
outcome:
  $logins = count(metadata.id)
  $hosts = array_distinct(target.hostname)
order:
  $logins desc
```

### 6. Entra ID admin activity
```
metadata.product_event_type = /(member to role|conditional access policy|consent to application|service principal credentials|federation settings)/ nocase
$operation = metadata.product_event_type
$actor = principal.user.userid
match:
  $operation, $actor
outcome:
  $events = count(metadata.id)
order:
  $events desc
```

### 7. MFA method changes
```
metadata.product_event_type = /security info/ nocase
$user = principal.user.userid
match:
  $user
outcome:
  $changes = count(metadata.id)
  $operations = array_distinct(metadata.product_event_type)
order:
  $changes desc
limit:
  25
```
