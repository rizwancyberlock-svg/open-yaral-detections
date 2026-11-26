# SOC Executive Overview

One screen that answers "how is the SOC doing, and where is the risk?"

| # | Chart | Type |
|---|---|---|
| 1 | Events ingested per day | Line |
| 2 | Blocked vs allowed security actions | Stacked bar |
| 3 | Top 10 hosts with malicious activity | Bar |
| 4 | Security results by category | Pie |
| 5 | Top 10 users with failed logins | Table |
| 6 | Events by log source (product) | Table |
| 7 | Malicious detections per day | Line |

### 1. Events ingested per day
```
metadata.id != ""
$day = timestamp.get_date(metadata.event_timestamp.seconds)
match:
  $day
outcome:
  $events = count(metadata.id)
order:
  $day asc
```

### 2. Blocked vs allowed security actions
```
security_result.action != "UNKNOWN_ACTION"
$day = timestamp.get_date(metadata.event_timestamp.seconds)
$action = security_result.action
match:
  $day, $action
outcome:
  $events = count(metadata.id)
order:
  $day asc
```

### 3. Top 10 hosts with malicious activity
```
(
  security_result.category = "SOFTWARE_MALICIOUS" or
  security_result.category = "NETWORK_COMMAND_AND_CONTROL" or
  security_result.category = "NETWORK_MALICIOUS"
)
$host = principal.hostname
$host != ""
match:
  $host
outcome:
  $detections = count(metadata.id)
  $threats = array_distinct(security_result.threat_name)
order:
  $detections desc
limit:
  10
```

### 4. Security results by category
```
security_result.category != "UNKNOWN_CATEGORY"
$category = security_result.category
match:
  $category
outcome:
  $events = count(metadata.id)
order:
  $events desc
limit:
  12
```

### 5. Top 10 users with failed logins
```
metadata.event_type = "USER_LOGIN"
security_result.action = "BLOCK"
$user = target.user.userid
$user != ""
match:
  $user
outcome:
  $failures = count(metadata.id)
  $source_ips = count_distinct(principal.ip)
  $products = array_distinct(metadata.product_name)
order:
  $failures desc
limit:
  10
```

### 6. Events by log source
```
$product = metadata.product_name
match:
  $product
outcome:
  $events = count(metadata.id)
  $vendor = array_distinct(metadata.vendor_name)
order:
  $events desc
```

### 7. Malicious detections per day
```
security_result.category = "SOFTWARE_MALICIOUS"
$day = timestamp.get_date(metadata.event_timestamp.seconds)
match:
  $day
outcome:
  $detections = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
order:
  $day asc
```
