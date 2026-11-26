# Log Source Health

Detections are only as good as the data. This dashboard catches silent log source failures and parser gaps - the problem behind most "why didn't we detect it?" post-mortems.

| # | Chart | Type |
|---|---|---|
| 1 | Events per product per day | Line |
| 2 | Last event seen per product | Table |
| 3 | Events with UNKNOWN / GENERIC event type | Table |
| 4 | Process events missing command line | Table |
| 5 | Login events missing user | Table |

### 1. Events per product per day
```
$day = timestamp.get_date(metadata.event_timestamp.seconds)
$product = metadata.product_name
match:
  $day, $product
outcome:
  $events = count(metadata.id)
order:
  $day asc
```

### 2. Last event seen per product (sort ascending to find dead sources)
```
$product = metadata.product_name
match:
  $product
outcome:
  $last_seen = max(metadata.event_timestamp.seconds)
  $events = count(metadata.id)
order:
  $last_seen asc
```

### 3. Events with generic event type (parser coverage gaps)
```
(
  metadata.event_type = "GENERIC_EVENT" or
  metadata.event_type = "EVENTTYPE_UNSPECIFIED"
)
$product = metadata.product_name
match:
  $product
outcome:
  $events = count(metadata.id)
order:
  $events desc
```

### 4. Process events missing command line
```
metadata.event_type = "PROCESS_LAUNCH"
target.process.command_line = ""
$product = metadata.product_name
match:
  $product
outcome:
  $events = count(metadata.id)
  $hosts = count_distinct(principal.hostname)
order:
  $events desc
```

### 5. Login events missing user
```
metadata.event_type = "USER_LOGIN"
target.user.userid = ""
$product = metadata.product_name
match:
  $product
outcome:
  $events = count(metadata.id)
order:
  $events desc
```
