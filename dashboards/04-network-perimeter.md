# Network & Perimeter

Firewalls (FortiGate, Cisco ASA), WAFs (F5, FortiWeb, Haltdos, Azure WAF) and DNS security (Cisco Umbrella) in one view.

| # | Chart | Type |
|---|---|---|
| 1 | Denied connections - top sources | Bar |
| 2 | Inbound admin ports allowed from internet | Table |
| 3 | Top outbound data senders | Table |
| 4 | WAF blocks by product and rule | Table |
| 5 | Umbrella blocked categories | Pie |
| 6 | Top destination ports (allowed) | Bar |

### 1. Denied connections - top sources
```
metadata.event_type = "NETWORK_CONNECTION"
security_result.action = "BLOCK"
$src = principal.ip
match:
  $src
outcome:
  $denied = count(metadata.id)
  $ports = count_distinct(target.port)
order:
  $denied desc
limit:
  15
```

### 2. Inbound admin ports allowed from internet
```
metadata.event_type = "NETWORK_CONNECTION"
security_result.action = "ALLOW"
(target.port = 22 or target.port = 23 or target.port = 3389 or target.port = 5985 or target.port = 5900)
not net.ip_in_range_cidr(principal.ip, "10.0.0.0/8")
not net.ip_in_range_cidr(principal.ip, "172.16.0.0/12")
not net.ip_in_range_cidr(principal.ip, "192.168.0.0/16")
$dst = target.ip
$port = target.port
match:
  $dst, $port
outcome:
  $connections = count(metadata.id)
  $sources = count_distinct(principal.ip)
order:
  $connections desc
```

### 3. Top outbound data senders
```
metadata.event_type = "NETWORK_CONNECTION"
not net.ip_in_range_cidr(target.ip, "10.0.0.0/8")
not net.ip_in_range_cidr(target.ip, "172.16.0.0/12")
not net.ip_in_range_cidr(target.ip, "192.168.0.0/16")
$src = principal.ip
match:
  $src
outcome:
  $bytes_sent = sum(network.sent_bytes)
  $destinations = count_distinct(target.ip)
order:
  $bytes_sent desc
limit:
  15
```

### 4. WAF blocks by product and rule
```
metadata.event_type = "NETWORK_HTTP"
security_result.action = "BLOCK"
$product = metadata.product_name
$rule = security_result.rule_name
match:
  $product, $rule
outcome:
  $blocks = count(metadata.id)
  $sources = count_distinct(principal.ip)
order:
  $blocks desc
limit:
  25
```

### 5. Umbrella blocked categories
```
metadata.product_name = /umbrella/ nocase
security_result.action = "BLOCK"
$category = security_result.category_details
match:
  $category
outcome:
  $blocks = count(metadata.id)
order:
  $blocks desc
limit:
  15
```

### 6. Top destination ports (allowed)
```
metadata.event_type = "NETWORK_CONNECTION"
security_result.action = "ALLOW"
$port = target.port
match:
  $port
outcome:
  $connections = count(metadata.id)
order:
  $connections desc
limit:
  20
```
