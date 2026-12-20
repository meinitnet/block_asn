# Block3 Bot Blocker

Block3 Bot Blocker analyzes Apache-style access and error logs, groups suspicious
IPv4 addresses by `/24`, and optionally applies `iptables` drop rules through a
dedicated chain. Dry-run mode is the default.

## TL;DR

Ordinary scan activity is reported or blocked only when:

1. At least `SUBNET_IP_THRESHOLD` distinct IPs in that `/24` are suspicious
   (default: `3`).
2. Each suspicious IP appears in both the access log and the error log, and is
  not present in the persistent IP whitelist.
3. Each suspicious IP has at least one of:
   - `IP_404_THRESHOLD` or more `404` responses (default: `10`);
   - one or more requests matching a dangerous-path pattern;
   - one or more requests matching a suspicious bot pattern.
4. The subnet is not covered by `WHITELIST_RANGES` or the enabled country ranges.
5. The matching log line does not match a legitimate-bot pattern.

Two severe single-source signals bypass the distinct-`/24` requirement and block
the exact `/32`: at least `IP_403_THRESHOLD` timestamped 403 responses within
the sliding `IP_403_WINDOW`, or a ModSecurity access denial from that IP.
Generated iptables comments identify `403-burst` or include the ModSecurity
rule ID/message as `modsec(...)`.

In live mode, rules expire after `RULE_TTL` seconds (default: seven days) and
expired rules are removed on later runs. If a tracked firewall rule is already
absent, its stale expiration record is still deleted.

## Quick Start

Analyze without changing firewall rules:

```bash
./block3.sh
```

Install or refresh the SQL GeoLite2 ASN database:

```bash
./block3.sh --update-geoip
```

The MMDB is downloaded atomically to `GEOIP_ASN_DB`, decoded by the script
itself, and converted into an indexed `geoip_asn_ranges` table in the selected
SQLite or MySQL database. The current default is
`<ASN_CACHE directory>/GeoLite2-ASN.mmdb`. Normal scans do not parse MMDB and
do not require `maxminddb`, pip packages, or `mmdblookup`.

For a weekly refresh, schedule the command independently from log scans:

```cron
0 3 * * 0 root /path/to/block3_bot_blocker.sh --update-geoip
```

The source defaults to the supplied P3TERX mirror URL and can be replaced with
`GEOIP_ASN_URL`. Each update replaces the complete imported range table rather
than retaining stale ranges. ASN and organization results for encountered IPs
are also persisted in the existing per-IP ASN cache. If the range table has not
been installed or does not contain a match, the existing online ASN lookup is
used as a fallback.

Override downloaded country exclusions for a qualifying IP or network:

```bash
./block3.sh 203.0.113.42
./block3.sh 203.0.113.0/24
```

An override can also be supplied as a comma-separated environment variable:

```bash
DACH_OVERRIDE_RANGES=203.0.113.42,198.51.100.0/24 ./block3.sh
```

The override only changes the country-zone decision. The matching `/24` must
still meet `SUBNET_IP_THRESHOLD`, and `WHITELIST_RANGES` remains authoritative.
For a single-IP override, a qualifying `/24` is blocked because blocking is
based on `/24` groups.

Manage persistent exact-IP whitelist and blacklist entries:

```bash
./block3.sh --whitelist-ip 103.26.136.30
./block3.sh --unwhitelist-ip 103.26.136.30
./block3.sh --blacklist-ip 198.51.100.42
./block3.sh --unblacklist-ip 198.51.100.42
```

Whitelisted IPs are excluded from threat scoring. Blacklisted IPs are added as
exact `/32` drop rules on the next live run. Both list types have no automatic
database expiry. Moving an IP to one list removes it from the other. Removing a
list entry does not delete an already-installed iptables rule immediately; an
existing rule must be removed separately or allowed to expire.

Apply rules:

```bash
APPLY_RULES=1 sudo -A ./block3.sh
```

## DHTML IP Manager

`web/index.php` provides a Bootstrap 5 DHTML interface for adding, moving, and
removing IPv4 entries in the MySQL `ip_whitelist` and `ip_blacklist` tables.
It also shows active shared blocks, the node that detected each block, first
and last-seen timestamps, expiry, detailed reasons, triggering request URLs,
and the nodes that have applied each rule.
Serve the `web` directory over HTTPS with PHP and the `mysqli` extension. The
page refuses to start unless `BLOCK3_WEB_PASSWORD` is set.

Configure the web server process with:

```text
BLOCK3_WEB_USERNAME=block3
BLOCK3_WEB_PASSWORD=a-long-random-password
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=block3
MYSQL_PASSWORD=database-password
MYSQL_DATABASE=block3
# Optional stable name shown for changes made through the web process
BLOCK3_NODE_NAME=web-admin
```

The interface uses HTTP Basic authentication, a per-session CSRF token,
parameterized SQL, IPv4 validation, and transactions for moves between lists.
It loads the Bootstrap stylesheet from jsDelivr. Restrict access to the page to
trusted administrators and never serve it over plain HTTP. A database change is
reflected in iptables on the next live Block3 run; the web process should not
receive firewall privileges.

Use another chain:

```bash
IPTABLES_CHAIN=MY_BOT_CHAIN APPLY_RULES=1 \
  sudo -A ./block3_bot_blocker.sh
```

## Detection Criteria

### 404 hammering

An IPv4 address is suspicious when its matching log lines contain at least
`IP_404_THRESHOLD` responses with the text form ` 404 `.

### 403 bursts

An exact IPv4 address is blocked when at least `IP_403_THRESHOLD` timestamped
403 access-log responses occur within any `IP_403_WINDOW` seconds (defaults:
10 responses in 60 seconds). This uses a sliding window and ignores 403 lines
that do not contain an Apache combined-log timestamp.

### ModSecurity denials

An exact IPv4 address is blocked for a ModSecurity access/request denial.
Apache error-log forms containing `[client IP]` or `[client IP:port]` are
recognized. This decision does not require additional suspicious addresses in
the same `/24`.

### Dangerous paths

The scanner checks requests for these patterns:

| Reason | Examples |
|---|---|
| Admin panels | `/admin/`, `/admins/` |
| Version control | `/.git/`, `/.svn/` |
| Secrets and config | `/.env`, `/web.config`, `/.aws`, `/wp-config.php` |
| Databases | `/phpmyadmin`, database or backup `.sql`/`.zip` files |
| Application endpoints | `/xmlrpc.php`, `/wp-json`, `/actuator` |

### Suspicious bot agents

The bot check matches `curl`, `wget`, `nikto`, `sqlmap`, `nmap`, `masscan`,
`python-requests`, generic `scanner`/`crawler`/`bot`/`spider` terms, `zap`,
`nessus`, and `qualys`.

Because detection is log-line pattern matching, use dry-run mode and tune the
patterns or thresholds for the traffic handled by the server.

## Legitimate Bot Protection

A line matching one of the legitimate-bot patterns is skipped by threat
detection. The script extracts the `User-Agent` from Apache combined-log
lines, so crawler terms in the request path, referrer, host, or other metadata
do not qualify a client as a legitimate or suspicious bot. Google search
crawlers and other conventional search-engine crawlers are allowlisted by
default. The built-in list also includes common preview and monitoring agents:

- Googlebot, AdsBot-Google, GoogleOther, Google-InspectionTool, Storebot-Google,
  and other Google service crawler products
- Bingbot, Yahoo Slurp, DuckDuckGo, Baiduspider, Yandexbot, AppleBot
- Facebook, Twitter, LinkedIn, WhatsApp, Slack, Discord, and Telegram preview bots
- Pingdom, UptimeRobot, PagerDuty, and StatusPage monitoring

Google-hosted AI training, research, and LLM agents are explicitly excluded
from this allowlist and are evaluated by normal threat detection. This includes
`Google-Extended`, `Google-CloudVertexBot`, `Google-NotebookLM`,
`Gemini-Deep-Research`, and `GoogleAgent-Mariner`. Their names are deliberately
checked before broader crawler or service allowlist patterns.

The matching is case-insensitive and applies only to the extracted `User-Agent`.
Claude, Anthropic, OpenAI, ChatGPT, Grok, and xAI user agents are **not**
blanket-allowlisted, but their names alone do not trigger the generic `bot`
user-agent rule. Requests are still subject to dangerous-path and API-abuse
checks. Normal WordPress XML-RPC or REST API calls are neutral unless they
repeatedly enumerate users, repeatedly fail, or also trigger 404/traversal
rules. Directory traversal, `.env`, config, and secret-file probes remain
harmful regardless of the User-Agent.

## `/24` Blocking Decision

Ordinary suspicious individual addresses are grouped by their first three IPv4 octets.
A group is retained only when its distinct-IP count meets
`SUBNET_IP_THRESHOLD`. The resulting source is `<first-three-octets>.0/24`.

Repeated 403 responses within the configured window and ModSecurity denials
produce exact `<IP>/32` sources instead. These signals do not need additional
addresses in the same subnet.

Subnets matching `WHITELIST_RANGES` are never proposed for blocking.
Subnets matching `WHITELIST_COUNTRIES` CIDR zones are also excluded when
`DACH_EXCLUDE=1`, unless an explicit country override matches.

The default country list is
`DE,AT,CH,NL,BE,LU,FR,IT,ES,PL,DK,SE,NO,FI,GB,IE`. Each country zone is
downloaded and cached separately, then expanded into CIDRs used by
`whitelist_match()`. Set `DACH_EXCLUDE=0` to disable all downloaded country-zone
exclusions. The variable name is retained for backward compatibility, although
it now controls more than DACH countries.

IPv4 addresses or networks supplied as positional arguments, or through the
comma-separated `DACH_OVERRIDE_RANGES` variable, override a matching country
CIDR exclusion. The supplied target must overlap the suspicious `/24` selected
by the normal detection process. A `WHITELIST_RANGES` match still prevents
blocking.

Qualifying attacks covered by a country whitelist are still reported in the run
summary as `WHITELISTED COUNTRY ATTACKS`, including the subnet, country code,
threat reason, and suspicious-IP count. These entries are informational only;
no firewall rule is added for them.

The ASN GeoIP country result is not used as the country whitelist source. That
lookup currently happens after a suspicious `/24` has already been found and
uses one representative IP, while a result can also be `UNKNOWN`. CIDR zones
make the exclusion decision earlier and for the whole proposed subnet.

## iptables Behavior

In live mode, the script:

1. creates `IPTABLES_CHAIN` if needed;
2. inserts `-j <IPTABLES_CHAIN>` at `INPUT` position 1 if it is not linked;
3. appends drop rules to the custom chain;
4. stores rule expiration metadata in the selected backend;
5. removes expired rules when `CLEANUP_RULES=1`;
6. saves the current rules to `/etc/iptables/rules.v4` after adding rules.

Dry-run output contains copyable `iptables` commands. Existing rules are
skipped by checking the chain for an existing `DROP` rule with the same source.
Live runs also remove pre-existing duplicate `DROP` rules, retaining one rule
per source CIDR. This makes repeated runs idempotent and prevents duplicate
subnet rules. A per-chain `flock` lock serializes concurrent live runs, closing
the race where two executions check the same source and append simultaneously.

The ASN summary counts all suspicious IPs in each reported `/24`, attributed to
that `/24`'s representative ASN. It is a source-IP count rather than a count of
blocked `/24` ranges.

For each proposed or country-whitelisted `/24`, the output includes up to three
`Evidence:` samples. Each sample shows the source IP, request, response status,
and user agent that caused the detection, making unexpected bot classifications
auditable without printing complete referrers or other log metadata.

### Block-reason comment schema

Each generated iptables comment uses:

```text
Bot:<reason>[+<reason>]|IPs:<distinct-ip-count>|AS<asn>|C:<country>|<description>
```

Fields:

- `Bot`: marker identifying Block3 comments;
- `reason`: alphabetically sorted detected reason types, limited to the first
  two: `403-burst`, `404`, `modsec(<rule-or-message>)`,
  `scans(<path-category>,...)`, or `bot`;
- `scans(...)`: the dangerous path categories observed across the suspicious
  IPs, for example `scans(Env,Git)` or `scans(Admin,WPConfig)`;
- `IPs`: distinct suspicious addresses found in the `/24`;
- `AS`: ASN returned by lookup;
- `C`: two-letter country value returned by lookup;
- `description`: ASN organization description.

Example:

```text
Bot:404+bot|IPs:3|AS15169|C:US|GOOGLE LLC
```

Apostrophes are replaced and comments are truncated to 70 characters for
iptables compatibility. The same schema is documented at the top of
`block3_bot_blocker.sh`.

## Rule Expiration

With the default SQLite backend, rule metadata is stored beside the ASN database
as:

```text
<ASN_CACHE with .db replaced by _rules.db>
```

For the default cache, this is:

```text
/var/cache/apache-ip-scanner/asn_cache_rules.db
```

With `ASN_CACHE_BACKEND=mysql`, both ASN data and rule metadata are stored in
MySQL. No SQLite cache or rules file is created or opened. The MySQL tables are
`asn_cache` and `blocked_rules`.

The rule table stores the source (`/24` or `/32`), creation and expiry
timestamps, ASN, and generated comment. Cleanup queries expired entries and
removes stale tracker rows even when the matching firewall rule is already
absent. If an expected rule is still present, its tracker row is removed only
after successful firewall deletion.

Examples:

```bash
# Seven-day rules (default)
RULE_TTL=604800 APPLY_RULES=1 sudo -A ./block3_bot_blocker.sh

# Thirty-day rules
RULE_TTL=2592000 APPLY_RULES=1 sudo -A ./block3_bot_blocker.sh

# Keep tracking expiration data but disable cleanup
CLEANUP_RULES=0 APPLY_RULES=1 sudo -A ./block3_bot_blocker.sh
```

## Logging

Events are appended to:

```text
/var/log/block3_bot_blocker.log
```

If that path cannot be written, the shell fallback is:

```text
/tmp/block3_bot_blocker_<user>.log
```

Set another path with:

```bash
BLOCKER_LOG=/var/log/security/block3.log ./block3_bot_blocker.sh
```

Log lines use:

```text
[YYYY-MM-DD HH:MM:SS] [LEVEL] message
```

Levels produced by the embedded Python logger are:

- `INFO`: startup, loaded logs, detected ranges, and summary;
- `DRY-RUN`: ranges that would be added;
- `BLOCKED`: ranges successfully added;
- `ERROR`: validation or creation errors.

Warnings from cache, country-range, ASN, and firewall cleanup operations are
also written to standard error. Review `BLOCKER_LOG` for scan decisions and the
process output for warnings.

## Configuration

| Variable | Default | Purpose |
|---|---:|---|
| `IPTABLES_CHAIN` | `BOTBLOCK` | Chain name; 1-28 letters, digits, `_`, or `-` |
| `APPLY_RULES` | `0` | `0` for dry-run, `1` to change iptables |
| `LOGFILE` | `/var/log/apache2/access.log` | Access log |
| `ERRORLOG` | `/var/log/apache2/error_log` | Error log |
| `LOG_LINES` | `1000` | Tail lines from each input log separately; total may be 2000 when both logs exist. `0` reads all lines |
| `ASN_CACHE_BACKEND` | `sqlite` | ASN cache backend: `sqlite` or `mysql` |
| `ASN_CACHE` | `/var/cache/apache-ip-scanner/asn_cache.db` | ASN SQLite cache |
| `LOOKUP_WORKERS` | `8` | Concurrent country refresh and ASN lookup workers |
| `GEOIP_ASN_DB` | `<ASN_CACHE directory>/GeoLite2-ASN.mmdb` | Temporary MMDB download/import path |
| `GEOIP_ASN_URL` | P3TERX GeoLite2-ASN mirror | URL used by `--update-geoip` |
| `MYSQL_ENABLED` | `0` | Compatibility alias that selects `mysql` if `ASN_CACHE_BACKEND` is unset |
| `MYSQL_HOST` | `127.0.0.1` | MySQL host |
| `MYSQL_PORT` | `3306` | MySQL port |
| `MYSQL_USER` | empty | MySQL user; required when MySQL is enabled |
| `MYSQL_PASSWORD` | empty | MySQL password |
| `MYSQL_DATABASE` | empty | MySQL database; required when MySQL is enabled |
| `SUBNET_IP_THRESHOLD` | `3` | Distinct suspicious IPs required per `/24` |
| `IP_404_THRESHOLD` | `10` | 404 responses required to classify one IP |
| `IP_403_THRESHOLD` | `10` | 403 responses required within one burst |
| `IP_403_WINDOW` | `60` | Sliding 403 burst window in seconds |
| `API_PATH_THRESHOLD` | `10` | Repeated WordPress API enumeration or failed XML-RPC requests required |
| `WHITELIST_RANGES` | `212.77.224.0/19` | Comma-separated never-block CIDRs |
| `WHITELIST_COUNTRIES` | `DE,AT,CH,NL,BE,LU,FR,IT,ES,PL,DK,SE,NO,FI,GB,IE` | Optional comma-separated country CIDR zones excluded from blocking; set it to an empty value for none |
| `DACH_EXCLUDE` | `1` | Enable downloaded country CIDR exclusions |
| `DACH_OVERRIDE_RANGES` | empty | Comma-separated IPv4 addresses/CIDRs allowed to override country CIDR exclusions |
| `DACH_CACHE` | `/var/cache/apache-ip-scanner/countries` | Country CIDR cache directory |
| `DACH_CACHE_TTL` | `2592000` | Country zone refresh interval in seconds |
| `RULE_TTL` | `604800` | Rule lifetime in seconds |
| `CLEANUP_RULES` | `1` | Remove expired tracked rules |
| `BLOCKER_LOG` | `/var/log/block3_bot_blocker.log` | Decision log |
| `BLOCK3_NODE_NAME` | system hostname | Stable node name stored with shared MySQL events |

Positive integer values are required for detection thresholds and the 403
window.
Identical lines present in both `LOGFILE` and `ERRORLOG` are counted once; the
run reports how many duplicates were ignored.

## Selectable SQLite or MySQL Storage

Choose the complete state backend explicitly with
`ASN_CACHE_BACKEND=sqlite` or `ASN_CACHE_BACKEND=mysql`. SQLite remains the
default. The setting controls both ASN caching and rule-expiration tracking:
`MYSQL_ENABLED=1` is retained as a compatibility alias when
`ASN_CACHE_BACKEND` is unset.

The optional backend requires PyMySQL:

```bash
python3 -m pip install PyMySQL
```

The SQLite `ip_whitelist` and `ip_blacklist` tables are created in
`ASN_CACHE`; with MySQL selected, both tables are created in `MYSQL_DATABASE`.
List management commands and the DHTML interface use the configured backend.
The CLI commands can run without starting a log scan.

In MySQL mode, each live Block3 run loads active `blocked_rules` and applies
missing rules locally, so an attack detected on one node is blocked by every
node on its next run. Set the stable `BLOCK3_NODE_NAME` on each host to identify
the attacked node in the database and web view. It defaults to the system
hostname. Per-node applications are recorded in `blocked_rule_nodes`, allowing
the web interface to show synchronization status and each node to expire its
own local copy independently.

Configure it with separate connection variables:

```bash
ASN_CACHE_BACKEND=mysql \
MYSQL_HOST=127.0.0.1 \
MYSQL_PORT=3306 \
MYSQL_USER=block3 \
MYSQL_PASSWORD='secret' \
MYSQL_DATABASE=block3 \
BLOCK3_NODE_NAME='node-a' \
./block3_bot_blocker.sh
```

The script can create both tables when the configured user has `CREATE` and
normal table access. To prepare the database manually, run:

```sql
CREATE DATABASE block3
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE block3;

CREATE TABLE asn_cache (
  ip VARCHAR(45) NOT NULL,
  asn VARCHAR(64),
  company VARCHAR(255),
  country VARCHAR(16),
  cached_at DOUBLE NOT NULL,
  expires_at DOUBLE NOT NULL,
  PRIMARY KEY (ip),
  INDEX idx_asn_cache_exp (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE blocked_rules (
  subnet VARCHAR(18) NOT NULL,
  created_at DOUBLE NOT NULL,
  expires_at DOUBLE NOT NULL,
  asn VARCHAR(64),
  rule_comment VARCHAR(255),
  source_node VARCHAR(255) NOT NULL,
  last_seen_at DOUBLE NOT NULL,
  block_reason TEXT,
  trigger_urls TEXT,
  PRIMARY KEY (subnet),
  INDEX idx_blocked_rules_exp (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE blocked_rule_nodes (
  subnet VARCHAR(18) NOT NULL,
  node_name VARCHAR(255) NOT NULL,
  applied_at DOUBLE NOT NULL,
  PRIMARY KEY (subnet, node_name),
  INDEX idx_blocked_rule_nodes_node (node_name),
  INDEX idx_blocked_rule_nodes_subnet (subnet)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

For a dedicated application user:

```sql
CREATE USER 'block3'@'localhost' IDENTIFIED BY 'replace-with-a-strong-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER
  ON block3.* TO 'block3'@'localhost';
FLUSH PRIVILEGES;
```

The grant target must match the MySQL host from which the script connects
instead of `localhost` when necessary. The script uses `INSERT ... ON DUPLICATE
KEY UPDATE`, so `INSERT`, `UPDATE`, `SELECT`, `DELETE`, and `CREATE` are required
for the automatic table-creation path. `ALTER` is required for in-place schema
migration of existing installations.

MySQL mode fails explicitly at startup when PyMySQL, required settings, the
database, or table permissions are unavailable. It does not silently fall back
to SQLite. Existing `blocked_rules`, `ip_whitelist`, and `ip_blacklist` tables
are migrated in place to add node and attack-detail columns.

`WHITELIST_COUNTRIES` is optional. Leaving it unset uses the default list.
Setting it to an empty value disables country CIDR downloads and exclusions
without changing the explicit CIDRs in `WHITELIST_RANGES`:

```bash
WHITELIST_COUNTRIES= ./block3_bot_blocker.sh
```

To use a custom list:

```bash
WHITELIST_COUNTRIES="DE,NL,FR" ./block3_bot_blocker.sh
```

## Common Operations

Inspect applied rules:

```bash
sudo iptables -L BOTBLOCK -n -v --line-numbers
sudo iptables -L INPUT -n -v --line-numbers
```

Delete a rule:

```bash
sudo iptables -D BOTBLOCK <line-number>
```

Run a daily dry-run report:

```cron
0 1 * * * root /path/to/block3_bot_blocker.sh >> /var/log/block3-dryrun.log 2>&1
```

Run and apply daily:

```cron
0 2 * * * root APPLY_RULES=1 /path/to/block3_bot_blocker.sh
```

Monitor decisions:

```bash
tail -f /var/log/block3_bot_blocker.log
```

## Permissions and Dependencies

Dry-run reads logs and ASN/country caches and does not require iptables privileges.
Live mode requires root.

Runtime requirements:

- Bash 4+
- Python 3.4+
- `iptables`, `iptables-save`, `tail`, and `flock` for live mode
- Python standard library modules, including `sqlite3`
- network access to the configured ASN lookup and country-zone sources

`/var/cache/apache-ip-scanner` and the blocker log destination must be writable
by the intended runtime user.

## Operational Notes

- Start with dry-run and inspect the proposed `/24` ranges.
- Keep legitimate partner, monitoring, and trusted networks in
  `WHITELIST_RANGES`.
- ASN fields may be `UNKNOWN` when lookup is unavailable; this does not by
  itself prevent a rule.
- Chain and source values passed to `iptables` are validated or derived from
  IPv4 log matches.
- The implementation currently analyzes IPv4 addresses and `/24` blocks only.
- Firewall persistence depends on the host's firewall management; the script
  writes `/etc/iptables/rules.v4` after new rules are applied.
