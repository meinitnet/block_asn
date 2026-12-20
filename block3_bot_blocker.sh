#!/bin/bash
#
# Block3 Bot Blocker - All-in-one bot attack detector & iptables integration
# Python 3.4+ compatible, single file, production-ready
#
# Usage:
#   ./block3.sh [IP_OR_NETWORK ...]                             # Dry-run analysis
#   ./block3.sh --whitelist-ip IP                               # Persistently allow an IP
#   ./block3.sh --unwhitelist-ip IP                             # Remove an IP whitelist entry
#   ./block3.sh --blacklist-ip IP                               # Persistently block an IP
#   ./block3.sh --unblacklist-ip IP                             # Remove an IP blacklist entry
#   ./block3.sh --update-geoip                                 # Download/update local ASN MMDB
#   IPTABLES_CHAIN=CUSTOM APPLY_RULES=1 sudo -A ./block3.sh 203.0.113.0/24
#
# Environment Variables:
#   IPTABLES_CHAIN     Chain name (default: BOTBLOCK)
#   APPLY_RULES        0=dry-run, 1=apply (default: 0)
#   LOGFILE            Apache access log (default: /var/log/apache2/access.log)
#   ERRORLOG           Apache error log (default: /var/log/apache2/error_log)
#   LOG_LINES          Lines to analyze (default: 1000)
#   ASN_CACHE_BACKEND  ASN cache backend: sqlite or mysql (default: sqlite)
#   ASN_CACHE          SQLite cache path (default: /var/cache/apache-ip-scanner/asn_cache.db)
#   LOOKUP_WORKERS     Concurrent ASN and country lookup workers (default: 8)
#   GEOIP_ASN_DB       Temporary GeoLite2-ASN MMDB import path
#   GEOIP_ASN_URL      GeoLite2-ASN MMDB download URL
#   SUBNET_IP_THRESHOLD  Distinct suspicious IPs in a /24 required (default: 3)
#   IP_404_THRESHOLD   404s from one IP required for it to be suspicious (default: 10)
#   IP_403_THRESHOLD   403s from one IP within IP_403_WINDOW required (default: 10)
#   IP_403_WINDOW      Sliding window for 403 burst detection in seconds (default: 60)
#   API_PATH_THRESHOLD Repeated WordPress API enumeration/XML-RPC failures required (default: 10)
#   WHITELIST_RANGES   Comma-separated CIDRs never to block (default: 212.77.224.0/19)
#   WHITELIST_COUNTRIES Optional comma-separated country codes excluded from blocking.
#                       Unset: defaults to DE,AT,CH,NL,BE,LU,FR,IT,ES,PL,DK,SE,NO,FI,GB,IE.
#                       Empty: disables country-based CIDR exclusions.
#   DACH_EXCLUDE       Enable downloaded country CIDR exclusions (default: 1)
#   DACH_OVERRIDE_RANGES Comma-separated IPs/CIDRs that override country exclusions (default: empty)
#   DACH_CACHE         Country zone cache directory (default: /var/cache/apache-ip-scanner/countries)
#   DACH_CACHE_TTL     Country zone refresh interval in seconds (default: 2592000)
#   RULE_TTL           Rule time-to-live in seconds (default: 604800 = 7 days)
#   CLEANUP_RULES      0=no cleanup, 1=remove expired rules (default: 1)
#   BLOCKER_LOG        Output log file (default: /var/log/block3_bot_blocker.log)
#   BLOCK3_NODE_NAME   Stable node name stored with shared MySQL events (default: hostname)
#   MYSQL_ENABLED      Compatibility alias: 1 selects mysql when ASN_CACHE_BACKEND is unset
#   MYSQL_HOST         MySQL host (default: 127.0.0.1)
#   MYSQL_PORT         MySQL port (default: 3306)
#   MYSQL_USER         MySQL user (required for mysql backend)
#   MYSQL_PASSWORD     MySQL password (default: empty)
#   MYSQL_DATABASE     MySQL database (required for mysql backend)
#
# Block reason / iptables comment schema:
#   AS<asn>|<description>|Bot:<reason>[+<reason>]|IPs:<distinct-ip-count>|C:<country>
#   Manual blacklist rule comment: Block3:ManualBlacklist
#   Reasons: 403-burst | 404 | modsec(<rule-or-message>) |
#            scans(<path-category>,...) | bot
#   At most the first two reason types are recorded.
#   Example: Bot:404+scans(Env,Git)|IPs:3|AS15169|C:US|Company
#   Comments replace apostrophes and are truncated to 70 characters.
#

set -e

show_help() {
        cat <<'HELP'
Block3 Bot Blocker

Usage:
    block3.sh [IP_OR_NETWORK ...]       Analyze logs (dry-run by default)
    block3.sh --whitelist-ip IPv4       Persistently allow one source IP
    block3.sh --unwhitelist-ip IPv4     Remove one IP from the whitelist
    block3.sh --blacklist-ip IPv4       Persistently block one source IP
    block3.sh --unblacklist-ip IPv4     Remove one IP from the blacklist
    block3.sh --update-geoip            Update the local GeoLite2 ASN database
    block3.sh -h, --help                Show this help

Positional IPs and networks override downloaded country exclusions for the
matching /24. They do not add an IP to the persistent whitelist.

Environment:
    APPLY_RULES=1                       Apply firewall rules (requires root)
    IPTABLES_CHAIN=NAME                 Firewall chain (default: BOTBLOCK)
    LOGFILE=PATH                        Apache access log
    ERRORLOG=PATH                       Apache error log
    LOG_LINES=COUNT                     Lines per log; 0 reads all (default: 1000)
    ASN_CACHE_BACKEND=sqlite|mysql      Storage backend (default: sqlite)
    ASN_CACHE=PATH                      SQLite database path
    LOOKUP_WORKERS=COUNT                Concurrent network lookups (default: 8)
    GEOIP_ASN_DB=PATH                  Temporary GeoLite2-ASN MMDB path
    GEOIP_ASN_URL=URL                  ASN database download URL
    SUBNET_IP_THRESHOLD=COUNT           Suspicious IPs required per /24 (default: 3)
    IP_404_THRESHOLD=COUNT              404s required per IP (default: 10)
    IP_403_THRESHOLD=COUNT              403s required in one burst (default: 10)
    IP_403_WINDOW=SECONDS               Sliding 403 burst window (default: 60)
    API_PATH_THRESHOLD=COUNT            Repeated API abuse hits required (default: 10)
    WHITELIST_RANGES=CIDRS              CIDRs that are never blocked
    WHITELIST_COUNTRIES=CODES           Countries excluded from blocking
    DACH_EXCLUDE=0|1                    Enable downloaded country exclusions
    DACH_OVERRIDE_RANGES=IPS_OR_CIDRS   Country exclusion overrides
    RULE_TTL=SECONDS                    Firewall rule lifetime (default: 604800)
    CLEANUP_RULES=0|1                   Remove expired rules (default: 1)
    BLOCKER_LOG=PATH                    Decision log path
    BLOCK3_NODE_NAME=NAME               Node name stored in shared MySQL state

For MySQL, also set MYSQL_HOST, MYSQL_PORT, MYSQL_USER, MYSQL_PASSWORD, and
MYSQL_DATABASE. Persistent IP whitelist entries are stored in the selected
database and do not expire automatically.
HELP
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
        show_help
        exit 0
fi

export IPTABLES_CHAIN="${IPTABLES_CHAIN:-BOTBLOCK}"
export APPLY_RULES="${APPLY_RULES:-0}"
export LOGFILE="${LOGFILE:-/var/log/apache2/access.log}"
export ERRORLOG="${ERRORLOG:-/var/log/apache2/error_log}"
export LOG_LINES="${LOG_LINES:-1000}"
if [ -z "${ASN_CACHE_BACKEND+x}" ] && [ "${MYSQL_ENABLED:-0}" = "1" ]; then
    ASN_CACHE_BACKEND=mysql
fi
export ASN_CACHE_BACKEND="${ASN_CACHE_BACKEND:-sqlite}"
export ASN_CACHE="${ASN_CACHE:-/var/cache/apache-ip-scanner/asn_cache.db}"
export LOOKUP_WORKERS="${LOOKUP_WORKERS:-8}"
export GEOIP_ASN_DB="${GEOIP_ASN_DB:-$(dirname "$ASN_CACHE")/GeoLite2-ASN.mmdb}"
export GEOIP_ASN_URL="${GEOIP_ASN_URL:-https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb}"
export SUBNET_IP_THRESHOLD="${SUBNET_IP_THRESHOLD:-3}"
export IP_404_THRESHOLD="${IP_404_THRESHOLD:-10}"
export IP_403_THRESHOLD="${IP_403_THRESHOLD:-10}"
export IP_403_WINDOW="${IP_403_WINDOW:-60}"
export API_PATH_THRESHOLD="${API_PATH_THRESHOLD:-10}"
export WHITELIST_RANGES="${WHITELIST_RANGES:-212.77.224.0/19}"
export WHITELIST_COUNTRIES="${WHITELIST_COUNTRIES-DE,AT,CH,NL,BE,LU,FR,IT,ES,PL,DK,SE,NO,FI,GB,IE}"
export DACH_EXCLUDE="${DACH_EXCLUDE:-1}"
export DACH_OVERRIDE_RANGES="${DACH_OVERRIDE_RANGES:-}"
export DACH_CACHE="${DACH_CACHE:-/var/cache/apache-ip-scanner/countries}"
export DACH_CACHE_TTL="${DACH_CACHE_TTL:-2592000}"
export RULE_TTL="${RULE_TTL:-604800}"
export CLEANUP_RULES="${CLEANUP_RULES:-1}"
export BLOCKER_LOG="${BLOCKER_LOG:-/var/log/block3_bot_blocker.log}"
export BLOCK3_NODE_NAME="${BLOCK3_NODE_NAME:-$(hostname 2>/dev/null || uname -n)}"
export MYSQL_ENABLED="${MYSQL_ENABLED:-0}"
export MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
export MYSQL_PORT="${MYSQL_PORT:-3306}"
export MYSQL_USER="${MYSQL_USER:-}"
export MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
export MYSQL_DATABASE="${MYSQL_DATABASE:-}"
export DRY_RUN=$([ "$APPLY_RULES" = "1" ] && echo "0" || echo "1")

# Validate numeric thresholds
if ! [[ "$SUBNET_IP_THRESHOLD" =~ ^[1-9][0-9]*$ ]] || ! [[ "$IP_404_THRESHOLD" =~ ^[1-9][0-9]*$ ]] || ! [[ "$IP_403_THRESHOLD" =~ ^[1-9][0-9]*$ ]] || ! [[ "$IP_403_WINDOW" =~ ^[1-9][0-9]*$ ]] || ! [[ "$API_PATH_THRESHOLD" =~ ^[1-9][0-9]*$ ]] || ! [[ "$LOOKUP_WORKERS" =~ ^[1-9][0-9]*$ ]]; then
    echo "# ERROR: thresholds must be positive integers" >&2
    exit 1
fi
if [ "$ASN_CACHE_BACKEND" != "sqlite" ] && [ "$ASN_CACHE_BACKEND" != "mysql" ]; then
    echo "# ERROR: ASN_CACHE_BACKEND must be sqlite or mysql" >&2
    exit 1
fi
if [ "$ASN_CACHE_BACKEND" = "mysql" ]; then
    if ! [[ "$MYSQL_PORT" =~ ^[0-9]+$ ]] || [ "$MYSQL_PORT" -lt 1 ] || [ "$MYSQL_PORT" -gt 65535 ]; then
        echo "# ERROR: MYSQL_PORT must be an integer between 1 and 65535" >&2
        exit 1
    fi
    if [ -z "$MYSQL_USER" ] || [ -z "$MYSQL_DATABASE" ]; then
        echo "# ERROR: MYSQL_USER and MYSQL_DATABASE are required for ASN_CACHE_BACKEND=mysql" >&2
        exit 1
    fi
fi

# Validate chain name
if ! [[ "$IPTABLES_CHAIN" =~ ^[A-Za-z0-9_-]{1,28}$ ]]; then
    echo "# ERROR: Invalid chain name: $IPTABLES_CHAIN" >&2
    exit 1
fi

# Check root for live mode
if [ "$APPLY_RULES" = "1" ] && [ "$EUID" -ne 0 ]; then
    echo "# ERROR: APPLY_RULES=1 requires root (use: sudo -A $0)" >&2
    exit 1
fi

# Prevent concurrent live runs from checking and appending the same source.
if [ "$APPLY_RULES" = "1" ]; then
    if ! command -v flock >/dev/null 2>&1; then
        echo "# ERROR: APPLY_RULES=1 requires flock to prevent concurrent duplicate rules" >&2
        exit 1
    fi
    exec 9>"/run/lock/block3-${IPTABLES_CHAIN}.lock"
    if ! flock -w 60 9; then
        echo "# ERROR: Could not acquire blocker lock for chain $IPTABLES_CHAIN" >&2
        exit 1
    fi
fi

# Create local cache directory only for the SQLite backend
if [ "$ASN_CACHE_BACKEND" = "sqlite" ]; then
    mkdir -p "$(dirname "$ASN_CACHE")" 2>/dev/null || true
fi

# Setup logging
LOG_DIR="$(dirname "$BLOCKER_LOG")"
if [ -w "$LOG_DIR" ] || [ "$LOG_DIR" = "." ]; then
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    touch "$BLOCKER_LOG" 2>/dev/null || true
fi

{
    echo "# [$(date '+%Y-%m-%d %H:%M:%S')] Block3 Bot Blocker started"
    echo "# Chain: $IPTABLES_CHAIN | Mode: $([ "$APPLY_RULES" = "1" ] && echo "LIVE" || echo "DRY-RUN")"
    echo "# Thresholds: 403s=$IP_403_THRESHOLD/${IP_403_WINDOW}s, 404s=$IP_404_THRESHOLD, API paths=$API_PATH_THRESHOLD, IPs/subnet=$SUBNET_IP_THRESHOLD"
    echo "# ---"
} >> "$BLOCKER_LOG" 2>/dev/null || {
    echo "# WARNING: Cannot write to $BLOCKER_LOG, using temp location"
    export BLOCKER_LOG="/tmp/block3_bot_blocker_$USER.log"
    touch "$BLOCKER_LOG"
    {
        echo "# [$(date '+%Y-%m-%d %H:%M:%S')] Block3 Bot Blocker started (fallback log)"
        echo "# Chain: $IPTABLES_CHAIN | Mode: $([ "$APPLY_RULES" = "1" ] && echo "LIVE" || echo "DRY-RUN")"
        echo "# Thresholds: 403s=$IP_403_THRESHOLD/${IP_403_WINDOW}s, 404s=$IP_404_THRESHOLD, API paths=$API_PATH_THRESHOLD, IPs/subnet=$SUBNET_IP_THRESHOLD"
        echo "# Original log path: /var/log/block3_bot_blocker.log"
        echo "# ---"
    } >> "$BLOCKER_LOG"
}

# Embedded Python script
python3 - "$@" << 'PYTHON_SCRIPT'
from __future__ import print_function
import os, re, sys, json, time, calendar, shlex, socket, subprocess
import ipaddress
from datetime import datetime, timedelta
from collections import defaultdict
try:
    from concurrent.futures import ThreadPoolExecutor
except ImportError:
    ThreadPoolExecutor = None
try:
    from threading import Lock
except:
    from dummy_threading import Lock

# Config
IPTABLES_CHAIN = os.environ.get("IPTABLES_CHAIN", "BOTBLOCK")
APPLY_RULES = os.environ.get("APPLY_RULES", "0") == "1"
DRY_RUN = not APPLY_RULES
LOGFILE = os.environ.get("LOGFILE", "/var/log/apache2/access.log")
ERRORLOG = os.environ.get("ERRORLOG", "/var/log/apache2/error_log")
LOG_LINES = int(os.environ.get("LOG_LINES", "1000"))
ASN_CACHE = os.environ.get("ASN_CACHE", "/var/cache/apache-ip-scanner/asn_cache.db")
LOOKUP_WORKERS = int(os.environ.get("LOOKUP_WORKERS", "8"))
GEOIP_ASN_DB = os.environ.get(
    "GEOIP_ASN_DB",
    os.path.join(os.path.dirname(ASN_CACHE), "GeoLite2-ASN.mmdb")
)
GEOIP_ASN_URL = os.environ.get(
    "GEOIP_ASN_URL",
    "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb"
)
SUBNET_IP_THRESHOLD = int(os.environ.get("SUBNET_IP_THRESHOLD", "3"))
IP_404_THRESHOLD = int(os.environ.get("IP_404_THRESHOLD", "10"))
IP_403_THRESHOLD = int(os.environ.get("IP_403_THRESHOLD", "10"))
IP_403_WINDOW = int(os.environ.get("IP_403_WINDOW", "60"))
API_PATH_THRESHOLD = int(os.environ.get("API_PATH_THRESHOLD", "10"))
WHITELIST_RANGES = [
    item.strip() for item in os.environ.get("WHITELIST_RANGES", "").split(',')
    if item.strip()
]
WHITELIST_COUNTRIES = [
    item.strip().lower()
    for item in os.environ.get("WHITELIST_COUNTRIES", "").split(',')
    if re.match(r'^[A-Za-z]{2}$', item.strip())
]
DACH_EXCLUDE = os.environ.get("DACH_EXCLUDE", "1") == "1"
IP_LIST_ACTION = None
WHITELIST_IP = None
GEOIP_ASN_ACTION = len(sys.argv) == 2 and sys.argv[1] == '--update-geoip'
IP_LIST_ACTIONS = (
    '--whitelist-ip', '--unwhitelist-ip', '--blacklist-ip', '--unblacklist-ip'
)
if len(sys.argv) > 1 and sys.argv[1] in IP_LIST_ACTIONS:
    if len(sys.argv) != 3:
        print('# ERROR: {0} requires one IPv4 address'.format(sys.argv[1]), file=sys.stderr)
        sys.exit(1)
    try:
        WHITELIST_IP = str(ipaddress.ip_address(sys.argv[2]))
        if ipaddress.ip_address(WHITELIST_IP).version != 4:
            raise ValueError('IPv4 address required')
    except ValueError:
        print('# ERROR: Invalid IPv4 address: {0}'.format(sys.argv[2]), file=sys.stderr)
        sys.exit(1)
    IP_LIST_ACTION = sys.argv[1]

DACH_OVERRIDE_INPUTS = [
    item.strip()
    for item in os.environ.get("DACH_OVERRIDE_RANGES", "").split(',')
    if item.strip()
] + ([] if IP_LIST_ACTION or GEOIP_ASN_ACTION else sys.argv[1:])
DACH_OVERRIDE_RANGES = []
for override_input in DACH_OVERRIDE_INPUTS:
    try:
        override_network = ipaddress.ip_network(override_input, strict=False)
    except ValueError:
        print("# ERROR: Invalid DACH override IP/network: {0}".format(
            override_input
        ), file=sys.stderr)
        sys.exit(1)
    if override_network.version != 4:
        print("# ERROR: DACH override must be an IPv4 address or network: {0}".format(
            override_input
        ), file=sys.stderr)
        sys.exit(1)
    if override_network not in DACH_OVERRIDE_RANGES:
        DACH_OVERRIDE_RANGES.append(override_network)
DACH_CACHE = os.environ.get("DACH_CACHE", "/var/cache/apache-ip-scanner/countries")
DACH_CACHE_TTL = int(os.environ.get("DACH_CACHE_TTL", "2592000"))
RULE_TTL = int(os.environ.get("RULE_TTL", "604800"))
CLEANUP_RULES = os.environ.get("CLEANUP_RULES", "1") == "1"
BLOCKER_LOG = os.environ.get("BLOCKER_LOG", "/var/log/block3_bot_blocker.log")
MYSQL_ENABLED = os.environ.get("MYSQL_ENABLED", "0") == "1"
ASN_CACHE_BACKEND = os.environ.get("ASN_CACHE_BACKEND", "mysql" if MYSQL_ENABLED else "sqlite")
MYSQL_HOST = os.environ.get("MYSQL_HOST", "127.0.0.1")
MYSQL_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
MYSQL_USER = os.environ.get("MYSQL_USER", "")
MYSQL_PASSWORD = os.environ.get("MYSQL_PASSWORD", "")
MYSQL_DATABASE = os.environ.get("MYSQL_DATABASE", "")
NODE_NAME = os.environ.get("BLOCK3_NODE_NAME") or socket.gethostname()
if not NODE_NAME:
    print('# ERROR: Could not determine BLOCK3_NODE_NAME', file=sys.stderr)
    sys.exit(1)
NODE_NAME = NODE_NAME.strip()[:255]
if not NODE_NAME:
    print('# ERROR: BLOCK3_NODE_NAME cannot be blank', file=sys.stderr)
    sys.exit(1)

if ASN_CACHE_BACKEND == "sqlite":
    import sqlite3

def log_event(msg, level="INFO"):
    """Log event to both stdout and /var/log/block3_bot_blocker.log"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_line = "[{0}] [{1}] {2}".format(timestamp, level, msg)
    print(log_line)
    try:
        with open(BLOCKER_LOG, 'a') as f:
            f.write(log_line + '\n')
    except IOError:
        pass

def update_geoip_database():
    """Atomically download a replacement GeoLite2-ASN database."""
    try:
        import urllib.request
    except ImportError:
        print('# ERROR: Python urllib is required to update GeoIP ASN data',
              file=sys.stderr)
        return False
    directory = os.path.dirname(GEOIP_ASN_DB) or '.'
    try:
        os.makedirs(directory)
    except OSError:
        if not os.path.isdir(directory):
            print('# ERROR: Cannot create GeoIP database directory: {0}'.format(
                directory
            ), file=sys.stderr)
            return False
    temporary = GEOIP_ASN_DB + '.part-{0}'.format(os.getpid())
    try:
        request = urllib.request.Request(
            GEOIP_ASN_URL, headers={'User-Agent': 'Block3-Bot-Blocker/1.0'}
        )
        response = urllib.request.urlopen(request, timeout=60)
        try:
            with open(temporary, 'wb') as output:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        finally:
            response.close()
        if os.path.getsize(temporary) < 1024:
            raise IOError('downloaded file is unexpectedly small')
        os.replace(temporary, GEOIP_ASN_DB)
        log_event(
            "Updated GeoLite2 ASN database | Path: {0} | Bytes: {1}".format(
                GEOIP_ASN_DB, os.path.getsize(GEOIP_ASN_DB)
            )
        )
        return True
    except Exception as error:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        print('# ERROR: Could not update GeoLite2 ASN database: {0}'.format(
            error
        ), file=sys.stderr)
        return False

class MMDBASNDecoder:
    """Decode GeoLite2 ASN IPv4 networks without external Python packages."""
    METADATA_MARKER = b'\xab\xcd\xefMaxMind.com'

    def __init__(self, path):
        with open(path, 'rb') as database:
            self.data = database.read()
        marker = self.data.rfind(self.METADATA_MARKER)
        if marker < 0:
            raise ValueError('MaxMind metadata marker not found')
        self.data_base = 0
        self.metadata, unused_end = self._decode(
            marker + len(self.METADATA_MARKER)
        )
        self.node_count = int(self.metadata['node_count'])
        self.record_size = int(self.metadata['record_size'])
        if self.record_size not in (24, 28, 32):
            raise ValueError('unsupported MMDB record size')
        if self.metadata.get('database_type') != 'GeoLite2-ASN':
            raise ValueError('download is not a GeoLite2-ASN database')
        self.node_size = self.record_size * 2 // 8
        self.search_tree_size = self.node_count * self.node_size
        self.data_base = self.search_tree_size + 16

    def _value_size(self, control, offset):
        value = control & 31
        if value < 29:
            return value, offset
        if value == 29:
            return 29 + self.data[offset], offset + 1
        if value == 30:
            return 285 + int.from_bytes(self.data[offset:offset + 2], 'big'), offset + 2
        return 65821 + int.from_bytes(
            self.data[offset:offset + 3], 'big'
        ), offset + 3

    def _decode(self, offset, depth=0):
        if depth > 64:
            raise ValueError('invalid MMDB nesting')
        control = self.data[offset]
        offset += 1
        value_type = control >> 5
        if value_type == 0:
            value_type = self.data[offset] + 7
            offset += 1
        if value_type == 1:
            pointer_size = (control >> 3) & 3
            if pointer_size == 0:
                pointer = ((control & 7) << 8) | self.data[offset]
                offset += 1
            elif pointer_size == 1:
                pointer = ((control & 7) << 16) | int.from_bytes(
                    self.data[offset:offset + 2], 'big'
                )
                pointer += 2048
                offset += 2
            elif pointer_size == 2:
                pointer = ((control & 7) << 24) | int.from_bytes(
                    self.data[offset:offset + 3], 'big'
                )
                pointer += 526336
                offset += 3
            else:
                pointer = int.from_bytes(
                    self.data[offset:offset + 4], 'big'
                )
                offset += 4
            value, unused_pointer_end = self._decode(
                self.data_base + pointer, depth + 1
            )
            return value, offset
        value_size, offset = self._value_size(control, offset)
        if value_type == 14:
            return value_size != 0, offset
        if value_type in (7, 11):
            values = {} if value_type == 7 else []
            for unused_index in range(value_size):
                if value_type == 7:
                    key, offset = self._decode(offset, depth + 1)
                    value, offset = self._decode(offset, depth + 1)
                    values[key] = value
                else:
                    value, offset = self._decode(offset, depth + 1)
                    values.append(value)
            return values, offset
        raw = self.data[offset:offset + value_size]
        offset += value_size
        if value_type == 2:
            value = raw.decode('utf-8')
        elif value_type == 3:
            value = __import__('struct').unpack('>d', raw)[0]
        elif value_type == 4:
            value = raw
        elif value_type in (5, 6, 9, 10):
            value = int.from_bytes(raw, 'big')
        elif value_type == 8:
            value = int.from_bytes(raw, 'big', signed=True)
        elif value_type == 15:
            value = __import__('struct').unpack('>f', raw)[0]
        else:
            value = None
        return value, offset

    def _record(self, node, bit):
        offset = node * self.node_size
        chunk = self.data[offset:offset + self.node_size]
        if self.record_size == 24:
            left = int.from_bytes(chunk[:3], 'big')
            right = int.from_bytes(chunk[3:6], 'big')
        elif self.record_size == 28:
            left = int.from_bytes(chunk[:3], 'big') | (
                (chunk[3] & 0xf0) << 20
            )
            right = int.from_bytes(chunk[4:7], 'big') | (
                (chunk[3] & 0x0f) << 24
            )
        else:
            left = int.from_bytes(chunk[:4], 'big')
            right = int.from_bytes(chunk[4:8], 'big')
        return right if bit else left

    def ipv4_ranges(self):
        node = 0
        if self.metadata.get('ip_version') == 6:
            for byte in b'\x00' * 10 + b'\xff\xff':
                for shift in range(7, -1, -1):
                    node = self._record(node, (byte >> shift) & 1)
                    if node >= self.node_count:
                        return
        elif self.metadata.get('ip_version') != 4:
            raise ValueError('unsupported MMDB IP version')

        decoded = {}
        stack = [(node, 0, 0)]
        while stack:
            current, prefix, depth = stack.pop()
            for bit in (0, 1):
                record = self._record(current, bit)
                next_prefix = (prefix << 1) | bit
                next_depth = depth + 1
                if record == self.node_count:
                    continue
                if record < self.node_count:
                    stack.append((record, next_prefix, next_depth))
                    continue
                if record not in decoded:
                    value, unused_end = self._decode(
                        self.data_base + record - self.node_count - 16
                    )
                    decoded[record] = value
                value = decoded[record]
                asn = value.get('autonomous_system_number')
                if asn is None:
                    continue
                start = next_prefix << (32 - next_depth)
                end = start | ((1 << (32 - next_depth)) - 1)
                yield (
                    start,
                    end,
                    next_depth,
                    str(asn),
                    str(value.get(
                        'autonomous_system_organization', 'UNKNOWN'
                    ))
                )

# Threat patterns
DANGEROUS_SCANS = [
    (r'/admin[s]?/', 'Admin'), (r'/\.git/', 'Git'), (r'/\.svn/', 'SVN'),
    (r'/\.env', 'Env'), (r'/wp-config\.php', 'WPConfig'), (r'/web\.config', 'WebConfig'),
    (r'/\.aws', 'AWS'), (r'/phpmyadmin', 'PhpMyAdmin'), (r'/actuator', 'SpringBoot'),
    (r'/(db|backup)\.(sql|zip)', 'Backup'),
    (r'(?:\.\./|%2e%2e(?:%2f|/)|%252e)', 'Traversal'),
]
BOT_AGENTS = [r'curl', r'wget', r'nikto', r'sqlmap', r'nmap', r'masscan', r'python-requests',
              r'scanner', r'crawler', r'bot', r'spider', r'zap', r'nessus', r'qualys']

# AI/API providers are contextual clients, not trusted crawlers.  Their user-agent
# alone must never suppress WordPress scanning behavior.
AI_API_AGENTS = [
    r'Claude',
    r'Anthropic',
    r'OpenAI',
    r'ChatGPT',
    r'Grok',
    r'xAI',
]

# Search and service crawlers that are allowed by default.
LEGIT_BOTS = [
    r'Googlebot',           # Google search crawler
    r'AdsBot-Google',       # Google Ads crawler
    r'APIs-Google',         # Google APIs crawler
    r'FeedFetcher-Google',  # Google feed fetcher
    r'Mediapartners-Google', # Google AdSense crawler
    r'Google-Read-Aloud',   # Google reading service
    r'Google-InspectionTool', # Google Search Console crawler
    r'Storebot-Google',     # Google merchant crawler
    r'GoogleOther',         # Google research and non-product crawler
    r'bingbot',             # Bing search crawler
    r'Slurp',               # Yahoo search crawler
    r'DuckDuckGo',          # DuckDuckGo search crawler
    r'Baiduspider',         # Baidu search crawler
    r'Yandexbot',           # Yandex search crawler
    r'AppleBot',            # Apple search crawler
    r'facebookexternalhit', # Facebook link scraper
    r'Twitterbot',          # Twitter link scraper
    r'LinkedInBot',         # LinkedIn link scraper
    r'WhatsApp',            # WhatsApp link previews
    r'Slack',               # Slack link previews
    r'Discord',             # Discord link previews
    r'Telegram',            # Telegram link previews
    r'Pingdom',             # Pingdom uptime monitor
    r'UptimeRobot',         # UptimeRobot monitor
    r'Pagerduty',           # PagerDuty incident response
    r'StatusPage',          # StatusPage.io monitoring
]

# AI-training/research agents must not be trusted through a GoogleBot substring,
# a broad "bot" token, or the service crawler whitelist.
AI_BOT_AGENTS = [
    r'Google-Extended',
    r'Google-CloudVertexBot',
    r'Google-NotebookLM',
    r'Gemini-Deep-Research',
    r'GoogleAgent-Mariner',
]

# SQLite cache
cache_lock = Lock()

class RuleTracker:
    """Track iptables rules with creation timestamps for expiration management."""
    def __init__(self, db_path):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        try:
            os.makedirs(os.path.dirname(self.db_path) or '.', exist_ok=True)
            conn = sqlite3.connect(self.db_path, timeout=5)
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('''CREATE TABLE IF NOT EXISTS blocked_rules
                (subnet TEXT PRIMARY KEY, created_at REAL, expires_at REAL,
                 asn TEXT, comment TEXT)''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_exp_rules ON blocked_rules(expires_at)')
            conn.commit()
            conn.close()
        except Exception as error:
            print('# WARNING: Could not initialize rule tracker {0}: {1}'.format(
                self.db_path, error
            ), file=sys.stderr)

    def add_rule(self, subnet, asn, comment, ttl):
        """Record a new blocked subnet."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            now = time.time()
            conn.execute(
                'INSERT OR REPLACE INTO blocked_rules (subnet, created_at, expires_at, asn, comment) '
                'VALUES (?, ?, ?, ?, ?)',
                (subnet, now, now + ttl, asn, comment)
            )
            conn.commit()
            conn.close()
        except Exception as error:
            print('# WARNING: Could not track rule {0}: {1}'.format(subnet, error), file=sys.stderr)

    def get_expired_rules(self):
        """Get list of rules that have expired."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            cursor = conn.execute(
                'SELECT subnet FROM blocked_rules WHERE expires_at < ?',
                (time.time(),)
            )
            expired = [row[0] for row in cursor.fetchall()]
            conn.close()
            return expired
        except: return []

    def remove_rule(self, subnet):
        """Remove tracking for a rule."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            conn.execute('DELETE FROM blocked_rules WHERE subnet = ?', (subnet,))
            conn.commit()
            conn.close()
            return True
        except Exception as error:
            print('# WARNING: Could not remove rule tracking for {0}: {1}'.format(
                subnet, error
            ), file=sys.stderr)
            return False

    def get_rule_age(self, subnet):
        """Get age of a rule in seconds."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            cursor = conn.execute(
                'SELECT created_at FROM blocked_rules WHERE subnet = ?',
                (subnet,)
            )
            row = cursor.fetchone()
            conn.close()
            if row:
                return time.time() - row[0]
        except: pass
        return 0

class ASNCache:
    def __init__(self, db_path):
        self.db_path = db_path
        self.cache = {}
        self._init_db()
        self._load()
    def _init_db(self):
        try:
            os.makedirs(os.path.dirname(self.db_path) or '.', exist_ok=True)
            conn = sqlite3.connect(self.db_path, timeout=5)
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('''CREATE TABLE IF NOT EXISTS asn_data
                (ip TEXT PRIMARY KEY, asn TEXT, company TEXT, timestamp REAL, expires_at REAL)''')
            columns = [row[1] for row in conn.execute('PRAGMA table_info(asn_data)')]
            if 'country' not in columns:
                conn.execute('ALTER TABLE asn_data ADD COLUMN country TEXT')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_exp ON asn_data(expires_at)')
            conn.commit()
            conn.close()
        except Exception as error:
            print('# WARNING: Could not initialize ASN cache {0}: {1}'.format(
                self.db_path, error
            ), file=sys.stderr)
    def _load(self):
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            for ip, asn, company, country, ts in conn.execute('SELECT ip,asn,company,country,timestamp FROM asn_data WHERE expires_at > ?', (time.time(),)):
                self.cache[ip] = {'asn': asn, 'company': company, 'country': country, 'ts': ts}
            conn.close()
        except: pass
    def get(self, ip):
        cached = self.cache.get(ip, {})
        if not cached:
            return {}
        age = time.time() - cached.get('ts', 0)
        asn = str(cached.get('asn', 'UNKNOWN')).upper()
        company = str(cached.get('company', 'UNKNOWN')).upper()
        country = str(cached.get('country', 'UNKNOWN')).upper()
        if asn == 'UNKNOWN' or company == 'UNKNOWN':
            self.cache.pop(ip, None)
            try:
                conn = sqlite3.connect(self.db_path, timeout=5)
                conn.execute('DELETE FROM asn_data WHERE ip = ?', (ip,))
                conn.commit()
                conn.close()
            except: pass
            return {}
        ttl = 30*24*3600
        if age >= ttl:
            self.cache.pop(ip, None)
            return {}
        return cached
    def set(self, ip, asn, company, country):
        incomplete = (
            str(asn).upper() == 'UNKNOWN'
            or str(company).upper() == 'UNKNOWN'
        )
        if incomplete:
            self.cache.pop(ip, None)
            try:
                conn = sqlite3.connect(self.db_path, timeout=5)
                conn.execute('DELETE FROM asn_data WHERE ip = ?', (ip,))
                conn.commit()
                conn.close()
            except: pass
            return
        with cache_lock:
            self.cache[ip] = {'asn': asn, 'company': company, 'country': country, 'ts': time.time()}
            try:
                conn = sqlite3.connect(self.db_path, timeout=5)
                ttl = 30*24*3600
                conn.execute('INSERT OR REPLACE INTO asn_data'
                             '(ip,asn,company,timestamp,expires_at,country)'
                             'VALUES (?,?,?,?,?,?)',
                             (ip, asn, company, time.time(), time.time() + ttl, country))
                conn.commit()
                conn.close()
            except Exception as error:
                print('# WARNING: Could not cache ASN result for {0}: {1}'.format(
                    ip, error
                ), file=sys.stderr)

class MySQLBackend:
    """Shared connection support for MySQL-backed cache state."""
    def __init__(self):
        try:
            import pymysql
            self.pymysql = pymysql
        except ImportError:
            print('# ERROR: ASN_CACHE_BACKEND=mysql requires PyMySQL', file=sys.stderr)
            sys.exit(1)

    def connect(self):
        return self.pymysql.connect(
            host=MYSQL_HOST,
            port=MYSQL_PORT,
            user=MYSQL_USER,
            password=MYSQL_PASSWORD,
            database=MYSQL_DATABASE,
            charset='utf8',
            connect_timeout=5,
            autocommit=False
        )

mysql_backend = MySQLBackend() if ASN_CACHE_BACKEND == "mysql" else None

class MySQLASNCache:
    """Optional MySQL-backed ASN cache with the same interface as ASNCache."""
    def __init__(self):
        self.cache = {}
        try:
            self._init_db()
            self._load()
        except Exception as error:
            print('# ERROR: Could not initialize MySQL ASN cache: {0}'.format(error), file=sys.stderr)
            sys.exit(1)

    def _connect(self):
        return mysql_backend.connect()

    def _init_db(self):
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute('''CREATE TABLE IF NOT EXISTS asn_cache (
                ip VARCHAR(45) NOT NULL PRIMARY KEY,
                asn VARCHAR(64),
                company VARCHAR(255),
                country VARCHAR(16),
                cached_at DOUBLE NOT NULL,
                expires_at DOUBLE NOT NULL,
                INDEX idx_asn_cache_exp (expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4''')
            conn.commit()
        finally:
            conn.close()

    def _load(self):
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute(
                'SELECT ip, asn, company, country, cached_at '
                'FROM asn_cache WHERE expires_at > %s',
                (time.time(),)
            )
            for ip, asn, company, country, ts in cursor.fetchall():
                self.cache[ip] = {
                    'asn': asn, 'company': company, 'country': country, 'ts': ts
                }
        finally:
            conn.close()

    def get(self, ip):
        cached = self.cache.get(ip, {})
        if not cached:
            return {}
        asn = str(cached.get('asn', 'UNKNOWN')).upper()
        company = str(cached.get('company', 'UNKNOWN')).upper()
        country = str(cached.get('country', 'UNKNOWN')).upper()
        expired = time.time() - cached.get('ts', 0) >= 30 * 24 * 3600
        if asn == 'UNKNOWN' or company == 'UNKNOWN' or expired:
            self._delete(ip)
            return {}
        return cached

    def _delete(self, ip):
        self.cache.pop(ip, None)
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM asn_cache WHERE ip = %s', (ip,))
                conn.commit()
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not delete invalid ASN cache row {0}: {1}'.format(
                ip, error
            ), file=sys.stderr)

    def set(self, ip, asn, company, country):
        incomplete = (
            str(asn).upper() == 'UNKNOWN'
            or str(company).upper() == 'UNKNOWN'
        )
        if incomplete:
            self._delete(ip)
            return
        now = time.time()
        self.cache[ip] = {
            'asn': asn, 'company': company, 'country': country, 'ts': now
        }
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT INTO asn_cache '
                    '(ip, asn, company, country, cached_at, expires_at) '
                    'VALUES (%s, %s, %s, %s, %s, %s) '
                    'ON DUPLICATE KEY UPDATE asn=VALUES(asn), '
                    'company=VALUES(company), country=VALUES(country), '
                    'cached_at=VALUES(cached_at), expires_at=VALUES(expires_at)',
                    (ip, asn, company, country, now, now + 30 * 24 * 3600)
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not cache ASN result in MySQL for {0}: {1}'.format(
                ip, error
            ), file=sys.stderr)

class MySQLRuleTracker:
    """Shared MySQL rule registry with per-node application tracking."""
    def __init__(self):
        try:
            self._init_db()
        except Exception as error:
            print('# ERROR: Could not initialize MySQL rule tracker: {0}'.format(error), file=sys.stderr)
            sys.exit(1)

    def _connect(self):
        return mysql_backend.connect()

    def _init_db(self):
        conn = self._connect()
        try:
            cursor = conn.cursor()
            cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_rules (
                subnet VARCHAR(18) NOT NULL PRIMARY KEY,
                created_at DOUBLE NOT NULL,
                expires_at DOUBLE NOT NULL,
                asn VARCHAR(64),
                rule_comment VARCHAR(255),
                source_node VARCHAR(255) NOT NULL,
                last_seen_at DOUBLE NOT NULL,
                block_reason TEXT,
                trigger_urls TEXT,
                INDEX idx_blocked_rules_exp (expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4''')
            cursor.execute(
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'blocked_rules'"
            )
            columns = set(row[0] for row in cursor.fetchall())
            if 'source_node' not in columns:
                cursor.execute(
                    "ALTER TABLE blocked_rules "
                    "ADD COLUMN source_node VARCHAR(255) NOT NULL DEFAULT 'unknown'"
                )
            if 'last_seen_at' not in columns:
                cursor.execute(
                    'ALTER TABLE blocked_rules ADD COLUMN last_seen_at DOUBLE'
                )
                cursor.execute(
                    'UPDATE blocked_rules SET last_seen_at = created_at '
                    'WHERE last_seen_at IS NULL'
                )
                cursor.execute(
                    'ALTER TABLE blocked_rules MODIFY last_seen_at DOUBLE NOT NULL'
                )
            if 'block_reason' not in columns:
                cursor.execute('ALTER TABLE blocked_rules ADD COLUMN block_reason TEXT')
            if 'trigger_urls' not in columns:
                cursor.execute('ALTER TABLE blocked_rules ADD COLUMN trigger_urls TEXT')
            cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_rule_nodes (
                subnet VARCHAR(18) NOT NULL,
                node_name VARCHAR(255) NOT NULL,
                applied_at DOUBLE NOT NULL,
                PRIMARY KEY (subnet, node_name),
                INDEX idx_blocked_rule_nodes_node (node_name),
                INDEX idx_blocked_rule_nodes_subnet (subnet)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4''')
            conn.commit()
        finally:
            conn.close()

    def add_rule(self, subnet, asn, comment, ttl, reason='', trigger_urls=None):
        try:
            now = time.time()
            serialized_urls = json.dumps(trigger_urls or [], separators=(',', ':'))
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT INTO blocked_rules '
                    '(subnet, created_at, expires_at, asn, rule_comment, '
                    'source_node, last_seen_at, block_reason, trigger_urls) '
                    'VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) '
                    'ON DUPLICATE KEY UPDATE expires_at=VALUES(expires_at), '
                    'asn=VALUES(asn), rule_comment=VALUES(rule_comment), '
                    'source_node=VALUES(source_node), '
                    'last_seen_at=VALUES(last_seen_at), '
                    'block_reason=VALUES(block_reason), '
                    'trigger_urls=VALUES(trigger_urls)',
                    (subnet, now, now + ttl, asn, comment, NODE_NAME, now,
                     reason, serialized_urls)
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not track rule in MySQL {0}: {1}'.format(
                subnet, error
            ), file=sys.stderr)

    def mark_applied(self, subnet):
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT INTO blocked_rule_nodes '
                    '(subnet, node_name, applied_at) VALUES (%s, %s, %s) '
                    'ON DUPLICATE KEY UPDATE applied_at=VALUES(applied_at)',
                    (subnet, NODE_NAME, time.time())
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not record rule application on {0}: {1}'.format(
                NODE_NAME, error
            ), file=sys.stderr)

    def get_active_rules(self):
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT subnet, asn, rule_comment, source_node, '
                    'created_at, last_seen_at, expires_at, block_reason, '
                    'trigger_urls '
                    'FROM blocked_rules WHERE expires_at >= %s ORDER BY created_at',
                    (time.time(),)
                )
                return [dict(zip(
                    ('subnet', 'asn', 'comment', 'source_node',
                     'created_at', 'last_seen_at', 'expires_at',
                     'block_reason', 'trigger_urls'),
                    row
                )) for row in cursor.fetchall()]
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not load shared MySQL rules: {0}'.format(
                error
            ), file=sys.stderr)
            return []

    def get_expired_rules(self):
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT b.subnet FROM blocked_rules b '
                    'JOIN blocked_rule_nodes n ON n.subnet = b.subnet '
                    'WHERE b.expires_at < %s AND n.node_name = %s',
                    (time.time(), NODE_NAME)
                )
                return [row[0] for row in cursor.fetchall()]
            finally:
                conn.close()
        except Exception as error:
            print('# WARNING: Could not query expired MySQL rules: {0}'.format(
                error
            ), file=sys.stderr)
            return []

    def remove_rule(self, subnet):
        try:
            conn = self._connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'DELETE FROM blocked_rule_nodes '
                    'WHERE subnet = %s AND node_name = %s',
                    (subnet, NODE_NAME)
                )
                conn.commit()
            finally:
                conn.close()
            return True
        except Exception as error:
            print('# WARNING: Could not remove MySQL rule tracking {0}: {1}'.format(
                subnet, error
            ), file=sys.stderr)
            return False

class IPAddressStore:
    """Persist exact IPv4 allow/deny entries in the selected database."""
    def __init__(self, table_name):
        if table_name not in ('ip_whitelist', 'ip_blacklist'):
            raise ValueError('Invalid IP list table')
        self.table_name = table_name
        if ASN_CACHE_BACKEND == "mysql":
            conn = mysql_backend.connect()
            try:
                cursor = conn.cursor()
                cursor.execute('''CREATE TABLE IF NOT EXISTS {0} (
                    ip VARCHAR(45) NOT NULL PRIMARY KEY,
                    added_at DOUBLE NOT NULL,
                    added_by VARCHAR(255) NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'''.format(self.table_name))
                cursor.execute(
                    "SELECT COUNT(*) FROM information_schema.COLUMNS "
                    "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s "
                    "AND COLUMN_NAME = 'added_by'",
                    (self.table_name,)
                )
                if cursor.fetchone()[0] == 0:
                    cursor.execute(
                        "ALTER TABLE {0} ADD COLUMN added_by VARCHAR(255) "
                        "NOT NULL DEFAULT 'unknown'".format(self.table_name)
                    )
                conn.commit()
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(ASN_CACHE, timeout=5)
            try:
                conn.execute('''CREATE TABLE IF NOT EXISTS {0} (
                    ip TEXT PRIMARY KEY,
                    added_at REAL NOT NULL,
                    added_by TEXT NOT NULL DEFAULT 'unknown'
                )'''.format(self.table_name))
                columns = set(
                    row[1] for row in conn.execute(
                        'PRAGMA table_info({0})'.format(self.table_name)
                    )
                )
                if 'added_by' not in columns:
                    conn.execute(
                        "ALTER TABLE {0} ADD COLUMN added_by TEXT "
                        "NOT NULL DEFAULT 'unknown'".format(self.table_name)
                    )
                conn.commit()
            finally:
                conn.close()

    def load(self):
        if ASN_CACHE_BACKEND == "mysql":
            conn = mysql_backend.connect()
            try:
                cursor = conn.cursor()
                cursor.execute('SELECT ip FROM {0}'.format(self.table_name))
                return set(row[0] for row in cursor.fetchall())
            finally:
                conn.close()
        conn = sqlite3.connect(ASN_CACHE, timeout=5)
        try:
            return set(row[0] for row in conn.execute(
                'SELECT ip FROM {0}'.format(self.table_name)
            ))
        finally:
            conn.close()

    def add(self, ip):
        if ASN_CACHE_BACKEND == "mysql":
            conn = mysql_backend.connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'INSERT IGNORE INTO {0} (ip, added_at, added_by) '
                    'VALUES (%s, %s, %s)'.format(
                        self.table_name
                    ),
                    (ip, time.time(), NODE_NAME)
                )
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()
        conn = sqlite3.connect(ASN_CACHE, timeout=5)
        try:
            cursor = conn.execute(
                'INSERT OR IGNORE INTO {0} (ip, added_at, added_by) '
                'VALUES (?, ?, ?)'.format(
                    self.table_name
                ),
                (ip, time.time(), NODE_NAME)
            )
            conn.commit()
            return cursor.rowcount > 0
        finally:
            conn.close()

    def remove(self, ip):
        if ASN_CACHE_BACKEND == "mysql":
            conn = mysql_backend.connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'DELETE FROM {0} WHERE ip = %s'.format(self.table_name),
                    (ip,)
                )
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()
        conn = sqlite3.connect(ASN_CACHE, timeout=5)
        try:
            cursor = conn.execute(
                'DELETE FROM {0} WHERE ip = ?'.format(self.table_name), (ip,)
            )
            conn.commit()
            return cursor.rowcount > 0
        finally:
            conn.close()

class ASNRangeStore:
    """Store the complete IPv4 ASN range database in the selected backend."""
    TABLE = 'geoip_asn_ranges'

    def replace_from_mmdb(self, path):
        decoder = MMDBASNDecoder(path)
        batch = []
        count = 0
        print('# Converting GeoLite2-ASN MMDB into {0}...'.format(
            ASN_CACHE_BACKEND
        ))
        if ASN_CACHE_BACKEND == "mysql":
            self._replace_mysql(decoder.ipv4_ranges())
            return
        conn = sqlite3.connect(ASN_CACHE, timeout=30)
        try:
            conn.execute('PRAGMA synchronous=NORMAL')
            conn.execute('DROP TABLE IF EXISTS geoip_asn_ranges_new')
            conn.execute('''CREATE TABLE geoip_asn_ranges_new (
                network_start INTEGER PRIMARY KEY,
                network_end INTEGER NOT NULL,
                prefix_length INTEGER NOT NULL,
                asn TEXT NOT NULL,
                company TEXT NOT NULL
            )''')
            for row in decoder.ipv4_ranges():
                batch.append(row)
                if len(batch) >= 5000:
                    conn.executemany(
                        'INSERT INTO geoip_asn_ranges_new '
                        '(network_start,network_end,prefix_length,asn,company) '
                        'VALUES (?,?,?,?,?)',
                        batch
                    )
                    count += len(batch)
                    batch = []
            if batch:
                conn.executemany(
                    'INSERT INTO geoip_asn_ranges_new '
                    '(network_start,network_end,prefix_length,asn,company) '
                    'VALUES (?,?,?,?,?)',
                    batch
                )
                count += len(batch)
            conn.execute('DROP TABLE IF EXISTS {0}'.format(self.TABLE))
            conn.execute(
                'ALTER TABLE geoip_asn_ranges_new RENAME TO {0}'.format(
                    self.TABLE
                )
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        print('# Imported {0} IPv4 ASN ranges into SQLite'.format(count))

    def _replace_mysql(self, rows):
        new_table = self.TABLE + '_new'
        old_table = self.TABLE + '_old'
        conn = mysql_backend.connect()
        count = 0
        batch = []
        try:
            cursor = conn.cursor()
            cursor.execute('DROP TABLE IF EXISTS {0}'.format(new_table))
            cursor.execute('DROP TABLE IF EXISTS {0}'.format(old_table))
            cursor.execute('''CREATE TABLE {0} (
                network_start BIGINT UNSIGNED NOT NULL PRIMARY KEY,
                network_end BIGINT UNSIGNED NOT NULL,
                prefix_length TINYINT UNSIGNED NOT NULL,
                asn VARCHAR(64) NOT NULL,
                company VARCHAR(255) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'''.format(new_table))
            insert = (
                'INSERT INTO {0} '
                '(network_start,network_end,prefix_length,asn,company) '
                'VALUES (%s,%s,%s,%s,%s)'
            ).format(new_table)
            for row in rows:
                batch.append(row)
                if len(batch) >= 5000:
                    cursor.executemany(insert, batch)
                    count += len(batch)
                    batch = []
            if batch:
                cursor.executemany(insert, batch)
                count += len(batch)
            conn.commit()
            cursor.execute('DROP TABLE IF EXISTS {0}'.format(old_table))
            cursor.execute('SHOW TABLES LIKE %s', (self.TABLE,))
            if cursor.fetchone():
                cursor.execute(
                    'RENAME TABLE {0} TO {1}, {2} TO {3}'.format(
                        self.TABLE, old_table, new_table, self.TABLE
                    )
                )
                cursor.execute('DROP TABLE {0}'.format(old_table))
            else:
                cursor.execute(
                    'RENAME TABLE {0} TO {1}'.format(new_table, self.TABLE)
                )
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()
        print('# Imported {0} IPv4 ASN ranges into MySQL'.format(count))

    def get(self, ip):
        number = int(ipaddress.ip_address(ip))
        if ASN_CACHE_BACKEND == "mysql":
            conn = mysql_backend.connect()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT asn,company FROM {0} WHERE network_start <= %s '
                    'AND network_end >= %s ORDER BY network_start DESC '
                    'LIMIT 1'.format(self.TABLE),
                    (number, number)
                )
                row = cursor.fetchone()
            except Exception as error:
                print('# WARNING: Could not query GeoIP ASN ranges: {0}'.format(
                    error
                ), file=sys.stderr)
                row = None
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(ASN_CACHE, timeout=5)
            try:
                row = conn.execute(
                    'SELECT asn,company FROM {0} WHERE network_start <= ? '
                    'AND network_end >= ? ORDER BY network_start DESC '
                    'LIMIT 1'.format(self.TABLE),
                    (number, number)
                ).fetchone()
            except sqlite3.OperationalError:
                row = None
            finally:
                conn.close()
        if not row:
            return None
        return str(row[0]), str(row[1]), 'UNKNOWN'

geoip_range_store = ASNRangeStore()
asn_cache = MySQLASNCache() if ASN_CACHE_BACKEND == "mysql" else ASNCache(ASN_CACHE)
if GEOIP_ASN_ACTION:
    try:
        if not update_geoip_database():
            sys.exit(1)
        geoip_range_store.replace_from_mmdb(GEOIP_ASN_DB)
        sys.exit(0)
    except Exception as error:
        print('# ERROR: Could not import GeoLite2 ASN database: {0}'.format(
            error
        ), file=sys.stderr)
        sys.exit(1)
try:
    ip_whitelist_store = IPAddressStore('ip_whitelist')
    ip_blacklist_store = IPAddressStore('ip_blacklist')
    WHITELISTED_IPS = ip_whitelist_store.load()
    BLACKLISTED_IPS = ip_blacklist_store.load()
except Exception as error:
    print('# ERROR: Could not load IP whitelist: {0}'.format(error), file=sys.stderr)
    sys.exit(1)

if IP_LIST_ACTION:
    try:
        if IP_LIST_ACTION == '--whitelist-ip':
            changed = ip_whitelist_store.add(WHITELIST_IP)
            ip_blacklist_store.remove(WHITELIST_IP)
            action = 'Added' if changed else 'Already whitelisted'
        elif IP_LIST_ACTION == '--unwhitelist-ip':
            changed = ip_whitelist_store.remove(WHITELIST_IP)
            action = 'Removed' if changed else 'Was not whitelisted'
        elif IP_LIST_ACTION == '--blacklist-ip':
            changed = ip_blacklist_store.add(WHITELIST_IP)
            ip_whitelist_store.remove(WHITELIST_IP)
            action = 'Added to blacklist' if changed else 'Already blacklisted'
        else:
            changed = ip_blacklist_store.remove(WHITELIST_IP)
            action = 'Removed from blacklist' if changed else 'Was not blacklisted'
        print('# {0}: {1}'.format(action, WHITELIST_IP))
    except Exception as error:
        print('# ERROR: Could not update IP whitelist: {0}'.format(error), file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

# Country exclusions
def download_country_ranges():
    if not DACH_EXCLUDE or not WHITELIST_COUNTRIES:
        return
    try:
        os.makedirs(DACH_CACHE)
    except OSError:
        pass
    import urllib.request
    def refresh_country(country):
        filename = os.path.join(DACH_CACHE, country + ".zone")
        refresh = True
        if os.path.isfile(filename):
            if time.time() - os.path.getmtime(filename) < DACH_CACHE_TTL:
                refresh = False
        if not refresh:
            return
        url = "https://www.ipdeny.com/ipblocks/data/countries/" + country + ".zone"
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": "Apache-IP-Scanner/1.0"}
            )
            response = urllib.request.urlopen(request, timeout=15)
            content = response.read()
            response.close()
            with open(filename, "wb") as handle:
                handle.write(content)
        except Exception as error:
            print("# WARNING: Could not update " + country.upper() + " ranges: " + str(error))
    if ThreadPoolExecutor is None:
        for country in WHITELIST_COUNTRIES:
            refresh_country(country)
        return
    with ThreadPoolExecutor(max_workers=LOOKUP_WORKERS) as executor:
        list(executor.map(refresh_country, WHITELIST_COUNTRIES))

def load_country_ranges():
    ranges = []
    if not DACH_EXCLUDE or not WHITELIST_COUNTRIES:
        return ranges
    download_country_ranges()
    for country in WHITELIST_COUNTRIES:
        filename = os.path.join(DACH_CACHE, country + ".zone")
        if not os.path.isfile(filename):
            continue
        try:
            with open(filename, "rb") as handle:
                for line in handle:
                    cidr = line.strip().decode("ascii", "ignore")
                    if cidr:
                        ranges.append(cidr)
                        COUNTRY_RANGES_BY_CODE.setdefault(country.upper(), []).append(cidr)
        except IOError:
            pass
    return ranges

COUNTRY_RANGES_BY_CODE = {}
COUNTRY_RANGES = load_country_ranges()

# Iptables functions
def validate_chain(name):
    return bool(re.match(r'^[A-Za-z0-9_-]{1,28}$', name))

def chain_exists(name):
    try:
        return subprocess.call(['iptables', '-L', name, '-n'], stdout=subprocess.PIPE, stderr=subprocess.PIPE) == 0
    except: return False

def chain_linked_to_input(name):
    """Check if custom chain is already linked in INPUT chain."""
    try:
        output = subprocess.check_output(['iptables', '-L', 'INPUT', '-n'], stderr=subprocess.PIPE)
        return name.encode() in output
    except: return False

def create_chain(name):
    """
    Create a custom iptables chain and link it to INPUT chain.

    Usage:
        create_chain('BOTBLOCK')  # Creates BOTBLOCK chain and links to INPUT

    Args:
        name (str): Chain name (1-28 chars, alphanumeric, dash, underscore)

    Returns:
        bool: True if chain created/exists and is linked to INPUT, False otherwise

    Security:
        - Validates chain name before execution (prevents injection)
        - Legitimate bot traffic (Googlebot, Bingbot, etc.) is NOT blocked
        - User-Agent filtering is case-insensitive and pattern-based
        - Whitelist checked before blocking entire /24 ranges
    """
    if not validate_chain(name):
        return False

    # Create chain if it doesn't exist
    if not chain_exists(name):
        try:
            if subprocess.call(['iptables', '-N', name], stdout=subprocess.PIPE, stderr=subprocess.PIPE) != 0:
                return False
        except:
            return False

    # Link chain to INPUT if not already linked (insert at line 1 for priority)
    if not chain_linked_to_input(name):
        try:
            # Insert at position 1 to process before other INPUT rules
            if subprocess.call(['iptables', '-I', 'INPUT', '1', '-j', name],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE) != 0:
                return False
        except:
            return False

    return True

def get_drop_sources(chain):
    """Return canonical DROP sources, or None when inspection fails."""
    try:
        output = subprocess.check_output(
            ['iptables', '-S', chain], stderr=subprocess.PIPE
        ).decode('utf-8', 'replace')
        sources = set()
        for line in output.splitlines():
            try:
                tokens = shlex.split(line)
            except ValueError:
                continue
            if '-s' not in tokens or '-j' not in tokens:
                continue
            if tokens[tokens.index('-j') + 1] != 'DROP':
                continue
            try:
                sources.add(str(ipaddress.ip_network(
                    tokens[tokens.index('-s') + 1], strict=False
                )))
            except ValueError:
                continue
        return sources
    except (OSError, subprocess.CalledProcessError):
        return None

def rule_exists(chain, ip):
    """Return True when the chain already drops the given source."""
    sources = get_drop_sources(chain)
    if sources is None:
        return False
    source = str(ipaddress.ip_network(ip if '/' in ip else ip + '/32', strict=False))
    return source in sources

def add_rule(chain, ip, comment):
    try:
        source = str(ipaddress.ip_network(ip if '/' in ip else ip + '/32', strict=False))
        sources = get_drop_sources(chain)
        if sources is None or source in sources:
            return False
        comment = comment.replace("'", "`")[:70]
        return subprocess.call(['iptables', '-A', chain, '-s', source, '-m', 'comment',
                              '--comment', comment, '-j', 'DROP'], stdout=subprocess.PIPE, stderr=subprocess.PIPE) == 0
    except: return False

def save_rules():
    try:
        with open('/etc/iptables/rules.v4', 'w') as f:
            subprocess.check_call(['iptables-save'], stdout=f, stderr=subprocess.PIPE)
        return True
    except: return False

def delete_rule(chain, ip):
    """Delete the exact DROP rule for a source, including comment matches."""
    try:
        source = str(ipaddress.ip_network(ip if '/' in ip else ip + '/32', strict=False))
        output = subprocess.check_output(
            ['iptables', '-S', chain], stderr=subprocess.PIPE
        ).decode('utf-8', 'replace')
        for line in output.splitlines():
            tokens = shlex.split(line)
            if len(tokens) < 4 or tokens[0] != '-A' or '-s' not in tokens or '-j' not in tokens:
                continue
            rule_source = str(ipaddress.ip_network(
                tokens[tokens.index('-s') + 1], strict=False
            ))
            if rule_source != source or tokens[tokens.index('-j') + 1] != 'DROP':
                continue
            args = ['iptables', '-D'] + tokens[1:]
            return subprocess.call(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) == 0
        return False
    except: return False

def cleanup_duplicate_rules(chain):
    """Keep the first DROP rule for each source and delete later duplicates."""
    try:
        output = subprocess.check_output(
            ['iptables', '-S', chain], stderr=subprocess.PIPE
        ).decode('utf-8', 'replace')
    except (OSError, subprocess.CalledProcessError):
        return 0

    seen_sources = set()
    removed = 0
    for line in output.splitlines():
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if len(tokens) < 4 or tokens[0] != '-A' or '-s' not in tokens or '-j' not in tokens:
            continue
        if tokens[tokens.index('-j') + 1] != 'DROP':
            continue
        try:
            source = str(ipaddress.ip_network(
                tokens[tokens.index('-s') + 1], strict=False
            ))
        except ValueError:
            continue
        if source not in seen_sources:
            seen_sources.add(source)
            continue
        if subprocess.call(
            ['iptables', '-D'] + tokens[1:],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) == 0:
            removed += 1
            print('# Removed duplicate rule: {0}'.format(source))
        else:
            print('# WARNING: Could not remove duplicate rule: {0}'.format(
                source
            ), file=sys.stderr)
    return removed

def cleanup_expired_rules(chain, tracker, rule_ttl):
    """Remove expired rules from iptables chain."""
    expired = tracker.get_expired_rules()
    if not expired:
        return 0

    removed_count = 0
    for subnet in expired:
        sources = get_drop_sources(chain)
        if sources is None:
            print('# WARNING: Could not inspect expired rule: {0}'.format(
                subnet
            ), file=sys.stderr)
            continue
        source = str(ipaddress.ip_network(
            subnet if '/' in subnet else subnet + '/32', strict=False
        ))
        if source not in sources:
            if tracker.remove_rule(subnet):
                print('# Removed stale expiration entry: {0}'.format(subnet))
            else:
                print('# WARNING: Could not remove stale expiration entry: {0}'.format(
                    subnet
                ), file=sys.stderr)
        elif delete_rule(chain, subnet):
            if tracker.remove_rule(subnet):
                removed_count += 1
                print('# Removed expired rule: {0}'.format(subnet))
            else:
                print('# WARNING: Removed firewall rule but could not remove '
                      'expiration entry: {0}'.format(subnet), file=sys.stderr)
        else:
            print('# WARNING: Could not remove expired rule: {0}'.format(subnet), file=sys.stderr)

    return removed_count

# Detection functions
def extract_quoted_fields(line):
    """Extract quoted fields from an Apache combined-log line."""
    fields = re.findall(r'"((?:\\.|[^"\\])*)"', line)
    return fields

def extract_user_agent(line):
    """Extract the User-Agent field from an Apache combined-log line."""
    fields = extract_quoted_fields(line)
    return fields[2] if len(fields) >= 3 else ''

def extract_request_and_status(line):
    """Extract the request line and HTTP status from a combined-log line."""
    fields = extract_quoted_fields(line)
    request = fields[0] if fields else ''
    status_match = re.search(r'"\s+(\d{3})\s', line)
    status = status_match.group(1) if status_match else ''
    return request, status

def request_target(request, line):
    """Extract a request target from access or ModSecurity error logs."""
    parts = request.split()
    if len(parts) >= 2 and parts[1].startswith(('/', 'http://', 'https://')):
        return parts[1][:2048]
    match = re.search(
        r'(?:\[request\s+"|\bRequest-URI:\s*)'
        r'(?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\s+)?'
        r'([^\s"]+)',
        line,
        re.I
    )
    return match.group(1)[:2048] if match else ''

def extract_source_ip(line):
    """Extract a source IPv4 from access or Apache error-log formats."""
    leading = re.match(r'^(\d+\.\d+\.\d+\.\d+)', line)
    if leading:
        return leading.group(1)
    client = re.search(
        r'\[(?:client|remote)\s+(\d+\.\d+\.\d+\.\d+)(?::\d+)?\]',
        line,
        re.I
    )
    return client.group(1) if client else None

def parse_log_timestamp(line):
    """Parse an Apache combined-log timestamp into epoch seconds."""
    match = re.search(r'\[(\d{2}/[A-Za-z]{3}/\d{4}):'
                      r'(\d{2}:\d{2}:\d{2}) ([+-])(\d{2})(\d{2})\]', line)
    if not match:
        return None
    try:
        value = datetime.strptime(
            match.group(1) + ' ' + match.group(2),
            '%d/%b/%Y %H:%M:%S'
        )
        offset = int(match.group(4)) * 3600 + int(match.group(5)) * 60
        if match.group(3) == '+':
            offset = -offset
        return calendar.timegm(value.timetuple()) + offset
    except ValueError:
        return None

def is_modsecurity_deny(line):
    """Return whether a log line records a ModSecurity rejection."""
    return bool(
        re.search(r'mod[\s_-]*security', line, re.I)
        and re.search(
            r'access denied|request denied|(?:action|intervention).*?deny|'
            r'blocked by modsecurity|(?:^|\W)deny(?:ing)?(?:\W|$)',
            line,
            re.I
        )
    )

def modsecurity_denial_reason(line):
    """Extract a compact ModSecurity rule ID or message for rule comments."""
    rule_id = re.search(r'\[id\s+"?(\d+)"?\]', line, re.I)
    if rule_id:
        return 'id:{0}'.format(rule_id.group(1))
    message = re.search(r'\[msg\s+"([^"]+)"\]', line, re.I)
    if message:
        compact = re.sub(r'[^A-Za-z0-9_.-]+', '-', message.group(1)).strip('-')
        return compact[:16] or 'denied'
    return 'denied'

def has_burst(timestamps, threshold, window):
    """Return whether a sliding time window contains enough events."""
    ordered = sorted(timestamps)
    start = 0
    for end, current in enumerate(ordered):
        while current - ordered[start] > window:
            start += 1
        if end - start + 1 >= threshold:
            return True
    return False

def threat_evidence_text(ip, line):
    """Return a short request sample suitable for detection summaries."""
    fields = extract_quoted_fields(line)
    request = fields[0] if fields else '<unknown request>'
    status_match = re.search(r'"\s+(\d{3})\s', line)
    status = status_match.group(1) if status_match else '???'
    user_agent = extract_user_agent(line) or '<unknown user-agent>'
    return '{0} "{1}" {2} "{3}"'.format(
        ip, request[:180], status, user_agent[:180]
    )

def is_legitimate_bot(user_agent):
    """Allowlisted crawler/service patterns, excluding AI crawler products."""
    if not user_agent:
        return False
    for bot in AI_BOT_AGENTS:
        if re.search(bot, user_agent, re.I):
            return False
    for bot in LEGIT_BOTS:
        if re.search(bot, user_agent, re.I):
            return True
    return False

def whitelist_match(subnet):
    """Return ('country', code), ('cidr', None), or None."""
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return None
    for cidr in WHITELIST_RANGES:
        try:
            if network.overlaps(ipaddress.ip_network(cidr, strict=False)):
                return ('cidr', None)
        except ValueError:
            continue
    for country, cidrs in COUNTRY_RANGES_BY_CODE.items():
        for cidr in cidrs:
            try:
                if network.overlaps(ipaddress.ip_network(cidr, strict=False)):
                    return ('country', country)
            except ValueError:
                continue
    return None

def dach_override_match(subnet):
    """Return whether a supplied IP/network opts this range into country blocking."""
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False
    return any(network.overlaps(override) for override in DACH_OVERRIDE_RANGES)

WHITELISTED_COUNTRY_THREATS = {}
THREAT_EVIDENCE = defaultdict(list)
THREAT_URLS = defaultdict(list)
IP_LOG_SOURCES = defaultdict(set)

def detect_threats(logs):
    WHITELISTED_COUNTRY_THREATS.clear()
    THREAT_EVIDENCE.clear()
    THREAT_URLS.clear()
    threats = defaultdict(dict)
    for line in logs:
        source_ip = extract_source_ip(line)
        if source_ip in WHITELISTED_IPS:
            continue

        user_agent = extract_user_agent(line)
        request, status = extract_request_and_status(line)
        line_threat = False

        if source_ip:
            # 404 hammering
            if ' 404 ' in line:
                threats[source_ip].setdefault('404', 0)
                threats[source_ip]['404'] += 1
                line_threat = True
            # 403 bursts are evaluated against timestamps after all logs are read.
            if status == '403':
                timestamp = parse_log_timestamp(line)
                if timestamp is not None:
                    threats[source_ip].setdefault('403_times', []).append(timestamp)
                    threats[source_ip].setdefault('403', 0)
                    threats[source_ip]['403'] += 1
                    line_threat = True
            if is_modsecurity_deny(line):
                threats[source_ip].setdefault('modsec', 0)
                threats[source_ip]['modsec'] += 1
                threats[source_ip].setdefault('modsec_reasons', set()).add(
                    modsecurity_denial_reason(line)
                )
                line_threat = True

        # Legitimate crawlers remain eligible for severe 403/ModSecurity
        # blocking, but are excluded from ordinary scan heuristics.
        if is_legitimate_bot(user_agent):
            if line_threat and source_ip:
                url = request_target(request, line)
                if url:
                    if (
                        url not in THREAT_URLS[source_ip]
                        and len(THREAT_URLS[source_ip]) < 10
                    ):
                        THREAT_URLS[source_ip].append(url)
                if len(THREAT_EVIDENCE[source_ip]) < 3:
                    sample = threat_evidence_text(source_ip, line)
                    if sample not in THREAT_EVIDENCE[source_ip]:
                        THREAT_EVIDENCE[source_ip].append(sample)
            continue

        # Dangerous scans
        if source_ip:
            for pat, name in DANGEROUS_SCANS:
                if re.search(pat, line, re.I):
                    threats[source_ip].setdefault('scans', {})[name] = threats[source_ip].get('scans', {}).get(name, 0) + 1
                    line_threat = True

        # WordPress API endpoints are legitimate for normal application traffic.
        # Record only repeated enumeration or repeated failed XML-RPC attempts.
        if source_ip:
            ip = source_ip
            enumeration = (
                re.search(r'/wp-json/wp/v2/users(?:[/?]|$)', request, re.I)
                or re.search(r'(?:rest_route=|/rest_route/)[^ ]*?/wp/v2/users', request, re.I)
                or re.search(r'[?&](?:author|rest_route)=', request, re.I)
            )
            xmlrpc_failure = (
                re.search(r'/xmlrpc\.php', request, re.I)
                and re.search(r'^(POST|GET)\b', request, re.I)
                and status in ('400', '401', '403', '404', '405', '429')
            )
            if enumeration or xmlrpc_failure:
                category = 'WPEnumeration' if enumeration else 'XMLRPCFailures'
                threats[ip].setdefault('api_hits', {}).setdefault(category, 0)
                threats[ip]['api_hits'][category] += 1
                if threats[ip]['api_hits'][category] >= API_PATH_THRESHOLD:
                    threats[ip].setdefault('scans', {})[category] = threats[ip]['api_hits'][category]
                    line_threat = True
        # Provider API clients are not suspicious solely because their UA says "bot".
        api_client = any(re.search(pat, user_agent, re.I) for pat in AI_API_AGENTS)
        agent_patterns = AI_BOT_AGENTS if api_client else BOT_AGENTS + AI_BOT_AGENTS
        for pat in agent_patterns:
            if source_ip and re.search(pat, user_agent, re.I):
                threats[source_ip].setdefault('bot', 0)
                threats[source_ip]['bot'] += 1
                line_threat = True

        if line_threat and source_ip:
            ip = source_ip
            url = request_target(request, line)
            if url:
                if url not in THREAT_URLS[ip] and len(THREAT_URLS[ip]) < 10:
                    THREAT_URLS[ip].append(url)
            if len(THREAT_EVIDENCE[ip]) < 3:
                sample = threat_evidence_text(ip, line)
                if sample not in THREAT_EVIDENCE[ip]:
                    THREAT_EVIDENCE[ip].append(sample)

    direct = {}
    # A /24 block is based on several distinct suspicious IPs, not one 404.
    suspicious = {
        ip: data for ip, data in threats.items()
        if (
            data.get('404', 0) >= IP_404_THRESHOLD
            or data.get('scans')
            or data.get('bot', 0) > 0
        ) and (
            not IP_LOG_SOURCES
            or (
                LOGFILE != ERRORLOG
                and os.path.isfile(LOGFILE)
                and os.path.isfile(ERRORLOG)
                and LOGFILE in IP_LOG_SOURCES.get(ip, set())
                and ERRORLOG in IP_LOG_SOURCES.get(ip, set())
            )
        )
    }
    for ip, data in threats.items():
        direct_403 = has_burst(
            data.get('403_times', []), IP_403_THRESHOLD, IP_403_WINDOW
        )
        if direct_403 or data.get('modsec', 0) > 0:
            direct[ip] = data
    subnets = defaultdict(list)
    for ip, data in suspicious.items():
        subnet = '.'.join(ip.split('.')[:3]) + '.0/24'
        subnets[subnet].append((ip, data))
    blockable = {}
    for ip, data in direct.items():
        source = ip + '/32'
        match = whitelist_match(source)
        if match and match[0] == 'country':
            if dach_override_match(source):
                blockable[source] = [(ip, data)]
            else:
                WHITELISTED_COUNTRY_THREATS[source] = {
                    'country': match[1],
                    'ips': [(ip, data)]
                }
        elif not match:
            blockable[source] = [(ip, data)]
    for subnet, ips in subnets.items():
        if len(ips) < SUBNET_IP_THRESHOLD:
            continue
        match = whitelist_match(subnet)
        if match and match[0] == 'country':
            if dach_override_match(subnet):
                blockable[subnet] = ips
            else:
                WHITELISTED_COUNTRY_THREATS[subnet] = {
                    'country': match[1],
                    'ips': ips
                }
        elif not match:
            blockable[subnet] = ips
    return blockable

def print_threat_evidence(ips, limit=3):
    """Print a few request samples from the suspicious addresses."""
    samples = []
    for ip, unused_data in ips:
        for sample in THREAT_EVIDENCE.get(ip, []):
            if sample not in samples:
                samples.append(sample)
            if len(samples) >= limit:
                break
        if len(samples) >= limit:
            break
    for sample in samples:
        print('# Evidence: {0}'.format(sample))

def threat_reason(ips):
    """Build a stable block reason from aggregated IP observations."""
    types = set()
    scan_types = set()
    for unused_ip, data in ips:
        if data.get('404', 0) >= IP_404_THRESHOLD:
            types.add('404')
        if has_burst(
            data.get('403_times', []), IP_403_THRESHOLD, IP_403_WINDOW
        ):
            types.add('403-burst')
        if data.get('modsec', 0) > 0:
            reasons = sorted(data.get('modsec_reasons', ()))
            types.add('modsec({0})'.format(reasons[0] if reasons else 'denied'))
        if data.get('bot', 0) > 0:
            types.add('bot')
        if data.get('scans'):
            types.add('scans')
        scan_types.update(data.get('scans', {}).keys())
    reasons = []
    for threat_type in sorted(types):
        if threat_type == 'scans' and scan_types:
            reasons.append('scans({0})'.format(','.join(sorted(scan_types))))
        else:
            reasons.append(threat_type)
    return '+'.join(reasons[:2])

def detailed_threat_reason(ips):
    """Build a database-friendly explanation with detection counts."""
    counts = defaultdict(int)
    scan_counts = defaultdict(int)
    for unused_ip, data in ips:
        counts['404'] += data.get('404', 0)
        counts['403'] += data.get('403', 0)
        counts['modsec'] += data.get('modsec', 0)
        counts['bot'] += data.get('bot', 0)
        for scan_type, scan_count in data.get('scans', {}).items():
            scan_counts[scan_type] += scan_count
    summary = [
        '{0} detected across {1} suspicious IP(s)'.format(
            threat_reason(ips) or 'suspicious activity', len(ips)
        )
    ]
    labels = (
        ('404', '404 responses'),
        ('403', '403 responses'),
        ('modsec', 'ModSecurity denials'),
        ('bot', 'suspicious bot requests'),
    )
    summary.extend(
        '{0}={1}'.format(label, counts[key])
        for key, label in labels if counts[key]
    )
    if scan_counts:
        summary.append('scan categories={0}'.format(
            ', '.join(
                '{0} ({1})'.format(name, count)
                for name, count in sorted(scan_counts.items())
            )
        ))
    return '; '.join(summary)

def threat_trigger_urls(ips, limit=20):
    """Collect unique request targets that contributed to a block."""
    urls = []
    for ip, unused_data in ips:
        for url in THREAT_URLS.get(ip, []):
            if url not in urls:
                urls.append(url)
            if len(urls) >= limit:
                return urls
    return urls

def build_rule_comment(threat_name, ip_count, asn, country, description):
    reason = re.sub(
        r'[^A-Za-z0-9_()+:.,=-]+', '-', threat_name or 'unknown'
    ).strip('-')[:20]
    asn_name = re.sub(r'\s+', ' ', description or 'UNKNOWN').strip()
    asn_name = asn_name.replace("'", "`")
    prefix = 'AS{0}|'.format(asn)
    suffix = '|Bot:{0}|IPs:{1}|C:{2}'.format(reason, ip_count, country)
    name_length = 70 - len(prefix) - len(suffix) - 1
    return '{0}{1}|{2}'.format(
        prefix, asn_name[:max(1, name_length)], suffix.lstrip('|')
    )[:70]

# Read logs
def read_logs():
    logs = []
    line_sources = defaultdict(set)
    duplicate_count = 0
    IP_LOG_SOURCES.clear()
    for path in [LOGFILE, ERRORLOG]:
        if not os.path.isfile(path): continue
        try:
            if LOG_LINES > 0:
                p = subprocess.Popen(['tail', '-n', str(LOG_LINES), path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                lines = [l.decode('utf-8', 'replace') for l in p.stdout]
                p.wait()
            else:
                with open(path) as f:
                    lines = f.readlines()
            for line in lines:
                normalized = line.rstrip('\r\n')
                for ip_match in re.finditer(r'(?<![\d.])(\d+\.\d+\.\d+\.\d+)(?![\d.])', normalized):
                    IP_LOG_SOURCES[ip_match.group(1)].add(path)
                if any(source != path for source in line_sources[normalized]):
                    duplicate_count += 1
                    continue
                line_sources[normalized].add(path)
                logs.append(line)
        except:
            pass
    return logs, duplicate_count

# ASN lookup
ASN_LOOKUP_RESULTS = {}

def get_local_asn(ip):
    """Resolve ASN data from imported SQLite/MySQL MMDB ranges."""
    return geoip_range_store.get(ip)

def lookup_asn(ip):
    cached = asn_cache.get(ip)
    if cached:
        return (
            cached.get('asn', 'UNKNOWN'),
            cached.get('company', 'UNKNOWN'),
            cached.get('country', 'UNKNOWN')
        )

    local = get_local_asn(ip)
    if local:
        asn_cache.set(ip, local[0], local[1], local[2])
        return local

    asn = None
    company = None
    country = None
    body = ''
    curl_error = ''

    # geoip.omc.net requires a curl-style User-Agent to return its ASN text.
    try:
        import urllib.parse
        url = 'https://geoip.omc.net/?' + urllib.parse.quote(ip)
        process = subprocess.Popen(
            ['curl', '-4', '-L', '-fsS',
             '--retry', '3', '--retry-delay', '1',
             '--connect-timeout', '5', '--max-time', '20',
             '-H', 'Accept: text/plain, text/html, */*',
             '-A', 'curl/8.0',
             url],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()
        curl_error = stderr.decode('utf-8', 'replace').strip()
        if process.returncode == 0:
            body = stdout.decode('utf-8', 'replace').strip()
    except Exception as error:
        curl_error = str(error)

    if body:
        asn_match = re.search(r'(?im)^ASN\s*:\s*(\d{1,10})\s*$', body)
        description_match = re.search(r'(?im)^Description\s*:\s*(.+?)\s*$', body)
        country_match = re.search(r'(?im)^Country\s*:\s*([A-Za-z]{2})\s*$', body)

        if asn_match:
            asn = asn_match.group(1)
        if description_match:
            company = re.sub(r'\s+', ' ', description_match.group(1)).strip()
        if country_match:
            country = country_match.group(1).upper()

        # Fallback for plain text where labels contain extra punctuation.
        if not asn:
            asn_match = re.search(r'(?i)\bAS(?:N)?\s*[:=]\s*(?:AS\s*)?(\d{1,10})\b', body)
            if asn_match:
                asn = asn_match.group(1)

    if body and curl_error:
        # Curl can return stderr warnings even with a successful response.
        curl_error = ''

    if not body:
        print('# WARNING: geoip.omc.net lookup returned no response for {0}: {1}'.format(
            ip, curl_error or 'empty response'
        ), file=sys.stderr)

    # Team Cymru DNS TXT is a fallback only; OMC remains authoritative.
    if not asn:
        try:
            reversed_ip = '.'.join(reversed(ip.split('.')))
            process = subprocess.Popen(
                ['dig', '+time=3', '+tries=1', '+short', 'TXT',
                 reversed_ip + '.origin.asn.cymru.com'],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate()
            if process.returncode == 0 and stdout:
                answer = stdout.decode('utf-8', 'replace').strip()
                chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', answer)
                answer = ''.join(chunks) if chunks else answer.strip('"')
                fields = [field.strip() for field in answer.split('|')]
                if len(fields) >= 3:
                    asn = fields[0] if fields[0].isdigit() else None
                    if fields[2]:
                        country = fields[2].upper()
                    if asn and not company:
                        name_process = subprocess.Popen(
                            ['dig', '+time=3', '+tries=1', '+short', 'TXT',
                             'AS' + asn + '.asn.cymru.com'],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE
                        )
                        name_stdout, name_stderr = name_process.communicate()
                        if name_process.returncode == 0 and name_stdout:
                            name_answer = name_stdout.decode('utf-8', 'replace').strip()
                            name_chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', name_answer)
                            name_answer = ''.join(name_chunks) if name_chunks else name_answer.strip('"')
                            name_fields = [field.strip() for field in name_answer.split('|')]
                            if len(name_fields) >= 5:
                                company = name_fields[4]
        except Exception:
            pass

    if not asn:
        asn = 'UNKNOWN'
        company = company or 'UNKNOWN'
        country = country or 'UNKNOWN'
    else:
        company = company or 'UNKNOWN'
        country = country or 'UNKNOWN'

    asn_cache.set(ip, asn, company, country)
    return asn, company, country

def get_asn(ip):
    """Memoize ASN results for the duration of one run."""
    if ip in ASN_LOOKUP_RESULTS:
        return ASN_LOOKUP_RESULTS[ip]
    result = lookup_asn(ip)
    ASN_LOOKUP_RESULTS[ip] = result
    return result

def prefetch_asn(threats):
    """Resolve representative threat IPs concurrently before applying rules."""
    ips = sorted(set(
        data[0][0] for data in threats.values() if data
    ))
    if not ips:
        return
    if ThreadPoolExecutor is None:
        for ip in ips:
            get_asn(ip)
        return
    with ThreadPoolExecutor(max_workers=min(LOOKUP_WORKERS, len(ips))) as executor:
        list(executor.map(get_asn, ips))

def filter_asn_whitelisted_countries(threats):
    """Exclude candidate /24s whose representative IP belongs to a whitelisted country."""
    if not DACH_EXCLUDE or not WHITELIST_COUNTRIES:
        return
    for subnet in list(threats.keys()):
        if dach_override_match(subnet):
            continue
        representative_ip = threats[subnet][0][0]
        unused_asn, unused_company, country = get_asn(representative_ip)
        country_code = str(country).lower()
        if country_code in WHITELIST_COUNTRIES:
            WHITELISTED_COUNTRY_THREATS[subnet] = {
                'country': country_code.upper(),
                'ips': threats.pop(subnet)
            }

# Main
print('# ' + '='*68)
print('# Bot Attack Detector & Blocker')
print('# Mode:', 'APPLY RULES' if not DRY_RUN else 'DRY RUN')
print('# Chain:', IPTABLES_CHAIN)
print('# ' + '='*68)
print()
log_event(
    "Block3 Bot Blocker started | Node: {0} | Mode: {1} | Chain: {2}".format(
        NODE_NAME, 'LIVE' if not DRY_RUN else 'DRY-RUN', IPTABLES_CHAIN
    )
)

if not validate_chain(IPTABLES_CHAIN):
    log_event("ERROR: Invalid chain name", "ERROR")
    print('# ERROR: Invalid chain name', file=sys.stderr); sys.exit(1)

if not DRY_RUN and not create_chain(IPTABLES_CHAIN):
    log_event("ERROR: Cannot create chain", "ERROR")
    print('# ERROR: Cannot create chain', file=sys.stderr); sys.exit(1)

if ASN_CACHE_BACKEND == "mysql":
    rule_tracker = MySQLRuleTracker()
else:
    rule_tracker = RuleTracker(ASN_CACHE.replace('.db', '_rules.db'))

# Cleanup expired rules if enabled
expired_removed = 0
duplicates_removed = 0
if not DRY_RUN:
    duplicates_removed = cleanup_duplicate_rules(IPTABLES_CHAIN)
    if duplicates_removed:
        log_event("Removed {0} duplicate rules".format(duplicates_removed))
if not DRY_RUN and CLEANUP_RULES:
    expired_removed = cleanup_expired_rules(IPTABLES_CHAIN, rule_tracker, RULE_TTL)
    if expired_removed > 0:
        log_event("Cleaned up {0} expired rules".format(expired_removed))
        print('# Cleaned up {0} expired rules'.format(expired_removed))
        print()

shared_rules = (
    rule_tracker.get_active_rules()
    if ASN_CACHE_BACKEND == "mysql" else []
)
shared_synced = 0
if not DRY_RUN and shared_rules:
    for shared_rule in shared_rules:
        subnet = shared_rule['subnet']
        if rule_exists(IPTABLES_CHAIN, subnet):
            rule_tracker.mark_applied(subnet)
            continue
        if add_rule(
            IPTABLES_CHAIN,
            subnet,
            shared_rule['comment'] or 'Block3:SharedMySQL'
        ):
            rule_tracker.mark_applied(subnet)
            shared_synced += 1
            log_event(
                "BLOCKED {0} | Source node: {1} | Source: shared MySQL".format(
                    subnet, shared_rule['source_node']
                ),
                "BLOCKED"
            )
            print('# Applied shared rule: {0} (detected by {1})'.format(
                subnet, shared_rule['source_node']
            ))
        else:
            log_event(
                "ERROR: Could not apply shared rule {0} from {1}".format(
                    subnet, shared_rule['source_node']
                ),
                "ERROR"
            )
    if shared_synced and save_rules():
        print('# Shared rules saved to /etc/iptables/rules.v4')

logs, duplicate_log_lines = read_logs()
print('# Loaded {0} log lines'.format(len(logs)))
if LOG_LINES > 0:
    log_event(
        "Loaded {0} total log lines (up to {1} per file from {2} and {3})".format(
            len(logs), LOG_LINES, LOGFILE, ERRORLOG
        )
    )
else:
    log_event("Loaded {0} total log lines from {1} and {2}".format(
        len(logs), LOGFILE, ERRORLOG
    ))
if duplicate_log_lines:
    log_event("Ignored {0} duplicate log lines shared by access/error inputs".format(
        duplicate_log_lines
    ))
    print('# Ignored {0} duplicate log lines shared by access/error inputs'.format(
        duplicate_log_lines
    ))

threats = detect_threats(logs)
prefetch_asn(threats)
filter_asn_whitelisted_countries(threats)
direct_threat_count = sum(
    1 for source in threats if source.endswith('/32')
)
subnet_threat_count = len(threats) - direct_threat_count
print('# Found {0} threat sources ({1} /24 ranges, {2} exact IPs)'.format(
    len(threats), subnet_threat_count, direct_threat_count
))
log_event("Found {0} threat sources | /24 ranges: {1} | Exact IPs: {2} | "
          "Subnet threshold: {3}+ IPs | TTL: {4} days".format(
    len(threats), subnet_threat_count, direct_threat_count,
    SUBNET_IP_THRESHOLD, int(RULE_TTL) // 86400
))

print('# Required distinct suspicious IPs per /24: {0}'.format(SUBNET_IP_THRESHOLD))
print('# Required 403 responses for exact-IP blocking: {0} within {1} seconds'.format(
    IP_403_THRESHOLD, IP_403_WINDOW
))
print('# ModSecurity deny blocking: exact /32 per offending IP')
print('# Required repeated API enumeration/XML-RPC failures per IP: {0}'.format(API_PATH_THRESHOLD))
print('# Whitelist: {0}'.format(', '.join(WHITELIST_RANGES) or 'none'))
print('# Country CIDR exclusions: {0} ({1} loaded CIDRs; {2})'.format(
    'enabled' if DACH_EXCLUDE and WHITELIST_COUNTRIES else 'disabled',
    len(COUNTRY_RANGES),
    ', '.join(country.upper() for country in WHITELIST_COUNTRIES) or 'none'
))
print('# Country exclusion overrides: {0}'.format(
    ', '.join(str(network) for network in DACH_OVERRIDE_RANGES) or 'none'
))
print('# Legitimate bots protected: {0} patterns (Googlebot, Bingbot, etc)'.format(len(LEGIT_BOTS)))
print('# ASN cache backend: {0}'.format(ASN_CACHE_BACKEND))
print('# Rule TTL: {0} days ({1} seconds)'.format(int(RULE_TTL) // 86400, RULE_TTL))
print()

if WHITELISTED_COUNTRY_THREATS:
    ignored_ips = sum(
        len(data['ips']) for data in WHITELISTED_COUNTRY_THREATS.values()
    )
    log_event(
        "Observed {0} qualifying threat /24 ranges ({1} suspicious IPs) "
        "in whitelisted countries; no firewall rules added".format(
            len(WHITELISTED_COUNTRY_THREATS), ignored_ips
        )
    )
    print('# WHITELISTED COUNTRY ATTACKS (informational only)')
    for subnet in sorted(WHITELISTED_COUNTRY_THREATS):
        data = WHITELISTED_COUNTRY_THREATS[subnet]
        reason = threat_reason(data['ips'])
        print('# Observed: {0} ({1}, {2}, {3} suspicious IPs; not blocked)'.format(
            subnet, data['country'], reason, len(data['ips'])
        ))
        print_threat_evidence(data['ips'])
        log_event(
            "WHITELISTED_COUNTRY {0} | Country: {1} | Threat: {2} | "
            "IPs: {3} | Action: none".format(
                subnet, data['country'], reason, len(data['ips'])
            )
        )
    print()

if not threats and not BLACKLISTED_IPS:
    message = "No blockable threats detected"
    if shared_synced:
        message = "Applied {0} shared MySQL rule(s)".format(shared_synced)
    if WHITELISTED_COUNTRY_THREATS:
        message += " (whitelisted-country attacks reported above)"
    log_event(message, "INFO")
    print('# ' + message)
    sys.exit(0)

print('# ' + '='*68)
print('# IPTABLES RULES')
print('# ' + '='*68)
print()

rules = 0
rules_skipped = 0
asn_count = defaultdict(int)

if BLACKLISTED_IPS:
    print('# MANUAL BLACKLIST RULES')
    for blacklist_ip in sorted(BLACKLISTED_IPS):
        try:
            address = str(ipaddress.ip_address(blacklist_ip))
        except ValueError:
            print('# WARNING: Ignoring invalid blacklist IP: {0}'.format(
                blacklist_ip
            ), file=sys.stderr)
            continue
        source = address + '/32'
        comment = 'Block3:ManualBlacklist'
        if DRY_RUN:
            log_event("WOULD_ADD {0} | Source: manual blacklist".format(
                source
            ), "DRY-RUN")
            print('# Would add blacklist IP: {0}'.format(source))
            print('# sudo iptables -A {0} -s {1} -m comment --comment \'{2}\' -j DROP'.format(
                IPTABLES_CHAIN, source, comment
            ))
        elif rule_exists(IPTABLES_CHAIN, source):
            if ASN_CACHE_BACKEND == "mysql":
                rule_tracker.add_rule(
                    source, 'MANUAL', comment, int(RULE_TTL),
                    'Persistent manual blacklist entry', []
                )
                rule_tracker.mark_applied(source)
            else:
                rule_tracker.add_rule(source, 'MANUAL', comment, int(RULE_TTL))
            log_event("EXISTS {0} | Manual blacklist rule already present".format(
                source
            ), "INFO")
            print('# Rule already exists: {0} (manual blacklist)'.format(source))
            rules_skipped += 1
        elif add_rule(IPTABLES_CHAIN, source, comment):
            if ASN_CACHE_BACKEND == "mysql":
                rule_tracker.add_rule(
                    source, 'MANUAL', comment, int(RULE_TTL),
                    'Persistent manual blacklist entry', []
                )
                rule_tracker.mark_applied(source)
            else:
                rule_tracker.add_rule(source, 'MANUAL', comment, int(RULE_TTL))
            log_event("BLOCKED {0} | Source: manual blacklist".format(
                source
            ), "BLOCKED")
            print('# Added blacklist IP: {0}'.format(source))
            rules += 1
    print()

for subnet in sorted(threats.keys())[:100]:
    ips = threats[subnet]
    ip_count = len(ips)
    threat_name = threat_reason(ips)
    block_reason = detailed_threat_reason(ips)
    trigger_urls = threat_trigger_urls(ips)
    ip = ips[0][0]
    asn, description, country = get_asn(ip)
    comment = build_rule_comment(
        threat_name, ip_count, asn, country, description
    )

    if DRY_RUN:
        log_event("WOULD_ADD {0} | Threat: {1} | IPs: {2} | ASN: {3} | Country: {4}".format(
            subnet, threat_name, ip_count, asn, country
        ), "DRY-RUN")
        print('# Would add source: {0} ({1}, {2} suspicious IPs)'.format(
            subnet, threat_name, ip_count
        ))
        print_threat_evidence(ips)
        print('# sudo iptables -A {0} -s {1} -m comment --comment \'{2}\' -j DROP'.format(IPTABLES_CHAIN, subnet, comment[:70]))
        print()
    else:
        if rule_exists(IPTABLES_CHAIN, subnet):
            if ASN_CACHE_BACKEND == "mysql":
                rule_tracker.add_rule(
                    subnet, asn, comment[:70], int(RULE_TTL),
                    block_reason, trigger_urls
                )
                rule_tracker.mark_applied(subnet)
            else:
                rule_tracker.add_rule(subnet, asn, comment[:70], int(RULE_TTL))
            log_event("EXISTS {0} | Rule already present; skipped duplicate".format(
                subnet
            ), "INFO")
            print('# Rule already exists: {0} (skipped)'.format(subnet))
            rules_skipped += 1
            asn_count[asn] += ip_count
            continue
        if add_rule(IPTABLES_CHAIN, subnet, comment):
            if ASN_CACHE_BACKEND == "mysql":
                rule_tracker.add_rule(
                    subnet, asn, comment[:70], int(RULE_TTL),
                    block_reason, trigger_urls
                )
                rule_tracker.mark_applied(subnet)
            else:
                rule_tracker.add_rule(subnet, asn, comment[:70], int(RULE_TTL))
            log_event("BLOCKED {0} | Threat: {1} | IPs: {2} | ASN: {3} | Country: {4}".format(
                subnet, threat_name, ip_count, asn, country
            ), "BLOCKED")
            rules += 1

    asn_count[asn] += ip_count

print('# ' + '='*68)
print('# ASN-LEVEL THREATS')
print('# ' + '='*68)
print()
for asn, count in sorted(asn_count.items(), key=lambda x: x[1], reverse=True)[:5]:
    print('# ASN {0}: {1} malicious IPs'.format(asn, count))
print()

print('# ' + '='*68)
print('# SUMMARY')
print('# ' + '='*68)
print('# Total threat sources: {0} ({1} /24, {2} exact IP)'.format(
    len(threats), subnet_threat_count, direct_threat_count
))
print('# Manual blacklist entries: {0}'.format(len(BLACKLISTED_IPS)))
print('# Rules applied: {0}'.format(
    rules if not DRY_RUN else len(threats) + len(BLACKLISTED_IPS)
))
print('# Duplicate rules skipped: {0}'.format(rules_skipped))
print('# Existing duplicate rules removed: {0}'.format(duplicates_removed))
print('# Expired rules removed: {0}'.format(expired_removed if not DRY_RUN else 0))
print('# Mode: {0}'.format('LIVE' if not DRY_RUN else 'DRY RUN'))
print()

log_event("Summary | Total ranges: {0} | Manual blacklist: {1} | Rules applied: {2} | Expired removed: {3}".format(
    len(threats), len(BLACKLISTED_IPS), rules if not DRY_RUN else 0,
    expired_removed if not DRY_RUN else 0
))
log_event("Duplicate rules skipped: {0}".format(
    rules_skipped
))

if not DRY_RUN and (
    rules > 0 or shared_synced > 0 or expired_removed > 0 or duplicates_removed > 0
):
    if save_rules(): print('# Rules saved to /etc/iptables/rules.v4')
    print('# Chain {0} linked to INPUT (line 1) for packet processing priority'.format(IPTABLES_CHAIN))
    print('# To view: sudo iptables -L {0} -n -v'.format(IPTABLES_CHAIN))
    print('# To view INPUT chain: sudo iptables -L INPUT -n -v --line-numbers')
    if CLEANUP_RULES == '1':
        print('# Automatic cleanup enabled: rules expire after {0} days'.format(int(RULE_TTL) // 86400))
elif DRY_RUN:
    print('# To apply: APPLY_RULES=1 sudo -A {0}'.format(sys.argv[0]))
    print('# This will create chain {0} and link it to INPUT (position 1)'.format(IPTABLES_CHAIN))
    print('# Rules will automatically expire after {0} days (configurable via RULE_TTL)'.format(int(RULE_TTL) // 86400))
print()
print('# Done')
PYTHON_SCRIPT

exit $?
