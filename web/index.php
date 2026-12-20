<?php

declare(strict_types=1);

const TABLES = [
    'whitelist' => 'ip_whitelist',
    'blacklist' => 'ip_blacklist',
];

function env(string $name, string $default = ''): string
{
    $value = getenv($name);
    return $value === false ? $default : $value;
}

function json_response(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
}

function require_auth(): void
{
    $username = env('BLOCK3_WEB_USERNAME', 'block3');
    $password = env('BLOCK3_WEB_PASSWORD');
    if ($password === '') {
        http_response_code(503);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'BLOCK3_WEB_PASSWORD must be configured before using this page.';
        exit;
    }

    $providedUser = $_SERVER['PHP_AUTH_USER'] ?? '';
    $providedPassword = $_SERVER['PHP_AUTH_PW'] ?? '';
    if (!hash_equals($username, $providedUser) || !hash_equals($password, $providedPassword)) {
        header('WWW-Authenticate: Basic realm="Block3 IP Manager", charset="UTF-8"');
        http_response_code(401);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Authentication required.';
        exit;
    }
}

function database(): mysqli
{
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    $connection = new mysqli(
        env('MYSQL_HOST', '127.0.0.1'),
        env('MYSQL_USER'),
        env('MYSQL_PASSWORD'),
        env('MYSQL_DATABASE'),
        (int) env('MYSQL_PORT', '3306')
    );
    $connection->set_charset('utf8mb4');
    return $connection;
}

function node_name(): string
{
    $node = trim(env('BLOCK3_NODE_NAME', (string) gethostname()));
    return substr($node, 0, 255);
}

function valid_list(string $list): bool
{
    return isset(TABLES[$list]);
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function load_entries(mysqli $connection, string $list): array
{
    $table = TABLES[$list];
    $result = $connection->query(
        "SELECT ip, added_at, added_by FROM {$table} ORDER BY added_at DESC, ip"
    );
    $entries = [];
    while ($row = $result->fetch_assoc()) {
        $entries[] = [
            'ip' => $row['ip'],
            'added_at' => (float) $row['added_at'],
            'added_by' => $row['added_by'],
        ];
    }
    return $entries;
}

function mutate_entry(mysqli $connection, string $action, string $list, string $ip): bool
{
    if (!valid_list($list) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        throw new InvalidArgumentException('A valid IPv4 address and list are required.');
    }

    $table = TABLES[$list];
    $oppositeTable = TABLES[$list === 'whitelist' ? 'blacklist' : 'whitelist'];
    $connection->begin_transaction();
    try {
        if ($action === 'add') {
            $delete = $connection->prepare("DELETE FROM {$oppositeTable} WHERE ip = ?");
            $delete->bind_param('s', $ip);
            $delete->execute();

            $insert = $connection->prepare(
                "INSERT IGNORE INTO {$table} (ip, added_at, added_by) VALUES (?, ?, ?)"
            );
            $addedAt = microtime(true);
            $node = node_name();
            $insert->bind_param('sds', $ip, $addedAt, $node);
            $insert->execute();
            $changed = $connection->affected_rows > 0;
        } elseif ($action === 'remove') {
            $delete = $connection->prepare("DELETE FROM {$table} WHERE ip = ?");
            $delete->bind_param('s', $ip);
            $delete->execute();
            $changed = $connection->affected_rows > 0;
        } else {
            throw new InvalidArgumentException('Unknown action.');
        }
        $connection->commit();
        return $changed;
    } catch (Throwable $error) {
        $connection->rollback();
        throw $error;
    }
}

function load_blocked_rules(mysqli $connection): array
{
    $result = $connection->query(
        "SELECT b.subnet, b.created_at, b.last_seen_at, b.expires_at, " .
        "b.asn, b.rule_comment, b.source_node, " .
        "b.block_reason, b.trigger_urls, " .
        "COALESCE(GROUP_CONCAT(DISTINCT n.node_name ORDER BY n.node_name " .
        "SEPARATOR ','), '') AS applied_nodes " .
        "FROM blocked_rules b " .
        "LEFT JOIN blocked_rule_nodes n ON n.subnet = b.subnet " .
        "WHERE b.expires_at >= UNIX_TIMESTAMP() " .
        "GROUP BY b.subnet, b.created_at, b.last_seen_at, b.expires_at, " .
        "b.asn, b.rule_comment, b.source_node " .
        ", b.block_reason, b.trigger_urls " .
        "ORDER BY b.last_seen_at DESC, b.subnet"
    );
    $rules = [];
    while ($row = $result->fetch_assoc()) {
        $rules[] = [
            'subnet' => $row['subnet'],
            'created_at' => (float) $row['created_at'],
            'last_seen_at' => (float) $row['last_seen_at'],
            'expires_at' => (float) $row['expires_at'],
            'asn' => $row['asn'],
            'comment' => $row['rule_comment'],
            'source_node' => $row['source_node'],
            'block_reason' => $row['block_reason'],
            'trigger_urls' => json_decode($row['trigger_urls'] ?? '[]', true) ?: [],
            'applied_nodes' => $row['applied_nodes'] === ''
                ? []
                : explode(',', $row['applied_nodes']),
        ];
    }
    return $rules;
}

function ensure_column(
    mysqli $connection,
    string $table,
    string $column,
    string $definition
): bool {
    $statement = $connection->prepare(
        "SELECT COUNT(*) FROM information_schema.COLUMNS " .
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?"
    );
    $statement->bind_param('ss', $table, $column);
    $statement->execute();
    $statement->bind_result($count);
    $statement->fetch();
    $statement->close();
    if ((int) $count === 0) {
        $connection->query(
            "ALTER TABLE {$table} ADD COLUMN {$column} {$definition}"
        );
        return true;
    }
    return false;
}

require_auth();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Referrer-Policy: no-referrer");
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; base-uri 'none'; form-action 'self'");

session_set_cookie_params([
    'httponly' => true,
    'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
    'samesite' => 'Strict',
]);
session_start();

try {
    $connection = database();
    foreach (TABLES as $table) {
        $connection->query(
            "CREATE TABLE IF NOT EXISTS {$table} (" .
            'ip VARCHAR(45) NOT NULL PRIMARY KEY, ' .
            'added_at DOUBLE NOT NULL, ' .
            "added_by VARCHAR(255) NOT NULL DEFAULT 'unknown'" .
            ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'
        );
        ensure_column($connection, $table, 'added_by', "VARCHAR(255) NOT NULL DEFAULT 'unknown'");
    }
    $connection->query(
        'CREATE TABLE IF NOT EXISTS blocked_rules (' .
        'subnet VARCHAR(18) NOT NULL PRIMARY KEY, ' .
        'created_at DOUBLE NOT NULL, ' .
        'expires_at DOUBLE NOT NULL, ' .
        'asn VARCHAR(64), ' .
        'rule_comment VARCHAR(255), ' .
        "source_node VARCHAR(255) NOT NULL DEFAULT 'unknown', " .
        'last_seen_at DOUBLE NOT NULL, ' .
        'block_reason TEXT, ' .
        'trigger_urls TEXT' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'
    );
    ensure_column(
        $connection, 'blocked_rules', 'source_node',
        "VARCHAR(255) NOT NULL DEFAULT 'unknown'"
    );
    if (ensure_column($connection, 'blocked_rules', 'last_seen_at', 'DOUBLE NULL')) {
        $connection->query(
            'UPDATE blocked_rules SET last_seen_at = created_at WHERE last_seen_at IS NULL'
        );
        $connection->query(
            'ALTER TABLE blocked_rules MODIFY last_seen_at DOUBLE NOT NULL'
        );
    }
    ensure_column($connection, 'blocked_rules', 'block_reason', 'TEXT NULL');
    ensure_column($connection, 'blocked_rules', 'trigger_urls', 'TEXT NULL');
    $connection->query(
        'CREATE TABLE IF NOT EXISTS blocked_rule_nodes (' .
        'subnet VARCHAR(18) NOT NULL, ' .
        'node_name VARCHAR(255) NOT NULL, ' .
        'applied_at DOUBLE NOT NULL, ' .
        'PRIMARY KEY (subnet, node_name)' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4'
    );

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode(file_get_contents('php://input'), true);
        if (!is_array($input)) {
            json_response(['ok' => false, 'error' => 'Invalid JSON request.'], 400);
        }
        $token = (string) ($input['csrf_token'] ?? '');
        if ($token === '' || !hash_equals(csrf_token(), $token)) {
            json_response(['ok' => false, 'error' => 'Invalid CSRF token.'], 403);
        }

        $action = (string) ($input['action'] ?? '');
        $list = (string) ($input['list'] ?? '');
        $ip = trim((string) ($input['ip'] ?? ''));
        $changed = mutate_entry($connection, $action, $list, $ip);
        json_response([
            'ok' => true,
            'changed' => $changed,
            'message' => $changed ? 'IP list updated.' : 'No change was needed.',
            'entries' => [
                'whitelist' => load_entries($connection, 'whitelist'),
                'blacklist' => load_entries($connection, 'blacklist'),
            ],
            'blocked_rules' => load_blocked_rules($connection),
        ]);
    }

    if (($_GET['api'] ?? '') === '1') {
        json_response([
            'ok' => true,
            'entries' => [
                'whitelist' => load_entries($connection, 'whitelist'),
                'blacklist' => load_entries($connection, 'blacklist'),
            ],
            'blocked_rules' => load_blocked_rules($connection),
        ]);
    }
} catch (InvalidArgumentException $error) {
    json_response(['ok' => false, 'error' => $error->getMessage()], 400);
} catch (Throwable $error) {
    error_log('Block3 IP manager: ' . $error->getMessage());
    json_response(['ok' => false, 'error' => 'Database operation failed.'], 500);
}

$token = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Block3 IP Manager</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
    <style>
        body { min-height: 100vh; background: #f5f7f8; }
        .brand-bar { border-bottom: 4px solid var(--bs-success); }
        .ip { min-width: 0; overflow-wrap: anywhere; font-family: var(--bs-font-monospace); }
        .entry-meta { overflow-wrap: anywhere; }
        .notice { min-height: 58px; }
    </style>
</head>
<body>
<nav class="navbar navbar-dark bg-dark brand-bar">
    <div class="container py-2">
        <div>
            <span class="navbar-brand mb-0 h1 d-block">Block3 IP Manager</span>
            <span class="small text-secondary">MySQL-backed whitelist and blacklist</span>
        </div>
        <span class="badge text-bg-success">DHTML</span>
    </div>
</nav>
<main class="container py-4 py-lg-5">
    <section class="card border-0 shadow-sm mb-3">
        <div class="card-body p-4">
            <h2 class="h5 mb-3">Add an IP address</h2>
            <form id="add-form" class="row g-3 align-items-end">
                <div class="col-12 col-md-6 col-lg-7">
                    <label class="form-label" for="ip">IPv4 address</label>
                    <input class="form-control" id="ip" name="ip" type="text" inputmode="decimal" placeholder="203.0.113.42" autocomplete="off" required>
                </div>
                <div class="col-12 col-md-3">
                    <label class="form-label" for="list">Destination</label>
                    <select class="form-select" id="list" name="list">
                        <option value="whitelist">Whitelist</option>
                        <option value="blacklist">Blacklist</option>
                    </select>
                </div>
                <div class="col-12 col-md-3 col-lg-2 d-flex gap-2">
                    <button class="btn btn-success flex-fill" type="submit">Add IP</button>
                    <button class="btn btn-outline-secondary" id="refresh" type="button">Refresh</button>
                </div>
            </form>
        </div>
    </section>

    <div id="notice" class="notice alert alert-info d-flex align-items-center mb-4" role="status" aria-live="polite">Loading lists...</div>

    <div class="row g-4">
        <div class="col-12 col-lg-6">
            <section class="card border-0 border-top border-success border-4 shadow-sm h-100">
                <div class="card-header bg-white d-flex justify-content-between align-items-center py-3">
                    <h2 class="h5 mb-0">Whitelist</h2>
                    <span class="badge rounded-pill text-bg-success" id="whitelist-count">0</span>
                </div>
                <ul class="list-group list-group-flush" id="whitelist"></ul>
            </section>
        </div>
        <div class="col-12 col-lg-6">
            <section class="card border-0 border-top border-danger border-4 shadow-sm h-100">
                <div class="card-header bg-white d-flex justify-content-between align-items-center py-3">
                    <h2 class="h5 mb-0">Blacklist</h2>
                    <span class="badge rounded-pill text-bg-danger" id="blacklist-count">0</span>
                </div>
                <ul class="list-group list-group-flush" id="blacklist"></ul>
            </section>
        </div>
        <div class="col-12">
            <section class="card border-0 border-top border-primary border-4 shadow-sm">
                <div class="card-header bg-white d-flex justify-content-between align-items-center py-3">
                    <div>
                        <h2 class="h5 mb-0">Active shared firewall blocks</h2>
                        <span class="small text-body-secondary">Detected on one node and synchronized to every live Block3 node</span>
                    </div>
                    <span class="badge rounded-pill text-bg-primary" id="blocked-rules-count">0</span>
                </div>
                <ul class="list-group list-group-flush" id="blocked-rules"></ul>
            </section>
        </div>
    </div>
</main>
<script>
(() => {
    const token = <?= json_encode($token, JSON_UNESCAPED_SLASHES) ?>;
    const notice = document.getElementById('notice');
    const form = document.getElementById('add-form');
    const ipInput = document.getElementById('ip');
    const listInput = document.getElementById('list');

    function say(message, error = false) {
        notice.textContent = message;
        notice.classList.toggle('alert-danger', error);
        notice.classList.toggle('alert-info', !error);
    }

    function formatTimestamp(value) {
        if (!value) {
            return 'Unknown';
        }
        return new Date(Number(value) * 1000).toLocaleString();
    }

    function render(list, entries) {
        const target = document.getElementById(list);
        const count = document.getElementById(list + '-count');
        target.replaceChildren();
        count.textContent = String(entries.length);
        if (!entries.length) {
            const empty = document.createElement('li');
            empty.className = 'list-group-item py-3 text-body-secondary';
            empty.textContent = 'No entries.';
            target.appendChild(empty);
            return;
        }
        entries.forEach((entry) => {
            const row = document.createElement('li');
            const value = document.createElement('div');
            const meta = document.createElement('div');
            const remove = document.createElement('button');
            row.className = 'list-group-item d-flex align-items-center justify-content-between gap-3';
            value.className = 'min-w-0';
            value.classList.add('ip');
            value.textContent = entry.ip;
            meta.className = 'entry-meta small text-body-secondary mt-1';
            meta.textContent = 'Added ' + formatTimestamp(entry.added_at) +
                ' by ' + (entry.added_by || 'unknown');
            remove.className = 'btn btn-sm btn-outline-danger';
            remove.type = 'button';
            remove.textContent = 'Remove';
            remove.addEventListener('click', () => mutate('remove', list, entry.ip));
            const details = document.createElement('div');
            details.className = 'min-w-0';
            details.append(value, meta);
            row.append(details, remove);
            target.appendChild(row);
        });
    }

    function renderBlockedRules(entries) {
        const target = document.getElementById('blocked-rules');
        const count = document.getElementById('blocked-rules-count');
        target.replaceChildren();
        count.textContent = String(entries.length);
        if (!entries.length) {
            const empty = document.createElement('li');
            empty.className = 'list-group-item py-3 text-body-secondary';
            empty.textContent = 'No active shared blocks.';
            target.appendChild(empty);
            return;
        }
        entries.forEach((entry) => {
            const row = document.createElement('li');
            const subnet = document.createElement('div');
            const detail = document.createElement('div');
            const applied = document.createElement('div');
            row.className = 'list-group-item py-3';
            subnet.className = 'ip fw-semibold';
            subnet.textContent = entry.subnet;
            detail.className = 'entry-meta small text-body-secondary mt-1';
            detail.textContent = 'Detected by ' + (entry.source_node || 'unknown') +
                ' · First detected ' + formatTimestamp(entry.created_at) +
                ' · Last seen ' + formatTimestamp(entry.last_seen_at) +
                ' · Expires ' + formatTimestamp(entry.expires_at) +
                (entry.asn ? ' · ASN ' + entry.asn : '');
            applied.className = 'entry-meta small text-body-secondary mt-1';
            applied.textContent = 'Applied on: ' +
                ((entry.applied_nodes || []).join(', ') || 'waiting for node sync');
            row.append(subnet, detail);
            if (entry.comment) {
                const comment = document.createElement('div');
                comment.className = 'entry-meta small mt-1';
                comment.textContent = entry.comment;
                row.appendChild(comment);
            }
            if (entry.block_reason) {
                const reason = document.createElement('div');
                reason.className = 'entry-meta mt-2';
                reason.textContent = 'Reason: ' + entry.block_reason;
                row.appendChild(reason);
            }
            if (entry.trigger_urls && entry.trigger_urls.length) {
                const urlsLabel = document.createElement('div');
                urlsLabel.className = 'small fw-semibold mt-2';
                urlsLabel.textContent = 'Triggering URLs';
                row.appendChild(urlsLabel);
                const urls = document.createElement('ul');
                urls.className = 'small mb-0 mt-1';
                entry.trigger_urls.forEach((url) => {
                    const item = document.createElement('li');
                    item.className = 'entry-meta';
                    item.textContent = url;
                    urls.appendChild(item);
                });
                row.appendChild(urls);
            }
            row.appendChild(applied);
            target.appendChild(row);
        });
    }

    function renderAll(entries, blockedRules) {
        render('whitelist', entries.whitelist || []);
        render('blacklist', entries.blacklist || []);
        renderBlockedRules(blockedRules || []);
    }

    async function request(payload) {
        const options = payload ? {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(Object.assign({csrf_token: token}, payload)),
        } : {headers: {'Accept': 'application/json'}};
        const response = await fetch(payload ? location.pathname : location.pathname + '?api=1', options);
        const data = await response.json();
        if (!response.ok || !data.ok) {
            throw new Error(data.error || 'Request failed.');
        }
        renderAll(data.entries, data.blocked_rules);
        return data;
    }

    async function mutate(action, list, ip) {
        say('Updating...');
        try {
            const data = await request({action, list, ip});
            say(data.message);
        } catch (error) {
            say(error.message, true);
        }
    }

    async function refresh() {
        say('Loading lists...');
        try {
            await request(null);
            say('Lists are current.');
        } catch (error) {
            say(error.message, true);
        }
    }

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const ip = ipInput.value.trim();
        await mutate('add', listInput.value, ip);
        if (!notice.classList.contains('alert-danger')) {
            ipInput.value = '';
            ipInput.focus();
        }
    });
    document.getElementById('refresh').addEventListener('click', refresh);
    refresh();
})();
</script>
</body>
</html>
