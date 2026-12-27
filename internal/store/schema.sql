CREATE TABLE IF NOT EXISTS sites (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ipv4_cidr TEXT NOT NULL,
    underlay_ip TEXT NOT NULL,
    wg_pubkey TEXT DEFAULT '',
    wg_endpoint TEXT DEFAULT '',
    ula_subnet TEXT UNIQUE,
    nat64_prefix TEXT UNIQUE,
    pool4_cidr TEXT DEFAULT '',
    site_index INTEGER UNIQUE NOT NULL,
    status TEXT DEFAULT 'PENDING',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS collisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_a_id TEXT NOT NULL,
    site_b_id TEXT NOT NULL,
    overlapping_cidr TEXT NOT NULL,
    collision_type TEXT NOT NULL,
    resolved BOOLEAN DEFAULT 0,
    detected_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(site_a_id, site_b_id, overlapping_cidr)
);

CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    site_a_id TEXT NOT NULL,
    site_b_id TEXT NOT NULL,
    status TEXT NOT NULL,
    rtt_ms REAL DEFAULT 0,
    last_handshake DATETIME,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    severity TEXT NOT NULL,
    component TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fqdn TEXT UNIQUE NOT NULL,
    site_id TEXT NOT NULL,
    local_ipv4 TEXT NOT NULL,
    port INTEGER DEFAULT 0,
    nat64_ipv6 TEXT NOT NULL,
    clat_ipv4 TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS allocator_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    next_index INTEGER NOT NULL
);

INSERT OR IGNORE INTO allocator_seq (id, next_index) VALUES (1, 1);
