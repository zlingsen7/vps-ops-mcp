CREATE TABLE IF NOT EXISTS hosts (
    canonical_name TEXT PRIMARY KEY,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'decommissioned', 'destroyed')),
    env TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL DEFAULT 'medium',
    ssh_alias TEXT NOT NULL DEFAULT '',
    ssh_user TEXT NOT NULL DEFAULT '',
    ssh_key_ref TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    billing_summary TEXT NOT NULL DEFAULT '',
    expiry_date TEXT NOT NULL DEFAULT '',
    renewal_auto INTEGER NOT NULL DEFAULT 0,
    specs_note TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    monitor_name TEXT NOT NULL DEFAULT '',
    security_summary TEXT NOT NULL DEFAULT '',
    last_live_json TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_name TEXT NOT NULL REFERENCES hosts(canonical_name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'migrated', 'deleted')),
    kind TEXT NOT NULL DEFAULT '',
    deploy_path TEXT NOT NULL DEFAULT '',
    compose_or_unit TEXT NOT NULL DEFAULT '',
    listen_addr TEXT NOT NULL DEFAULT '',
    public_urls_json TEXT NOT NULL DEFAULT '[]',
    domain TEXT NOT NULL DEFAULT '',
    tls_cert_lineage TEXT NOT NULL DEFAULT '',
    tls_expiry TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    runbook_cmds_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    do_not_restore INTEGER NOT NULL DEFAULT 0,
    retired_date TEXT NOT NULL DEFAULT '',
    retired_reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(host_name, name)
);

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL CHECK (scope IN ('global', 'host', 'service')),
    host_name TEXT REFERENCES hosts(canonical_name) ON DELETE CASCADE,
    service_name TEXT,
    severity TEXT NOT NULL CHECK (severity IN ('redline', 'gotcha', 'preference')),
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    superseded_by INTEGER REFERENCES rules(id) ON DELETE SET NULL,
    superseded_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_name TEXT NOT NULL REFERENCES hosts(canonical_name) ON DELETE CASCADE,
    service_name TEXT NOT NULL DEFAULT '',
    date TEXT NOT NULL,
    title TEXT NOT NULL,
    root_cause TEXT NOT NULL DEFAULT '',
    resolution TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(host_name, service_name, date, title)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    host_name TEXT REFERENCES hosts(canonical_name) ON DELETE SET NULL,
    service_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'agent',
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_services_host_status ON services(host_name, status);
CREATE INDEX IF NOT EXISTS idx_rules_scope_active ON rules(scope, active, host_name, service_name);
CREATE INDEX IF NOT EXISTS idx_incidents_host ON incidents(host_name, date DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(id DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    entity_type UNINDEXED,
    entity_id UNINDEXED,
    title,
    body,
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS trg_hosts_fts_ai AFTER INSERT ON hosts BEGIN
    DELETE FROM search_fts WHERE entity_type = 'host' AND entity_id = NEW.canonical_name;
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'host',
        NEW.canonical_name,
        NEW.canonical_name || ' ' || NEW.aliases_json,
        NEW.ssh_alias || ' ' || NEW.ssh_user || ' ' || NEW.ip || ' ' || NEW.provider || ' ' || NEW.region || ' ' || NEW.billing_summary || ' ' || NEW.expiry_date || ' ' || NEW.specs_note || ' ' || NEW.security_summary
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_hosts_fts_au AFTER UPDATE ON hosts BEGIN
    DELETE FROM search_fts WHERE entity_type = 'host' AND entity_id = OLD.canonical_name;
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'host',
        NEW.canonical_name,
        NEW.canonical_name || ' ' || NEW.aliases_json,
        NEW.ssh_alias || ' ' || NEW.ssh_user || ' ' || NEW.ip || ' ' || NEW.provider || ' ' || NEW.region || ' ' || NEW.billing_summary || ' ' || NEW.expiry_date || ' ' || NEW.specs_note || ' ' || NEW.security_summary
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_hosts_fts_ad AFTER DELETE ON hosts BEGIN
    DELETE FROM search_fts WHERE entity_type = 'host' AND entity_id = OLD.canonical_name;
END;

CREATE TRIGGER IF NOT EXISTS trg_services_fts_ai AFTER INSERT ON services BEGIN
    DELETE FROM search_fts WHERE entity_type = 'service' AND entity_id = NEW.host_name || '/' || NEW.name;
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'service',
        NEW.host_name || '/' || NEW.name,
        NEW.host_name || '/' || NEW.name || ' ' || NEW.domain,
        NEW.kind || ' ' || NEW.deploy_path || ' ' || NEW.compose_or_unit || ' ' || NEW.listen_addr || ' ' || NEW.public_urls_json || ' ' || NEW.tls_cert_lineage || ' ' || NEW.tls_expiry || ' ' || NEW.summary || ' ' || NEW.runbook_cmds_json || ' ' || NEW.notes || ' ' || NEW.retired_date || ' ' || NEW.retired_reason
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_services_fts_au AFTER UPDATE ON services BEGIN
    DELETE FROM search_fts WHERE entity_type = 'service' AND entity_id = OLD.host_name || '/' || OLD.name;
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'service',
        NEW.host_name || '/' || NEW.name,
        NEW.host_name || '/' || NEW.name || ' ' || NEW.domain,
        NEW.kind || ' ' || NEW.deploy_path || ' ' || NEW.compose_or_unit || ' ' || NEW.listen_addr || ' ' || NEW.public_urls_json || ' ' || NEW.tls_cert_lineage || ' ' || NEW.tls_expiry || ' ' || NEW.summary || ' ' || NEW.runbook_cmds_json || ' ' || NEW.notes || ' ' || NEW.retired_date || ' ' || NEW.retired_reason
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_services_fts_ad AFTER DELETE ON services BEGIN
    DELETE FROM search_fts WHERE entity_type = 'service' AND entity_id = OLD.host_name || '/' || OLD.name;
END;

CREATE TRIGGER IF NOT EXISTS trg_rules_fts_ai AFTER INSERT ON rules BEGIN
    DELETE FROM search_fts WHERE entity_type = 'rule' AND entity_id = CAST(NEW.id AS TEXT);
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'rule',
        CAST(NEW.id AS TEXT),
        NEW.title,
        NEW.scope || ' ' || COALESCE(NEW.host_name, '') || ' ' || COALESCE(NEW.service_name, '') || ' ' || NEW.severity || ' ' || NEW.content || ' ' || NEW.superseded_reason
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_rules_fts_au AFTER UPDATE ON rules BEGIN
    DELETE FROM search_fts WHERE entity_type = 'rule' AND entity_id = CAST(OLD.id AS TEXT);
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'rule',
        CAST(NEW.id AS TEXT),
        NEW.title,
        NEW.scope || ' ' || COALESCE(NEW.host_name, '') || ' ' || COALESCE(NEW.service_name, '') || ' ' || NEW.severity || ' ' || NEW.content || ' ' || NEW.superseded_reason
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_rules_fts_ad AFTER DELETE ON rules BEGIN
    DELETE FROM search_fts WHERE entity_type = 'rule' AND entity_id = CAST(OLD.id AS TEXT);
END;

CREATE TRIGGER IF NOT EXISTS trg_incidents_fts_ai AFTER INSERT ON incidents BEGIN
    DELETE FROM search_fts WHERE entity_type = 'incident' AND entity_id = CAST(NEW.id AS TEXT);
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'incident',
        CAST(NEW.id AS TEXT),
        NEW.title,
        NEW.host_name || ' ' || NEW.service_name || ' ' || NEW.date || ' ' || NEW.root_cause || ' ' || NEW.resolution
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_incidents_fts_au AFTER UPDATE ON incidents BEGIN
    DELETE FROM search_fts WHERE entity_type = 'incident' AND entity_id = CAST(OLD.id AS TEXT);
    INSERT INTO search_fts(entity_type, entity_id, title, body) VALUES (
        'incident',
        CAST(NEW.id AS TEXT),
        NEW.title,
        NEW.host_name || ' ' || NEW.service_name || ' ' || NEW.date || ' ' || NEW.root_cause || ' ' || NEW.resolution
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_incidents_fts_ad AFTER DELETE ON incidents BEGIN
    DELETE FROM search_fts WHERE entity_type = 'incident' AND entity_id = CAST(OLD.id AS TEXT);
END;

DELETE FROM search_fts;

INSERT INTO search_fts(entity_type, entity_id, title, body)
SELECT
    'host',
    canonical_name,
    canonical_name || ' ' || aliases_json,
    ssh_alias || ' ' || ssh_user || ' ' || ip || ' ' || provider || ' ' || region || ' ' || billing_summary || ' ' || expiry_date || ' ' || specs_note || ' ' || security_summary
FROM hosts;

INSERT INTO search_fts(entity_type, entity_id, title, body)
SELECT
    'service',
    host_name || '/' || name,
    host_name || '/' || name || ' ' || domain,
    kind || ' ' || deploy_path || ' ' || compose_or_unit || ' ' || listen_addr || ' ' || public_urls_json || ' ' || tls_cert_lineage || ' ' || tls_expiry || ' ' || summary || ' ' || runbook_cmds_json || ' ' || notes || ' ' || retired_date || ' ' || retired_reason
FROM services;

INSERT INTO search_fts(entity_type, entity_id, title, body)
SELECT
    'rule',
    CAST(id AS TEXT),
    title,
    scope || ' ' || COALESCE(host_name, '') || ' ' || COALESCE(service_name, '') || ' ' || severity || ' ' || content || ' ' || superseded_reason
FROM rules;

INSERT INTO search_fts(entity_type, entity_id, title, body)
SELECT
    'incident',
    CAST(id AS TEXT),
    title,
    host_name || ' ' || service_name || ' ' || date || ' ' || root_cause || ' ' || resolution
FROM incidents;
