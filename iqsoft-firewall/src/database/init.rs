use sqlx::{Row, SqlitePool};

/// Splits a port name into text and number chunks so "enp2s0" sorts before "enp10s0".
fn natural_key(name: &str) -> Vec<(String, u64)> {
    let mut key = Vec::new();
    let mut text = String::new();
    let mut digits = String::new();

    for ch in name.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else {
            if !digits.is_empty() {
                key.push((std::mem::take(&mut text), digits.parse().unwrap_or(0)));
                digits.clear();
            }
            text.push(ch);
        }
    }
    key.push((text, digits.parse().unwrap_or(0)));
    key
}

/// Real network ports on this machine (cards with a hardware device behind them),
/// in port order. Loopback, bridges, tunnels and other virtual links are skipped.
fn physical_ports() -> Vec<String> {
    let mut ports: Vec<String> = Vec::new();

    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            if entry.path().join("device").exists() {
                ports.push(name);
            }
        }
    }

    ports.sort_by_key(|n| natural_key(n));
    ports
}

/// Port 1 is the WAN and port 4 is the LAN. With fewer than four ports the last
/// port is used as the LAN. /etc/iqsoft/ports.conf (wan=..., lan=...) overrides this.
fn seed_port_names() -> (String, String) {
     if cfg!(test) {
        return (String::from("eth0"), String::from("eth1"));
    }
    let ports = physical_ports();

    let mut wan = ports.first().cloned().unwrap_or_else(|| String::from("eth0"));
    let mut lan = if ports.len() >= 4 {
        ports[3].clone()
    } else if ports.len() >= 2 {
        ports[ports.len() - 1].clone()
    } else {
        String::from("eth1")
    };

    if let Ok(text) = std::fs::read_to_string("/etc/iqsoft/ports.conf") {
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                match key.trim() {
                    "wan" => wan = value.to_string(),
                    "lan" => lan = value.to_string(),
                    _ => {}
                }
            }
        }
    }

    if wan == lan {
        lan = String::from("eth1");
        if wan == lan {
            wan = String::from("eth0");
        }
    }

    (wan, lan)
}

pub async fn initialize_database(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    // Check if firewall_rules exists
    let table_exists = sqlx::query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='firewall_rules';",
    )
    .fetch_optional(pool)
    .await?
    .is_some();

    if !table_exists {
        // Fresh installation
        sqlx::query(
            r#"
            CREATE TABLE firewall_rules (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                name            TEXT NOT NULL,
                enabled         INTEGER NOT NULL DEFAULT 1,
                priority        INTEGER NOT NULL DEFAULT 100,

                chain_name      TEXT NOT NULL,
                action          TEXT NOT NULL,
                protocol        TEXT NOT NULL,

                src_ip          TEXT,
                dst_ip          TEXT,

                src_port        INTEGER,
                dst_port        INTEGER,
                port_any        INTEGER NOT NULL DEFAULT 0,

                interface_name  TEXT,

                log_enabled     INTEGER NOT NULL DEFAULT 0,

                comment         TEXT
            );
            "#,
        )
        .execute(pool)
        .await?;

        println!("✓ Created firewall_rules table");
    } else {
        let rows = sqlx::query("PRAGMA table_info(firewall_rules);")
            .fetch_all(pool)
            .await?;

        let mut has_protocol = false;

        for row in rows {
            let name: String = row.get("name");

            if name == "protocol" {
                has_protocol = true;
            }
        }

        if !has_protocol {
            println!("Migrating firewall_rules table...");

            sqlx::query(
                r#"
                CREATE TABLE firewall_rules_new (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    name            TEXT NOT NULL,
                    enabled         INTEGER NOT NULL DEFAULT 1,
                    priority        INTEGER NOT NULL DEFAULT 100,

                    chain_name      TEXT NOT NULL,
                    action          TEXT NOT NULL,
                    protocol        TEXT NOT NULL DEFAULT 'tcp',

                    src_ip          TEXT,
                    dst_ip          TEXT,

                    src_port        INTEGER,
                    dst_port        INTEGER,

                    interface_name  TEXT,

                    log_enabled     INTEGER NOT NULL DEFAULT 0,

                    comment         TEXT
                );
                "#,
            )
            .execute(pool)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO firewall_rules_new (
                    id,
                    name,
                    enabled,
                    priority,
                    chain_name,
                    action,
                    protocol,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    interface_name,
                    log_enabled,
                    comment
                )
                SELECT
                    id,
                    name,
                    enabled,
                    priority,
                    chain_name,
                    action,
                    'tcp',
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    interface_name,
                    log_enabled,
                    comment
                FROM firewall_rules;
                "#,
            )
            .execute(pool)
            .await?;

            sqlx::query("DROP TABLE firewall_rules;")
                .execute(pool)
                .await?;

            sqlx::query("ALTER TABLE firewall_rules_new RENAME TO firewall_rules;")
                .execute(pool)
                .await?;

            println!("✓ Database migrated successfully");
        }
    }

    let rule_columns = sqlx::query("PRAGMA table_info(firewall_rules);")
        .fetch_all(pool)
        .await?;

    let has_port_any = rule_columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "port_any");

    if !has_port_any {
        sqlx::query(
            "ALTER TABLE firewall_rules ADD COLUMN port_any INTEGER NOT NULL DEFAULT 0;",
        )
        .execute(pool)
        .await?;

        println!("✓ Added port_any column to firewall_rules");
    }

    let has_rate_limit = rule_columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "rate_limit");

    if !has_rate_limit {
        sqlx::query("ALTER TABLE firewall_rules ADD COLUMN rate_limit TEXT;")
            .execute(pool)
            .await?;

        println!("✓ Added rate_limit column to firewall_rules");
    }

    let has_src_mac = rule_columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "src_mac");

    if !has_src_mac {
        sqlx::query("ALTER TABLE firewall_rules ADD COLUMN src_mac TEXT;")
            .execute(pool)
            .await?;

        println!("✓ Added src_mac column to firewall_rules");
    }

    for column in ["time_start", "time_end", "days"] {
        let has_column = rule_columns
            .iter()
            .any(|row| row.get::<String, _>("name") == column);

        if !has_column {
            sqlx::query(&format!("ALTER TABLE firewall_rules ADD COLUMN {} TEXT;", column))
                .execute(pool)
                .await?;

            println!("✓ Added {} column to firewall_rules", column);
        }
    }

    // Check if network_config exists
    let network_config_exists = sqlx::query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='network_config';",
    )
    .fetch_optional(pool)
    .await?
    .is_some();

    if !network_config_exists {
        sqlx::query(
            r#"
            CREATE TABLE network_config (
                id                   INTEGER PRIMARY KEY CHECK (id = 1),
                wan_interface        TEXT NOT NULL DEFAULT 'eth0',
                lan_interface        TEXT NOT NULL DEFAULT 'eth1',
                nat_enabled          INTEGER NOT NULL DEFAULT 1,
                ip_forward_enabled   INTEGER NOT NULL DEFAULT 1
            );
            "#,
        )
        .execute(pool)
        .await?;

        let (seed_wan, seed_lan) = seed_port_names();

        sqlx::query(
            r#"
            INSERT INTO network_config (id, wan_interface, lan_interface, nat_enabled, ip_forward_enabled)
            VALUES (1, ?, ?, 1, 1);
            "#,
        )
        .bind(&seed_wan)
        .bind(&seed_lan)
        .execute(pool)
        .await?;

        println!("✓ Created network_config table (wan={}, lan={} — update before commit if wrong)", seed_wan, seed_lan);
    }

    // DHCP and DNS defaults follow whichever port is the LAN.
    let default_lan: String = sqlx::query_scalar("SELECT lan_interface FROM network_config WHERE id = 1")
        .fetch_optional(pool)
        .await?
        .unwrap_or_else(|| String::from("eth1"));

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dhcp_config (
            id                  INTEGER PRIMARY KEY CHECK (id = 1),
            enabled             INTEGER NOT NULL DEFAULT 0,
            interface_name      TEXT NOT NULL DEFAULT 'eth1',
            subnet              TEXT NOT NULL DEFAULT '192.168.1.0/24',
            range_start         TEXT NOT NULL DEFAULT '192.168.1.100',
            range_end           TEXT NOT NULL DEFAULT '192.168.1.200',
            gateway             TEXT,
            dns_servers         TEXT NOT NULL DEFAULT '1.1.1.1,8.8.8.8',
            lease_time_seconds  INTEGER NOT NULL DEFAULT 43200,
            domain              TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        INSERT OR IGNORE INTO dhcp_config (id, enabled, interface_name, gateway)
        VALUES (1, 0, ?, '192.168.1.1');
        "#,
    )
    .bind(&default_lan)
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dhcp_reservations (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            mac       TEXT NOT NULL UNIQUE,
            ip        TEXT NOT NULL UNIQUE,
            hostname  TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_config (
            id                  INTEGER PRIMARY KEY CHECK (id = 1),
            enabled             INTEGER NOT NULL DEFAULT 0,
            listen_interfaces   TEXT NOT NULL DEFAULT 'eth1',
            upstream_servers    TEXT NOT NULL DEFAULT '1.1.1.1,8.8.8.8',
            local_domain        TEXT,
            use_dhcp_hostnames  INTEGER NOT NULL DEFAULT 0
        );
        "#,
    )
    .execute(pool)
    .await?;

    for (column, definition) in [
        ("cache_enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("cache_size_mb", "INTEGER NOT NULL DEFAULT 32"),
        ("cache_min_ttl", "INTEGER NOT NULL DEFAULT 60"),
        ("cache_max_ttl", "INTEGER NOT NULL DEFAULT 86400"),
        ("prefetch", "INTEGER NOT NULL DEFAULT 1"),
        ("serve_stale", "INTEGER NOT NULL DEFAULT 1"),
    ] {
        super::sdwan_schema::add_column_if_missing(pool, "dns_config", column, definition)
            .await?;
    }

    sqlx::query(
        r#"
        INSERT OR IGNORE INTO dns_config (id, enabled, listen_interfaces)
        VALUES (1, 0, ?);
        "#,
    )
    .bind(&default_lan)
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_static_records (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname  TEXT NOT NULL UNIQUE,
            ip        TEXT NOT NULL
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS port_forward_rules (
            id                   INTEGER PRIMARY KEY AUTOINCREMENT,
            name                 TEXT NOT NULL,
            enabled              INTEGER NOT NULL DEFAULT 1,
            protocol             TEXT NOT NULL,
            external_port_start  INTEGER NOT NULL,
            external_port_end    INTEGER NOT NULL,
            internal_ip          TEXT NOT NULL,
            internal_port_start  INTEGER NOT NULL,
            comment              TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS one_to_one_nat_rules (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            name          TEXT NOT NULL,
            enabled       INTEGER NOT NULL DEFAULT 1,
            external_ip   TEXT NOT NULL UNIQUE,
            internal_ip   TEXT NOT NULL UNIQUE,
            comment       TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS interface_configs (
            name        TEXT PRIMARY KEY,
            mode        TEXT NOT NULL DEFAULT 'static',
            addresses   TEXT NOT NULL DEFAULT '',
            gateway     TEXT,
            dns         TEXT NOT NULL DEFAULT '',
            mtu         INTEGER,
            enabled     INTEGER NOT NULL DEFAULT 1,
            comment     TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS routes (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            name            TEXT NOT NULL,
            enabled         INTEGER NOT NULL DEFAULT 1,
            destination     TEXT NOT NULL,
            gateway         TEXT,
            interface_name  TEXT,
            metric          INTEGER NOT NULL DEFAULT 100,
            comment         TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            username       TEXT NOT NULL UNIQUE,
            password_hash  TEXT NOT NULL,
            role           TEXT NOT NULL DEFAULT 'admin',
            created_at     INTEGER NOT NULL
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash  TEXT PRIMARY KEY,
            user_id     INTEGER NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS audit_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at   INTEGER NOT NULL,
            user_id      INTEGER,
            username     TEXT,
            action       TEXT NOT NULL,
            target       TEXT,
            detail       TEXT,
            success      INTEGER NOT NULL DEFAULT 1,
            source_ip    TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log (created_at);",
    )
    .execute(pool)
    .await?;

    super::address_schema::create_address_tables(pool).await?;
    super::wireguard_schema::create_wireguard_tables(pool).await?;
    super::geoip_schema::create_geoip_tables(pool).await?;
    super::dnsfilter_schema::create_dnsfilter_tables(pool).await?;
    super::sni_schema::create_sni_tables(pool).await?;
    super::threatfeed_schema::create_threatfeed_tables(pool).await?;
    super::av_schema::create_av_tables(pool).await?;
    super::cache_schema::create_cache_tables(pool).await?;
    super::ids_schema::create_ids_tables(pool).await?;
    super::sdwan_schema::create_sdwan_tables(pool).await?;
    super::access_schema::create_access_tables(pool).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::initialize_database;
    use sqlx::{sqlite::SqlitePoolOptions, Row, SqlitePool};

    async fn memory_pool() -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap()
    }

    async fn rule_columns(pool: &SqlitePool) -> Vec<String> {
        sqlx::query("PRAGMA table_info(firewall_rules);")
            .fetch_all(pool)
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<String, _>("name"))
            .collect()
    }

    #[tokio::test]
    async fn fresh_database_has_src_mac_column() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        assert!(rule_columns(&pool).await.contains(&"src_mac".to_string()));
    }

    #[tokio::test]
    async fn initializing_twice_keeps_a_single_src_mac_column() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();
        initialize_database(&pool).await.unwrap();

        let count = rule_columns(&pool)
            .await
            .iter()
            .filter(|name| name.as_str() == "src_mac")
            .count();

        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn existing_database_gets_src_mac_and_keeps_its_rules() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        sqlx::query(
            "INSERT INTO firewall_rules (name, chain_name, action, protocol, dst_port)
             VALUES ('old rule', 'INPUT', 'accept', 'tcp', 22)",
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query("ALTER TABLE firewall_rules DROP COLUMN src_mac;")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!rule_columns(&pool).await.contains(&"src_mac".to_string()));

        initialize_database(&pool).await.unwrap();

        assert!(rule_columns(&pool).await.contains(&"src_mac".to_string()));

        let row = sqlx::query("SELECT name, src_mac FROM firewall_rules")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("name"), "old rule");
        assert_eq!(row.get::<Option<String>, _>("src_mac"), None);
    }

    #[tokio::test]
    async fn fresh_database_has_the_time_rule_columns() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        let columns = rule_columns(&pool).await;

        for column in ["time_start", "time_end", "days"] {
            assert!(columns.contains(&column.to_string()), "{}", column);
        }
    }

    #[tokio::test]
    async fn initializing_twice_keeps_a_single_copy_of_each_time_column() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();
        initialize_database(&pool).await.unwrap();

        let columns = rule_columns(&pool).await;

        for column in ["time_start", "time_end", "days"] {
            assert_eq!(columns.iter().filter(|name| name.as_str() == column).count(), 1, "{}", column);
        }
    }

    #[tokio::test]
    async fn existing_database_gets_the_time_columns_and_keeps_its_rules() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        sqlx::query(
            "INSERT INTO firewall_rules (name, chain_name, action, protocol, dst_port)
             VALUES ('old rule', 'INPUT', 'accept', 'tcp', 22)",
        )
        .execute(&pool)
        .await
        .unwrap();

        for column in ["time_start", "time_end", "days"] {
            sqlx::query(&format!("ALTER TABLE firewall_rules DROP COLUMN {};", column))
                .execute(&pool)
                .await
                .unwrap();
        }

        let columns = rule_columns(&pool).await;
        for column in ["time_start", "time_end", "days"] {
            assert!(!columns.contains(&column.to_string()), "{}", column);
        }

        initialize_database(&pool).await.unwrap();

        let columns = rule_columns(&pool).await;
        for column in ["time_start", "time_end", "days"] {
            assert!(columns.contains(&column.to_string()), "{}", column);
        }

        let row = sqlx::query("SELECT name, time_start, time_end, days FROM firewall_rules")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("name"), "old rule");
        assert_eq!(row.get::<Option<String>, _>("time_start"), None);
        assert_eq!(row.get::<Option<String>, _>("time_end"), None);
        assert_eq!(row.get::<Option<String>, _>("days"), None);
    }

    #[tokio::test]
    async fn fresh_database_has_the_audit_log_table() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        let columns: Vec<String> = sqlx::query("PRAGMA table_info(audit_log);")
            .fetch_all(&pool)
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<String, _>("name"))
            .collect();

        for column in [
            "id", "created_at", "user_id", "username", "action", "target", "detail", "success",
            "source_ip",
        ] {
            assert!(columns.contains(&column.to_string()), "{}", column);
        }
    }

    #[tokio::test]
    async fn initializing_twice_keeps_audit_entries() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        sqlx::query(
            "INSERT INTO audit_log (created_at, username, action, success)
             VALUES (1700000000, 'admin', 'login', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();

        initialize_database(&pool).await.unwrap();

        let row = sqlx::query("SELECT COUNT(*) AS n, MIN(username) AS u FROM audit_log")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.get::<i64, _>("n"), 1);
        assert_eq!(row.get::<String, _>("u"), "admin");
    }

    #[tokio::test]
    async fn fresh_database_has_the_geoip_tables_and_keeps_their_rows_across_a_second_init() {
        let pool = memory_pool().await;
        initialize_database(&pool).await.unwrap();

        for table in ["geoip_policies", "geoip_datasets", "geoip_networks"] {
            let found: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = ?",
            )
            .bind(table)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(found, 1, "{}", table);
        }

        sqlx::query("INSERT INTO geoip_policies (country_code, direction) VALUES ('CN', 'both')")
            .execute(&pool)
            .await
            .unwrap();

        initialize_database(&pool).await.unwrap();

        let row = sqlx::query("SELECT country_code, direction FROM geoip_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("country_code"), "CN");
        assert_eq!(row.get::<String, _>("direction"), "both");
    }
}
