use sqlx::SqlitePool;

const SAFE_PATH_CHECK: &str = "length({c}) BETWEEN 2 AND 200 \
    AND substr({c}, 1, 1) = '/' \
    AND {c} NOT GLOB '*[^A-Za-z0-9._/-]*' \
    AND {c} NOT LIKE '%..%'";

fn path_check(column: &str) -> String {
    SAFE_PATH_CHECK.replace("{c}", column)
}

async fn drop_unused_first_draft(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let table_exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cache_settings'",
    )
    .fetch_one(pool)
    .await?;

    if table_exists == 0 {
        return Ok(());
    }

    let has_new_columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('cache_settings') WHERE name = 'https_enabled'",
    )
    .fetch_one(pool)
    .await?;

    if has_new_columns == 0 {
        sqlx::query("DROP TABLE cache_settings").execute(pool).await?;
    }

    Ok(())
}

pub async fn create_cache_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    drop_unused_first_draft(pool).await?;

    let settings_sql = format!(
        r#"
        CREATE TABLE IF NOT EXISTS cache_settings (
            id                  INTEGER PRIMARY KEY CHECK (id = 1),
            enabled             INTEGER NOT NULL DEFAULT 0
                                CHECK (enabled IN (0, 1)),
            https_enabled       INTEGER NOT NULL DEFAULT 0
                                CHECK (https_enabled IN (0, 1)),
            http_port           INTEGER NOT NULL DEFAULT 3130
                                CHECK (http_port BETWEEN 1024 AND 65535),
            https_port          INTEGER NOT NULL DEFAULT 3131
                                CHECK (https_port BETWEEN 1024 AND 65535),
            ram_mb              INTEGER NOT NULL DEFAULT 128
                                CHECK (ram_mb BETWEEN 16 AND 65536),
            disk_mb             INTEGER NOT NULL DEFAULT 2048
                                CHECK (disk_mb BETWEEN 0 AND 4194304),
            max_object_mb       INTEGER NOT NULL DEFAULT 64
                                CHECK (max_object_mb BETWEEN 1 AND 4096),
            default_ttl_secs    INTEGER NOT NULL DEFAULT 300
                                CHECK (default_ttl_secs BETWEEN 0 AND 604800),
            max_ttl_secs        INTEGER NOT NULL DEFAULT 86400
                                CHECK (max_ttl_secs BETWEEN 60 AND 2592000),
            high_watermark_pct  INTEGER NOT NULL DEFAULT 95
                                CHECK (high_watermark_pct BETWEEN 51 AND 100),
            low_watermark_pct   INTEGER NOT NULL DEFAULT 90
                                CHECK (low_watermark_pct BETWEEN 50 AND 99),
            unused_days         INTEGER NOT NULL DEFAULT 7
                                CHECK (unused_days BETWEEN 1 AND 365),
            one_hit_minutes     INTEGER NOT NULL DEFAULT 60
                                CHECK (one_hit_minutes BETWEEN 0 AND 1440),
            min_free_disk_pct   INTEGER NOT NULL DEFAULT 10
                                CHECK (min_free_disk_pct BETWEEN 1 AND 50),
            stale_grace_secs    INTEGER NOT NULL DEFAULT 3600
                                CHECK (stale_grace_secs BETWEEN 0 AND 86400),
            max_connections     INTEGER NOT NULL DEFAULT 1000
                                CHECK (max_connections BETWEEN 16 AND 65535),
            scan_with_av        INTEGER NOT NULL DEFAULT 1
                                CHECK (scan_with_av IN (0, 1)),
            av_recheck          TEXT NOT NULL DEFAULT 'on_hit'
                                CHECK (av_recheck IN ('never', 'on_hit', 'background')),
            clear_on_disable    INTEGER NOT NULL DEFAULT 0
                                CHECK (clear_on_disable IN (0, 1)),
            cache_dir           TEXT NOT NULL DEFAULT '/var/cache/iqsoft-proxy'
                                CHECK ({cache_dir_ok}),
            ca_dir              TEXT NOT NULL DEFAULT '/var/lib/iqsoft-firewall/webcache-ca'
                                CHECK ({ca_dir_ok}),
            CHECK (default_ttl_secs <= max_ttl_secs),
            CHECK (low_watermark_pct < high_watermark_pct),
            CHECK (http_port <> https_port),
            CHECK (cache_dir <> ca_dir)
        );
        "#,
        cache_dir_ok = path_check("cache_dir"),
        ca_dir_ok = path_check("ca_dir"),
    );

    sqlx::query(&settings_sql).execute(pool).await?;

    sqlx::query("INSERT OR IGNORE INTO cache_settings (id) VALUES (1)")
        .execute(pool)
        .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS cache_exceptions (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            kind      TEXT NOT NULL CHECK (kind IN ('domain', 'cidr')),
            value     TEXT NOT NULL
                      CHECK (length(value) BETWEEN 3 AND 253
                             AND value NOT GLOB '*[^a-z0-9.:/-]*'),
            comment   TEXT,
            UNIQUE (kind, value)
        );
        "#,
    )
    .execute(pool)
    .await?;

    let bypass_table_existed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cache_tls_bypass'",
    )
    .fetch_one(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS cache_tls_bypass (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            domain    TEXT NOT NULL UNIQUE
                      CHECK (length(domain) BETWEEN 3 AND 253
                             AND domain NOT GLOB '*[^a-z0-9.-]*'
                             AND domain NOT LIKE '.%'
                             AND domain NOT LIKE '%.'
                             AND domain NOT LIKE '%..%'
                             AND instr(domain, '.') > 0),
            builtin   INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0, 1)),
            comment   TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    if bypass_table_existed == 0 {
        for (domain, comment) in [
            ("gov.in", "Government"),
            ("nic.in", "Government"),
            ("sbi.co.in", "Banking"),
            ("onlinesbi.sbi", "Banking"),
            ("hdfcbank.com", "Banking"),
            ("icicibank.com", "Banking"),
            ("axisbank.com", "Banking"),
            ("kotak.com", "Banking"),
            ("paypal.com", "Payments"),
            ("razorpay.com", "Payments"),
        ] {
            sqlx::query(
                "INSERT OR IGNORE INTO cache_tls_bypass (domain, builtin, comment) VALUES (?, 1, ?)",
            )
            .bind(domain)
            .bind(comment)
            .execute(pool)
            .await?;
        }
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS cache_rules (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            priority        INTEGER NOT NULL DEFAULT 100
                            CHECK (priority BETWEEN 1 AND 10000),
            enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
            match_kind      TEXT NOT NULL
                            CHECK (match_kind IN ('domain', 'content_type', 'extension', 'cidr')),
            match_value     TEXT NOT NULL
                            CHECK (length(match_value) BETWEEN 1 AND 253
                                   AND (
                                     (match_kind = 'domain'
                                        AND match_value NOT GLOB '*[^a-z0-9.-]*')
                                     OR (match_kind = 'content_type'
                                        AND match_value NOT GLOB '*[^a-z0-9.+*/-]*')
                                     OR (match_kind = 'extension'
                                        AND match_value NOT GLOB '*[^a-z0-9]*')
                                     OR (match_kind = 'cidr'
                                        AND match_value NOT GLOB '*[^0-9a-f.:/]*')
                                   )),
            action          TEXT NOT NULL DEFAULT 'cache'
                            CHECK (action IN ('cache', 'never', 'pin')),
            class           TEXT NOT NULL DEFAULT 'normal'
                            CHECK (class IN ('high', 'normal', 'low')),
            ttl_secs        INTEGER CHECK (ttl_secs IS NULL OR ttl_secs BETWEEN 0 AND 2592000),
            max_object_mb   INTEGER CHECK (max_object_mb IS NULL OR max_object_mb BETWEEN 1 AND 4096),
            comment         TEXT
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_cache_rules_priority ON cache_rules (priority, id)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS cache_ca (
            id                  INTEGER PRIMARY KEY CHECK (id = 1),
            cert_pem            TEXT NOT NULL
                                CHECK (cert_pem LIKE '-----BEGIN CERTIFICATE-----%'),
            fingerprint_sha256  TEXT NOT NULL
                                CHECK (length(fingerprint_sha256) = 64
                                       AND fingerprint_sha256 NOT GLOB '*[^0-9a-f]*'),
            not_before          INTEGER NOT NULL CHECK (not_before > 0),
            not_after           INTEGER NOT NULL CHECK (not_after > 0),
            created_at          INTEGER NOT NULL CHECK (created_at > 0),
            CHECK (not_after > not_before)
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS cache_daily (
            day                TEXT PRIMARY KEY
                               CHECK (length(day) = 10
                                      AND day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
            hits               INTEGER NOT NULL DEFAULT 0 CHECK (hits >= 0),
            misses             INTEGER NOT NULL DEFAULT 0 CHECK (misses >= 0),
            bypassed           INTEGER NOT NULL DEFAULT 0 CHECK (bypassed >= 0),
            stores             INTEGER NOT NULL DEFAULT 0 CHECK (stores >= 0),
            evictions          INTEGER NOT NULL DEFAULT 0 CHECK (evictions >= 0),
            bytes_from_cache   INTEGER NOT NULL DEFAULT 0 CHECK (bytes_from_cache >= 0),
            bytes_from_origin  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_from_origin >= 0)
        );
        "#,
    )
    .execute(pool)
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn memory_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();

        create_cache_tables(&pool).await.unwrap();
        pool
    }

    async fn rejected(pool: &SqlitePool, sql: &str) -> bool {
        sqlx::query(sql).execute(pool).await.is_err()
    }

    #[tokio::test]
    async fn schema_can_be_created_twice_and_keeps_one_settings_row() {
        let pool = memory_pool().await;
        create_cache_tables(&pool).await.unwrap();

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cache_settings")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[tokio::test]
    async fn cache_starts_switched_off_with_safe_defaults() {
        let pool = memory_pool().await;

        let row: (i64, i64, i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            "SELECT enabled, https_enabled, http_port, https_port, ram_mb, disk_mb, \
             max_object_mb, default_ttl_secs, max_ttl_secs FROM cache_settings",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (0, 0, 3130, 3131, 128, 2048, 64, 300, 86_400));

        let row: (i64, i64, i64, i64, i64, i64, i64, i64, String, i64) = sqlx::query_as(
            "SELECT high_watermark_pct, low_watermark_pct, unused_days, one_hit_minutes, \
             min_free_disk_pct, stale_grace_secs, max_connections, scan_with_av, av_recheck, \
             clear_on_disable FROM cache_settings",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (95, 90, 7, 60, 10, 3600, 1000, 1, "on_hit".to_string(), 0));

        let dirs: (String, String) =
            sqlx::query_as("SELECT cache_dir, ca_dir FROM cache_settings")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            dirs,
            (
                "/var/cache/iqsoft-proxy".to_string(),
                "/var/lib/iqsoft-firewall/webcache-ca".to_string()
            )
        );
    }

    #[tokio::test]
    async fn the_cache_and_https_switches_work_independently() {
        let pool = memory_pool().await;

        for (cache, https) in [(1, 0), (1, 1), (0, 1), (0, 0)] {
            sqlx::query("UPDATE cache_settings SET enabled = ?, https_enabled = ?")
                .bind(cache)
                .bind(https)
                .execute(&pool)
                .await
                .unwrap();

            let row: (i64, i64) =
                sqlx::query_as("SELECT enabled, https_enabled FROM cache_settings")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(row, (cache, https));
        }
    }

    #[tokio::test]
    async fn only_one_settings_row_and_valid_values() {
        let pool = memory_pool().await;

        assert!(rejected(&pool, "INSERT INTO cache_settings (id) VALUES (2)").await);

        for bad in [
            "UPDATE cache_settings SET enabled = 2",
            "UPDATE cache_settings SET https_enabled = 2",
            "UPDATE cache_settings SET http_port = 80",
            "UPDATE cache_settings SET https_port = 70000",
            "UPDATE cache_settings SET ram_mb = 8",
            "UPDATE cache_settings SET disk_mb = -1",
            "UPDATE cache_settings SET max_object_mb = 0",
            "UPDATE cache_settings SET default_ttl_secs = 90000",
            "UPDATE cache_settings SET max_ttl_secs = 10",
            "UPDATE cache_settings SET high_watermark_pct = 40",
            "UPDATE cache_settings SET low_watermark_pct = 100",
            "UPDATE cache_settings SET unused_days = 0",
            "UPDATE cache_settings SET one_hit_minutes = 2000",
            "UPDATE cache_settings SET min_free_disk_pct = 0",
            "UPDATE cache_settings SET stale_grace_secs = -5",
            "UPDATE cache_settings SET max_connections = 4",
            "UPDATE cache_settings SET scan_with_av = 3",
            "UPDATE cache_settings SET av_recheck = 'sometimes'",
            "UPDATE cache_settings SET clear_on_disable = 5",
            "UPDATE cache_settings SET cache_dir = 'relative/path'",
            "UPDATE cache_settings SET cache_dir = '/var/../etc'",
            "UPDATE cache_settings SET cache_dir = '/var/a b'",
            "UPDATE cache_settings SET ca_dir = 'relative/path'",
            "UPDATE cache_settings SET ca_dir = '/etc/../root'",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }

    #[tokio::test]
    async fn settings_that_must_agree_with_each_other_are_enforced() {
        let pool = memory_pool().await;

        for bad in [
            "UPDATE cache_settings SET default_ttl_secs = 5000, max_ttl_secs = 100",
            "UPDATE cache_settings SET low_watermark_pct = 95, high_watermark_pct = 95",
            "UPDATE cache_settings SET low_watermark_pct = 99, high_watermark_pct = 60",
            "UPDATE cache_settings SET http_port = 3131, https_port = 3131",
            "UPDATE cache_settings SET ca_dir = cache_dir",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }

        sqlx::query(
            "UPDATE cache_settings SET low_watermark_pct = 80, high_watermark_pct = 85, \
             av_recheck = 'background', disk_mb = 0",
        )
        .execute(&pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn the_first_draft_table_is_replaced_and_other_tables_are_kept() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();

        sqlx::query(
            "CREATE TABLE cache_settings (id INTEGER PRIMARY KEY CHECK (id = 1), \
             enabled INTEGER NOT NULL DEFAULT 0, ram_mb INTEGER NOT NULL DEFAULT 128)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cache_settings (id) VALUES (1)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE cache_exceptions (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             kind TEXT NOT NULL CHECK (kind IN ('domain', 'cidr')), \
             value TEXT NOT NULL CHECK (length(value) BETWEEN 3 AND 253 \
             AND value NOT GLOB '*[^a-z0-9.:/-]*'), comment TEXT, UNIQUE (kind, value))",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO cache_exceptions (kind, value) VALUES ('domain', 'keep.example')")
            .execute(&pool)
            .await
            .unwrap();

        create_cache_tables(&pool).await.unwrap();

        let https: (i64,) = sqlx::query_as("SELECT https_enabled FROM cache_settings")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(https.0, 0);

        let kept: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM cache_exceptions WHERE value = 'keep.example'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(kept, 1);

        assert!(rejected(&pool, "UPDATE cache_settings SET http_port = https_port").await);
    }

    #[tokio::test]
    async fn current_settings_are_never_wiped_on_restart() {
        let pool = memory_pool().await;

        sqlx::query("UPDATE cache_settings SET enabled = 1, ram_mb = 512, disk_mb = 8192")
            .execute(&pool)
            .await
            .unwrap();

        create_cache_tables(&pool).await.unwrap();

        let row: (i64, i64, i64) =
            sqlx::query_as("SELECT enabled, ram_mb, disk_mb FROM cache_settings")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(row, (1, 512, 8192));
    }

    #[tokio::test]
    async fn exceptions_are_unique_and_restricted_to_safe_characters() {
        let pool = memory_pool().await;

        sqlx::query("INSERT INTO cache_exceptions (kind, value) VALUES ('domain', 'example.com')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO cache_exceptions (kind, value) VALUES ('cidr', '10.0.0.0/24')")
            .execute(&pool)
            .await
            .unwrap();

        for bad in [
            "INSERT INTO cache_exceptions (kind, value) VALUES ('domain', 'example.com')",
            "INSERT INTO cache_exceptions (kind, value) VALUES ('domain', 'Bad Host;')",
            "INSERT INTO cache_exceptions (kind, value) VALUES ('mac', 'aa:bb:cc')",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }

    #[tokio::test]
    async fn sensitive_sites_are_on_the_do_not_open_list_by_default() {
        let pool = memory_pool().await;

        let builtin: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass WHERE builtin = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(builtin, 10);

        create_cache_tables(&pool).await.unwrap();
        let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, 10);

        let gov: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass WHERE domain = 'gov.in'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(gov, 1);
    }

    #[tokio::test]
    async fn deleted_default_entries_stay_deleted_after_a_restart() {
        let pool = memory_pool().await;

        sqlx::query("DELETE FROM cache_tls_bypass WHERE domain = 'gov.in'")
            .execute(&pool)
            .await
            .unwrap();

        create_cache_tables(&pool).await.unwrap();
        create_cache_tables(&pool).await.unwrap();

        let gov: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass WHERE domain = 'gov.in'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(gov, 0);
        assert_eq!(total, 9);
    }

    #[tokio::test]
    async fn the_do_not_open_list_accepts_custom_domains_and_rejects_bad_ones() {
        let pool = memory_pool().await;

        sqlx::query("INSERT INTO cache_tls_bypass (domain, comment) VALUES ('mybank.example', 'x')")
            .execute(&pool)
            .await
            .unwrap();

        for bad in [
            "INSERT INTO cache_tls_bypass (domain) VALUES ('mybank.example')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('UPPER.example')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('.leading.example')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('trailing.example.')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('double..dot.example')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('nodot')",
            "INSERT INTO cache_tls_bypass (domain) VALUES ('has space.example')",
            "INSERT INTO cache_tls_bypass (domain, builtin) VALUES ('a.example', 2)",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }

    #[tokio::test]
    async fn rules_accept_each_kind_and_default_to_normal_priority_class() {
        let pool = memory_pool().await;

        for (kind, value) in [
            ("domain", "updates.example.com"),
            ("content_type", "image/*"),
            ("content_type", "application/vnd.ms-cab-compressed"),
            ("extension", "mp4"),
            ("cidr", "192.168.10.0/24"),
            ("cidr", "fd00::/8"),
        ] {
            sqlx::query("INSERT INTO cache_rules (match_kind, match_value) VALUES (?, ?)")
                .bind(kind)
                .bind(value)
                .execute(&pool)
                .await
                .unwrap();
        }

        let row: (i64, i64, String, String) = sqlx::query_as(
            "SELECT priority, enabled, action, class FROM cache_rules ORDER BY id LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (100, 1, "cache".to_string(), "normal".to_string()));
    }

    #[tokio::test]
    async fn rules_can_pin_never_cache_and_override_limits() {
        let pool = memory_pool().await;

        sqlx::query(
            "INSERT INTO cache_rules (priority, match_kind, match_value, action, class, \
             ttl_secs, max_object_mb, comment) \
             VALUES (10, 'domain', 'windowsupdate.com', 'pin', 'high', 604800, 2048, 'updates')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO cache_rules (priority, match_kind, match_value, action) \
             VALUES (5, 'extension', 'php', 'never')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let order: Vec<(i64, String)> = sqlx::query_as(
            "SELECT priority, action FROM cache_rules ORDER BY priority, id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            order,
            vec![(5, "never".to_string()), (10, "pin".to_string())]
        );
    }

    #[tokio::test]
    async fn rules_reject_bad_values() {
        let pool = memory_pool().await;

        for bad in [
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('domain', 'Example.com')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('domain', 'a b.com')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('extension', '.mp4')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('extension', 'tar.gz')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('content_type', 'IMAGE/PNG')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('cidr', '10.0.0.0/8;drop')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('regex', 'abc')",
            "INSERT INTO cache_rules (match_kind, match_value) VALUES ('domain', '')",
            "INSERT INTO cache_rules (priority, match_kind, match_value) VALUES (0, 'domain', 'a.com')",
            "INSERT INTO cache_rules (priority, match_kind, match_value) VALUES (10001, 'domain', 'a.com')",
            "INSERT INTO cache_rules (match_kind, match_value, action) VALUES ('domain', 'a.com', 'block')",
            "INSERT INTO cache_rules (match_kind, match_value, class) VALUES ('domain', 'a.com', 'urgent')",
            "INSERT INTO cache_rules (match_kind, match_value, ttl_secs) VALUES ('domain', 'a.com', 99999999)",
            "INSERT INTO cache_rules (match_kind, match_value, max_object_mb) VALUES ('domain', 'a.com', 0)",
            "INSERT INTO cache_rules (match_kind, match_value, enabled) VALUES ('domain', 'a.com', 5)",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }

    #[tokio::test]
    async fn only_one_certificate_authority_record_and_only_real_looking_values() {
        let pool = memory_pool().await;
        let fingerprint = "ab".repeat(32);

        sqlx::query(
            "INSERT INTO cache_ca (id, cert_pem, fingerprint_sha256, not_before, not_after, created_at) \
             VALUES (1, '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----', ?, 1000, 2000, 1000)",
        )
        .bind(&fingerprint)
        .execute(&pool)
        .await
        .unwrap();

        for bad in [
            "INSERT INTO cache_ca VALUES (2, '-----BEGIN CERTIFICATE-----x', 'abababababababababababababababababababababababababababababababab', 1, 2, 1)",
            "UPDATE cache_ca SET cert_pem = 'not a certificate'",
            "UPDATE cache_ca SET fingerprint_sha256 = 'short'",
            "UPDATE cache_ca SET fingerprint_sha256 = 'ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB'",
            "UPDATE cache_ca SET not_after = not_before",
            "UPDATE cache_ca SET created_at = 0",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }

    #[tokio::test]
    async fn daily_totals_are_one_row_per_valid_date_and_never_negative() {
        let pool = memory_pool().await;

        sqlx::query(
            "INSERT INTO cache_daily (day, hits, misses, bytes_from_cache) VALUES ('2026-12-14', 5, 1, 4096)",
        )
        .execute(&pool)
        .await
        .unwrap();

        for bad in [
            "INSERT INTO cache_daily (day) VALUES ('2026-12-14')",
            "INSERT INTO cache_daily (day) VALUES ('14-12-2026')",
            "INSERT INTO cache_daily (day) VALUES ('2026-12-1x')",
            "INSERT INTO cache_daily (day, hits) VALUES ('2026-12-15', -1)",
            "INSERT INTO cache_daily (day, bytes_from_origin) VALUES ('2026-12-16', -10)",
        ] {
            assert!(rejected(&pool, bad).await, "{}", bad);
        }
    }
}
