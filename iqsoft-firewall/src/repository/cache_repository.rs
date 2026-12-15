use crate::models::cache::{
    CacheDaily, CacheException, CacheRule, CacheSettings, CaRecord, TlsBypass,
};
use sqlx::{sqlite::SqliteRow, Row, SqlitePool};

pub struct CacheRepository;

impl CacheRepository {
    fn row_to_rule(row: &SqliteRow) -> CacheRule {
        CacheRule {
            id: Some(row.get("id")),
            priority: row.get("priority"),
            enabled: row.get::<i64, _>("enabled") != 0,
            match_kind: row.get("match_kind"),
            match_value: row.get("match_value"),
            action: row.get("action"),
            class: row.get("class"),
            ttl_secs: row.get("ttl_secs"),
            max_object_mb: row.get("max_object_mb"),
            comment: row.get("comment"),
        }
    }

    fn row_to_exception(row: &SqliteRow) -> CacheException {
        CacheException {
            id: Some(row.get("id")),
            kind: row.get("kind"),
            value: row.get("value"),
            comment: row.get("comment"),
        }
    }

    fn row_to_bypass(row: &SqliteRow) -> TlsBypass {
        TlsBypass {
            id: Some(row.get("id")),
            domain: row.get("domain"),
            builtin: row.get::<i64, _>("builtin") != 0,
            comment: row.get("comment"),
        }
    }

    fn row_to_daily(row: &SqliteRow) -> CacheDaily {
        CacheDaily {
            day: row.get("day"),
            hits: row.get("hits"),
            misses: row.get("misses"),
            bypassed: row.get("bypassed"),
            stores: row.get("stores"),
            evictions: row.get("evictions"),
            bytes_from_cache: row.get("bytes_from_cache"),
            bytes_from_origin: row.get("bytes_from_origin"),
        }
    }

    // ---------- settings ----------

    pub async fn get_settings(pool: &SqlitePool) -> Result<CacheSettings, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT enabled, https_enabled, http_port, https_port, ram_mb, disk_mb,
                   max_object_mb, default_ttl_secs, max_ttl_secs, high_watermark_pct,
                   low_watermark_pct, unused_days, one_hit_minutes, min_free_disk_pct,
                   stale_grace_secs, max_connections, scan_with_av, av_recheck,
                   clear_on_disable, cache_dir, ca_dir
            FROM cache_settings
            WHERE id = 1
            "#,
        )
        .fetch_one(pool)
        .await?;

        Ok(CacheSettings {
            enabled: row.get::<i64, _>("enabled") != 0,
            https_enabled: row.get::<i64, _>("https_enabled") != 0,
            http_port: row.get("http_port"),
            https_port: row.get("https_port"),
            ram_mb: row.get("ram_mb"),
            disk_mb: row.get("disk_mb"),
            max_object_mb: row.get("max_object_mb"),
            default_ttl_secs: row.get("default_ttl_secs"),
            max_ttl_secs: row.get("max_ttl_secs"),
            high_watermark_pct: row.get("high_watermark_pct"),
            low_watermark_pct: row.get("low_watermark_pct"),
            unused_days: row.get("unused_days"),
            one_hit_minutes: row.get("one_hit_minutes"),
            min_free_disk_pct: row.get("min_free_disk_pct"),
            stale_grace_secs: row.get("stale_grace_secs"),
            max_connections: row.get("max_connections"),
            scan_with_av: row.get::<i64, _>("scan_with_av") != 0,
            av_recheck: row.get("av_recheck"),
            clear_on_disable: row.get::<i64, _>("clear_on_disable") != 0,
            cache_dir: row.get("cache_dir"),
            ca_dir: row.get("ca_dir"),
        })
    }

    pub async fn set_settings(
        pool: &SqlitePool,
        settings: &CacheSettings,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE cache_settings
            SET enabled = ?,
                https_enabled = ?,
                http_port = ?,
                https_port = ?,
                ram_mb = ?,
                disk_mb = ?,
                max_object_mb = ?,
                default_ttl_secs = ?,
                max_ttl_secs = ?,
                high_watermark_pct = ?,
                low_watermark_pct = ?,
                unused_days = ?,
                one_hit_minutes = ?,
                min_free_disk_pct = ?,
                stale_grace_secs = ?,
                max_connections = ?,
                scan_with_av = ?,
                av_recheck = ?,
                clear_on_disable = ?,
                cache_dir = ?,
                ca_dir = ?
            WHERE id = 1
            "#,
        )
        .bind(settings.enabled)
        .bind(settings.https_enabled)
        .bind(settings.http_port)
        .bind(settings.https_port)
        .bind(settings.ram_mb)
        .bind(settings.disk_mb)
        .bind(settings.max_object_mb)
        .bind(settings.default_ttl_secs)
        .bind(settings.max_ttl_secs)
        .bind(settings.high_watermark_pct)
        .bind(settings.low_watermark_pct)
        .bind(settings.unused_days)
        .bind(settings.one_hit_minutes)
        .bind(settings.min_free_disk_pct)
        .bind(settings.stale_grace_secs)
        .bind(settings.max_connections)
        .bind(settings.scan_with_av)
        .bind(&settings.av_recheck)
        .bind(settings.clear_on_disable)
        .bind(&settings.cache_dir)
        .bind(&settings.ca_dir)
        .execute(pool)
        .await?;

        Ok(())
    }

    // ---------- rules (checked in priority order, lowest number first) ----------

    pub async fn list_rules(pool: &SqlitePool) -> Result<Vec<CacheRule>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
            SELECT id, priority, enabled, match_kind, match_value, action, class,
                   ttl_secs, max_object_mb, comment
            FROM cache_rules
            ORDER BY priority ASC, id ASC
            "#,
        )
        .fetch_all(pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_rule).collect())
    }

    pub async fn get_rule(pool: &SqlitePool, id: i64) -> Result<Option<CacheRule>, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT id, priority, enabled, match_kind, match_value, action, class,
                   ttl_secs, max_object_mb, comment
            FROM cache_rules
            WHERE id = ?
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;

        Ok(row.as_ref().map(Self::row_to_rule))
    }

    pub async fn count_rules(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM cache_rules")
            .fetch_one(pool)
            .await
    }

    pub async fn add_rule(pool: &SqlitePool, rule: &CacheRule) -> Result<i64, sqlx::Error> {
        let result = sqlx::query(
            r#"
            INSERT INTO cache_rules
                (priority, enabled, match_kind, match_value, action, class,
                 ttl_secs, max_object_mb, comment)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(rule.priority)
        .bind(rule.enabled)
        .bind(&rule.match_kind)
        .bind(&rule.match_value)
        .bind(&rule.action)
        .bind(&rule.class)
        .bind(rule.ttl_secs)
        .bind(rule.max_object_mb)
        .bind(&rule.comment)
        .execute(pool)
        .await?;

        Ok(result.last_insert_rowid())
    }

    pub async fn update_rule(
        pool: &SqlitePool,
        id: i64,
        rule: &CacheRule,
    ) -> Result<u64, sqlx::Error> {
        let result = sqlx::query(
            r#"
            UPDATE cache_rules
            SET priority = ?,
                enabled = ?,
                match_kind = ?,
                match_value = ?,
                action = ?,
                class = ?,
                ttl_secs = ?,
                max_object_mb = ?,
                comment = ?
            WHERE id = ?
            "#,
        )
        .bind(rule.priority)
        .bind(rule.enabled)
        .bind(&rule.match_kind)
        .bind(&rule.match_value)
        .bind(&rule.action)
        .bind(&rule.class)
        .bind(rule.ttl_secs)
        .bind(rule.max_object_mb)
        .bind(&rule.comment)
        .bind(id)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    pub async fn delete_rule(pool: &SqlitePool, id: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM cache_rules WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(result.rows_affected())
    }

    // ---------- exceptions (sites and networks that are never cached) ----------

    pub async fn list_exceptions(pool: &SqlitePool) -> Result<Vec<CacheException>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, kind, value, comment FROM cache_exceptions ORDER BY kind ASC, value ASC",
        )
        .fetch_all(pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_exception).collect())
    }

    pub async fn get_exception(
        pool: &SqlitePool,
        kind: &str,
        value: &str,
    ) -> Result<Option<CacheException>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, kind, value, comment FROM cache_exceptions WHERE kind = ? AND value = ?",
        )
        .bind(kind)
        .bind(value)
        .fetch_optional(pool)
        .await?;

        Ok(row.as_ref().map(Self::row_to_exception))
    }

    pub async fn count_exceptions(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM cache_exceptions")
            .fetch_one(pool)
            .await
    }

    pub async fn add_exception(
        pool: &SqlitePool,
        exception: &CacheException,
    ) -> Result<i64, sqlx::Error> {
        let result =
            sqlx::query("INSERT INTO cache_exceptions (kind, value, comment) VALUES (?, ?, ?)")
                .bind(&exception.kind)
                .bind(&exception.value)
                .bind(&exception.comment)
                .execute(pool)
                .await?;

        Ok(result.last_insert_rowid())
    }

    pub async fn delete_exception(pool: &SqlitePool, id: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM cache_exceptions WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(result.rows_affected())
    }

    // ---------- HTTPS do-not-open list ----------

    pub async fn list_bypass(pool: &SqlitePool) -> Result<Vec<TlsBypass>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, domain, builtin, comment FROM cache_tls_bypass ORDER BY domain ASC",
        )
        .fetch_all(pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_bypass).collect())
    }

    pub async fn get_bypass(
        pool: &SqlitePool,
        domain: &str,
    ) -> Result<Option<TlsBypass>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, domain, builtin, comment FROM cache_tls_bypass WHERE domain = ?",
        )
        .bind(domain)
        .fetch_optional(pool)
        .await?;

        Ok(row.as_ref().map(Self::row_to_bypass))
    }

    pub async fn count_bypass(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar("SELECT COUNT(*) FROM cache_tls_bypass")
            .fetch_one(pool)
            .await
    }

    pub async fn add_bypass(pool: &SqlitePool, entry: &TlsBypass) -> Result<i64, sqlx::Error> {
        let result =
            sqlx::query("INSERT INTO cache_tls_bypass (domain, builtin, comment) VALUES (?, 0, ?)")
                .bind(&entry.domain)
                .bind(&entry.comment)
                .execute(pool)
                .await?;

        Ok(result.last_insert_rowid())
    }

    pub async fn delete_bypass(pool: &SqlitePool, id: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM cache_tls_bypass WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(result.rows_affected())
    }

    // ---------- the firewall's own certificate (public part only) ----------

    pub async fn get_ca(pool: &SqlitePool) -> Result<Option<CaRecord>, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT cert_pem, fingerprint_sha256, not_before, not_after, created_at
            FROM cache_ca
            WHERE id = 1
            "#,
        )
        .fetch_optional(pool)
        .await?;

        Ok(row.map(|row| CaRecord {
            cert_pem: row.get("cert_pem"),
            fingerprint_sha256: row.get("fingerprint_sha256"),
            not_before: row.get("not_before"),
            not_after: row.get("not_after"),
            created_at: row.get("created_at"),
        }))
    }

    pub async fn set_ca(pool: &SqlitePool, ca: &CaRecord) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO cache_ca (id, cert_pem, fingerprint_sha256, not_before, not_after, created_at)
            VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                cert_pem = excluded.cert_pem,
                fingerprint_sha256 = excluded.fingerprint_sha256,
                not_before = excluded.not_before,
                not_after = excluded.not_after,
                created_at = excluded.created_at
            "#,
        )
        .bind(&ca.cert_pem)
        .bind(&ca.fingerprint_sha256)
        .bind(ca.not_before)
        .bind(ca.not_after)
        .bind(ca.created_at)
        .execute(pool)
        .await?;

        Ok(())
    }

    pub async fn clear_ca(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM cache_ca").execute(pool).await?;

        Ok(result.rows_affected())
    }

    // ---------- daily totals ----------

    pub async fn add_daily(pool: &SqlitePool, totals: &CacheDaily) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO cache_daily
                (day, hits, misses, bypassed, stores, evictions, bytes_from_cache, bytes_from_origin)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(day) DO UPDATE SET
                hits = hits + excluded.hits,
                misses = misses + excluded.misses,
                bypassed = bypassed + excluded.bypassed,
                stores = stores + excluded.stores,
                evictions = evictions + excluded.evictions,
                bytes_from_cache = bytes_from_cache + excluded.bytes_from_cache,
                bytes_from_origin = bytes_from_origin + excluded.bytes_from_origin
            "#,
        )
        .bind(&totals.day)
        .bind(totals.hits)
        .bind(totals.misses)
        .bind(totals.bypassed)
        .bind(totals.stores)
        .bind(totals.evictions)
        .bind(totals.bytes_from_cache)
        .bind(totals.bytes_from_origin)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Newest day first.
    pub async fn list_daily(pool: &SqlitePool, days: i64) -> Result<Vec<CacheDaily>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
            SELECT day, hits, misses, bypassed, stores, evictions,
                   bytes_from_cache, bytes_from_origin
            FROM cache_daily
            ORDER BY day DESC
            LIMIT ?
            "#,
        )
        .bind(days)
        .fetch_all(pool)
        .await?;

        Ok(rows.iter().map(Self::row_to_daily).collect())
    }

    /// Deletes days older than `keep_days` days ago.
    pub async fn prune_daily(pool: &SqlitePool, keep_days: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM cache_daily WHERE day < date('now', ?)")
            .bind(format!("-{} days", keep_days))
            .execute(pool)
            .await?;

        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::cache_schema::create_cache_tables;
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

    fn rule(kind: &str, value: &str, priority: i64) -> CacheRule {
        CacheRule {
            id: None,
            priority,
            enabled: true,
            match_kind: kind.into(),
            match_value: value.into(),
            action: "cache".into(),
            class: "normal".into(),
            ttl_secs: None,
            max_object_mb: None,
            comment: None,
        }
    }

    fn exception(kind: &str, value: &str) -> CacheException {
        CacheException {
            id: None,
            kind: kind.into(),
            value: value.into(),
            comment: None,
        }
    }

    fn daily(day: &str, hits: i64, misses: i64, from_cache: i64, from_origin: i64) -> CacheDaily {
        CacheDaily {
            day: day.into(),
            hits,
            misses,
            bytes_from_cache: from_cache,
            bytes_from_origin: from_origin,
            ..CacheDaily::default()
        }
    }

    #[tokio::test]
    async fn settings_start_switched_off_with_defaults() {
        let pool = memory_pool().await;
        let settings = CacheRepository::get_settings(&pool).await.unwrap();

        assert_eq!(settings, serde_json::from_str::<CacheSettings>("{}").unwrap());
        assert!(!settings.enabled);
        assert!(!settings.https_enabled);
    }

    #[tokio::test]
    async fn settings_round_trip_every_field() {
        let pool = memory_pool().await;

        let changed = CacheSettings {
            enabled: true,
            https_enabled: true,
            http_port: 4130,
            https_port: 4131,
            ram_mb: 512,
            disk_mb: 8192,
            max_object_mb: 128,
            default_ttl_secs: 600,
            max_ttl_secs: 172_800,
            high_watermark_pct: 92,
            low_watermark_pct: 85,
            unused_days: 14,
            one_hit_minutes: 30,
            min_free_disk_pct: 15,
            stale_grace_secs: 7200,
            max_connections: 5000,
            scan_with_av: false,
            av_recheck: "background".into(),
            clear_on_disable: true,
            cache_dir: "/data/webcache".into(),
            ca_dir: "/data/webcache-ca".into(),
        };

        CacheRepository::set_settings(&pool, &changed).await.unwrap();

        assert_eq!(CacheRepository::get_settings(&pool).await.unwrap(), changed);
    }

    #[tokio::test]
    async fn the_two_switches_are_saved_independently() {
        let pool = memory_pool().await;
        let mut settings = CacheRepository::get_settings(&pool).await.unwrap();

        settings.enabled = true;
        CacheRepository::set_settings(&pool, &settings).await.unwrap();
        let read = CacheRepository::get_settings(&pool).await.unwrap();
        assert!(read.enabled && !read.https_enabled);

        settings.enabled = false;
        settings.https_enabled = true;
        CacheRepository::set_settings(&pool, &settings).await.unwrap();
        let read = CacheRepository::get_settings(&pool).await.unwrap();
        assert!(!read.enabled && read.https_enabled);
    }

    #[tokio::test]
    async fn rules_come_back_in_priority_order_then_creation_order() {
        let pool = memory_pool().await;

        let first = CacheRepository::add_rule(&pool, &rule("domain", "b.example.com", 50))
            .await
            .unwrap();
        let second = CacheRepository::add_rule(&pool, &rule("domain", "a.example.com", 10))
            .await
            .unwrap();
        let third = CacheRepository::add_rule(&pool, &rule("domain", "c.example.com", 50))
            .await
            .unwrap();

        let ids: Vec<Option<i64>> = CacheRepository::list_rules(&pool)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();

        assert_eq!(ids, vec![Some(second), Some(first), Some(third)]);
        assert_eq!(CacheRepository::count_rules(&pool).await.unwrap(), 3);
    }

    #[tokio::test]
    async fn a_rule_keeps_all_its_options_through_save_update_and_delete() {
        let pool = memory_pool().await;

        let mut original = rule("domain", "windowsupdate.com", 10);
        original.action = "pin".into();
        original.class = "high".into();
        original.ttl_secs = Some(604_800);
        original.max_object_mb = Some(2048);
        original.comment = Some("updates".into());
        original.enabled = false;

        let id = CacheRepository::add_rule(&pool, &original).await.unwrap();

        let mut expected = original.clone();
        expected.id = Some(id);
        assert_eq!(CacheRepository::get_rule(&pool, id).await.unwrap(), Some(expected));

        let mut changed = rule("extension", "mp4", 20);
        changed.action = "never".into();
        assert_eq!(CacheRepository::update_rule(&pool, id, &changed).await.unwrap(), 1);

        let read = CacheRepository::get_rule(&pool, id).await.unwrap().unwrap();
        assert_eq!(read.match_kind, "extension");
        assert_eq!(read.match_value, "mp4");
        assert_eq!(read.action, "never");
        assert_eq!(read.ttl_secs, None);
        assert_eq!(read.max_object_mb, None);
        assert_eq!(read.comment, None);
        assert!(read.enabled);

        assert_eq!(CacheRepository::delete_rule(&pool, id).await.unwrap(), 1);
        assert_eq!(CacheRepository::delete_rule(&pool, id).await.unwrap(), 0);
        assert_eq!(CacheRepository::update_rule(&pool, id, &changed).await.unwrap(), 0);
        assert!(CacheRepository::get_rule(&pool, id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn exceptions_are_unique_and_can_be_deleted() {
        let pool = memory_pool().await;

        let id = CacheRepository::add_exception(&pool, &exception("domain", "login.example.com"))
            .await
            .unwrap();
        CacheRepository::add_exception(&pool, &exception("cidr", "10.9.0.0/16"))
            .await
            .unwrap();

        assert!(
            CacheRepository::add_exception(&pool, &exception("domain", "login.example.com"))
                .await
                .is_err()
        );

        let found = CacheRepository::get_exception(&pool, "domain", "login.example.com")
            .await
            .unwrap();
        assert_eq!(found.and_then(|e| e.id), Some(id));
        assert_eq!(CacheRepository::count_exceptions(&pool).await.unwrap(), 2);
        assert_eq!(CacheRepository::list_exceptions(&pool).await.unwrap().len(), 2);

        assert_eq!(CacheRepository::delete_exception(&pool, id).await.unwrap(), 1);
        assert_eq!(CacheRepository::delete_exception(&pool, id).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn the_do_not_open_list_starts_with_defaults_and_accepts_changes() {
        let pool = memory_pool().await;

        let list = CacheRepository::list_bypass(&pool).await.unwrap();
        assert_eq!(list.len(), 10);
        assert!(list.iter().all(|e| e.builtin));

        let entry = TlsBypass {
            id: None,
            domain: "mybank.example.com".into(),
            builtin: true,
            comment: Some("Ours".into()),
        };
        let id = CacheRepository::add_bypass(&pool, &entry).await.unwrap();

        let found = CacheRepository::get_bypass(&pool, "mybank.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, Some(id));
        assert!(!found.builtin);
        assert_eq!(found.comment.as_deref(), Some("Ours"));

        assert!(CacheRepository::add_bypass(&pool, &entry).await.is_err());
        assert_eq!(CacheRepository::count_bypass(&pool).await.unwrap(), 11);

        let gov = CacheRepository::get_bypass(&pool, "gov.in").await.unwrap().unwrap();
        assert_eq!(
            CacheRepository::delete_bypass(&pool, gov.id.unwrap()).await.unwrap(),
            1
        );
        assert!(CacheRepository::get_bypass(&pool, "gov.in").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn the_certificate_record_is_saved_replaced_and_cleared() {
        let pool = memory_pool().await;

        assert!(CacheRepository::get_ca(&pool).await.unwrap().is_none());

        let first = CaRecord {
            cert_pem: "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----".into(),
            fingerprint_sha256: "ab".repeat(32),
            not_before: 1_000,
            not_after: 2_000,
            created_at: 1_000,
        };
        CacheRepository::set_ca(&pool, &first).await.unwrap();
        assert_eq!(CacheRepository::get_ca(&pool).await.unwrap(), Some(first));

        let second = CaRecord {
            cert_pem: "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----".into(),
            fingerprint_sha256: "cd".repeat(32),
            not_before: 3_000,
            not_after: 9_000,
            created_at: 3_000,
        };
        CacheRepository::set_ca(&pool, &second).await.unwrap();
        assert_eq!(CacheRepository::get_ca(&pool).await.unwrap(), Some(second));

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cache_ca")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 1);

        assert_eq!(CacheRepository::clear_ca(&pool).await.unwrap(), 1);
        assert!(CacheRepository::get_ca(&pool).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn daily_totals_add_up_within_a_day_and_list_newest_first() {
        let pool = memory_pool().await;

        CacheRepository::add_daily(&pool, &daily("2026-12-13", 1, 1, 10, 10))
            .await
            .unwrap();
        CacheRepository::add_daily(&pool, &daily("2026-12-14", 5, 2, 500, 200))
            .await
            .unwrap();
        CacheRepository::add_daily(&pool, &daily("2026-12-14", 3, 1, 300, 100))
            .await
            .unwrap();

        let list = CacheRepository::list_daily(&pool, 10).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], daily("2026-12-14", 8, 3, 800, 300));
        assert_eq!(list[1].day, "2026-12-13");

        assert_eq!(CacheRepository::list_daily(&pool, 1).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn old_daily_rows_are_pruned_and_recent_ones_kept() {
        let pool = memory_pool().await;

        let today: String = sqlx::query_scalar("SELECT date('now')")
            .fetch_one(&pool)
            .await
            .unwrap();

        CacheRepository::add_daily(&pool, &daily("2000-01-01", 1, 0, 0, 0))
            .await
            .unwrap();
        CacheRepository::add_daily(&pool, &daily(&today, 1, 0, 0, 0))
            .await
            .unwrap();

        assert_eq!(CacheRepository::prune_daily(&pool, 90).await.unwrap(), 1);

        let left = CacheRepository::list_daily(&pool, 10).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].day, today);
    }
}
