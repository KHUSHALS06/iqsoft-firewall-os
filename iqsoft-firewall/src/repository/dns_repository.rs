use crate::models::dns::{DnsConfig, DnsStaticRecord};
use sqlx::{Row, SqlitePool};

pub struct DnsRepository;

impl DnsRepository {
    pub async fn get_config(pool: &SqlitePool) -> Result<DnsConfig, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT
                enabled,
                listen_interfaces,
                upstream_servers,
                local_domain,
                use_dhcp_hostnames,
                cache_enabled,
                cache_size_mb,
                cache_min_ttl,
                cache_max_ttl,
                prefetch,
                serve_stale
            FROM dns_config
            WHERE id = 1
            "#,
        )
        .fetch_one(pool)
        .await?;

        Ok(Self::row_to_config(&row))
    }

    pub async fn set_config(pool: &SqlitePool, config: DnsConfig) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE dns_config
            SET
                enabled = ?,
                listen_interfaces = ?,
                upstream_servers = ?,
                local_domain = ?,
                use_dhcp_hostnames = ?,
                cache_enabled = ?,
                cache_size_mb = ?,
                cache_min_ttl = ?,
                cache_max_ttl = ?,
                prefetch = ?,
                serve_stale = ?
            WHERE id = 1
            "#,
        )
        .bind(config.enabled)
        .bind(config.listen_interfaces.join(","))
        .bind(config.upstream_servers.join(","))
        .bind(config.local_domain)
        .bind(config.use_dhcp_hostnames)
        .bind(config.cache_enabled)
        .bind(config.cache_size_mb as i64)
        .bind(config.cache_min_ttl as i64)
        .bind(config.cache_max_ttl as i64)
        .bind(config.prefetch)
        .bind(config.serve_stale)
        .execute(pool)
        .await?;

        Ok(())
    }

    pub async fn list_records(
        pool: &SqlitePool,
    ) -> Result<Vec<DnsStaticRecord>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
            SELECT id, hostname, ip
            FROM dns_static_records
            ORDER BY id ASC
            "#,
        )
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| DnsStaticRecord {
                id: Some(row.get("id")),
                hostname: row.get("hostname"),
                ip: row.get("ip"),
            })
            .collect())
    }

    pub async fn add_record(
        pool: &SqlitePool,
        record: DnsStaticRecord,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            INSERT INTO dns_static_records (hostname, ip)
            VALUES (?, ?)
            "#,
        )
        .bind(record.hostname)
        .bind(record.ip)
        .execute(pool)
        .await?;

        Ok(())
    }

    pub async fn update_record(
        pool: &SqlitePool,
        id: i64,
        record: DnsStaticRecord,
    ) -> Result<(), sqlx::Error> {
        let result = sqlx::query(
            r#"
            UPDATE dns_static_records
            SET hostname = ?, ip = ?
            WHERE id = ?
            "#,
        )
        .bind(record.hostname)
        .bind(record.ip)
        .bind(id)
        .execute(pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(sqlx::Error::RowNotFound);
        }

        Ok(())
    }

    pub async fn delete_record(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
        let result = sqlx::query("DELETE FROM dns_static_records WHERE id = ?")
            .bind(id)
            .execute(pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(sqlx::Error::RowNotFound);
        }

        Ok(())
    }

    pub async fn replace_all(
        pool: &SqlitePool,
        config: DnsConfig,
        records: Vec<DnsStaticRecord>,
    ) -> Result<(), sqlx::Error> {
        let mut tx = pool.begin().await?;

        sqlx::query(
            r#"
            UPDATE dns_config
            SET
                enabled = ?,
                listen_interfaces = ?,
                upstream_servers = ?,
                local_domain = ?,
                use_dhcp_hostnames = ?,
                cache_enabled = ?,
                cache_size_mb = ?,
                cache_min_ttl = ?,
                cache_max_ttl = ?,
                prefetch = ?,
                serve_stale = ?
            WHERE id = 1
            "#,
        )
        .bind(config.enabled)
        .bind(config.listen_interfaces.join(","))
        .bind(config.upstream_servers.join(","))
        .bind(config.local_domain)
        .bind(config.use_dhcp_hostnames)
        .bind(config.cache_enabled)
        .bind(config.cache_size_mb as i64)
        .bind(config.cache_min_ttl as i64)
        .bind(config.cache_max_ttl as i64)
        .bind(config.prefetch)
        .bind(config.serve_stale)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM dns_static_records")
            .execute(&mut *tx)
            .await?;

        for record in records {
            sqlx::query(
                r#"
                INSERT INTO dns_static_records (id, hostname, ip)
                VALUES (?, ?, ?)
                "#,
            )
            .bind(record.id)
            .bind(record.hostname)
            .bind(record.ip)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(())
    }

    fn row_to_config(row: &sqlx::sqlite::SqliteRow) -> DnsConfig {
        let listen_raw: String = row.get("listen_interfaces");
        let upstream_raw: String = row.get("upstream_servers");

        DnsConfig {
            enabled: row.get::<i64, _>("enabled") != 0,
            listen_interfaces: listen_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            upstream_servers: upstream_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            local_domain: row.get("local_domain"),
            use_dhcp_hostnames: row.get::<i64, _>("use_dhcp_hostnames") != 0,
            cache_enabled: row.get::<i64, _>("cache_enabled") != 0,
            cache_size_mb: row.get::<i64, _>("cache_size_mb").max(0) as u32,
            cache_min_ttl: row.get::<i64, _>("cache_min_ttl").max(0) as u32,
            cache_max_ttl: row.get::<i64, _>("cache_max_ttl").max(0) as u32,
            prefetch: row.get::<i64, _>("prefetch") != 0,
            serve_stale: row.get::<i64, _>("serve_stale") != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::init::initialize_database;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn memory_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        initialize_database(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn the_dns_cache_is_on_by_default() {
        let pool = memory_pool().await;
        let config = DnsRepository::get_config(&pool).await.unwrap();
        assert!(config.cache_enabled);
    }

    #[tokio::test]
    async fn the_dns_cache_switch_is_saved_and_read_back() {
        let pool = memory_pool().await;

        let mut config = DnsRepository::get_config(&pool).await.unwrap();
        config.cache_enabled = false;
        DnsRepository::set_config(&pool, config.clone()).await.unwrap();
        assert!(!DnsRepository::get_config(&pool).await.unwrap().cache_enabled);

        config.cache_enabled = true;
        DnsRepository::replace_all(&pool, config, Vec::new()).await.unwrap();
        assert!(DnsRepository::get_config(&pool).await.unwrap().cache_enabled);
    }

    #[test]
    fn an_older_saved_snapshot_without_the_switch_keeps_the_cache_on() {
        let json = r#"{"config":{"enabled":true,"listen_interfaces":["eth1"],
            "upstream_servers":["1.1.1.1"],"local_domain":null,"use_dhcp_hostnames":false},
            "records":[]}"#;
        let snapshot: crate::models::dns::DnsSnapshot = serde_json::from_str(json).unwrap();
        assert!(snapshot.config.cache_enabled);
    }
}
