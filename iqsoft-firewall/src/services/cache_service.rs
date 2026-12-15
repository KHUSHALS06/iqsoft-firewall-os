use crate::{
    models::cache::{
        clean_bypass, clean_exception, clean_rule, clean_settings, valid_day, CacheDaily,
        CacheException, CacheRule, CacheSettings, CaRecord, TlsBypass,
    },
    repository::{av_repository::AvRepository, cache_repository::CacheRepository},
};
use sqlx::SqlitePool;

pub const MAX_RULES: i64 = 500;
pub const MAX_EXCEPTIONS: i64 = 1_000;
pub const MAX_BYPASS: i64 = 2_000;
pub const DAILY_KEEP_DAYS: i64 = 90;
pub const MAX_DAYS_LISTED: i64 = 365;

pub struct CacheService;

impl CacheService {
    // ---------- settings ----------

    pub async fn get_settings(pool: &SqlitePool) -> Result<CacheSettings, String> {
        CacheRepository::get_settings(pool)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn set_settings(pool: &SqlitePool, settings: CacheSettings) -> Result<(), String> {
        let settings = clean_settings(settings)?;

        let av = AvRepository::get_settings(pool)
            .await
            .map_err(|e| e.to_string())?;

        if settings.http_port == av.proxy_port {
            return Err(format!(
                "HTTP port {} is already used by the antivirus proxy",
                settings.http_port
            ));
        }

        if settings.https_port == av.proxy_port {
            return Err(format!(
                "HTTPS port {} is already used by the antivirus proxy",
                settings.https_port
            ));
        }

        CacheRepository::set_settings(pool, &settings)
            .await
            .map_err(|e| e.to_string())
    }

    // ---------- rules ----------

    pub async fn list_rules(pool: &SqlitePool) -> Result<Vec<CacheRule>, String> {
        CacheRepository::list_rules(pool)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn add_rule(pool: &SqlitePool, rule: CacheRule) -> Result<i64, String> {
        let rule = clean_rule(rule)?;

        let count = CacheRepository::count_rules(pool)
            .await
            .map_err(|e| e.to_string())?;

        if count >= MAX_RULES {
            return Err(format!("You can have at most {} cache rules", MAX_RULES));
        }

        CacheRepository::add_rule(pool, &rule)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn update_rule(pool: &SqlitePool, id: i64, rule: CacheRule) -> Result<(), String> {
        let rule = clean_rule(rule)?;

        let changed = CacheRepository::update_rule(pool, id, &rule)
            .await
            .map_err(|e| e.to_string())?;

        if changed == 0 {
            return Err(format!("Cache rule {} does not exist", id));
        }

        Ok(())
    }

    pub async fn delete_rule(pool: &SqlitePool, id: i64) -> Result<(), String> {
        let changed = CacheRepository::delete_rule(pool, id)
            .await
            .map_err(|e| e.to_string())?;

        if changed == 0 {
            return Err(format!("Cache rule {} does not exist", id));
        }

        Ok(())
    }

    // ---------- exceptions (never cached) ----------

    pub async fn list_exceptions(pool: &SqlitePool) -> Result<Vec<CacheException>, String> {
        CacheRepository::list_exceptions(pool)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn add_exception(pool: &SqlitePool, exception: CacheException) -> Result<(), String> {
        let exception = clean_exception(exception)?;

        let existing = CacheRepository::get_exception(pool, &exception.kind, &exception.value)
            .await
            .map_err(|e| e.to_string())?;

        if existing.is_some() {
            return Err(format!("An exception for {} already exists", exception.value));
        }

        let count = CacheRepository::count_exceptions(pool)
            .await
            .map_err(|e| e.to_string())?;

        if count >= MAX_EXCEPTIONS {
            return Err(format!(
                "You can have at most {} cache exceptions",
                MAX_EXCEPTIONS
            ));
        }

        CacheRepository::add_exception(pool, &exception)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn delete_exception(pool: &SqlitePool, id: i64) -> Result<(), String> {
        let changed = CacheRepository::delete_exception(pool, id)
            .await
            .map_err(|e| e.to_string())?;

        if changed == 0 {
            return Err(format!("Cache exception {} does not exist", id));
        }

        Ok(())
    }

    // ---------- HTTPS do-not-open list ----------

    pub async fn list_bypass(pool: &SqlitePool) -> Result<Vec<TlsBypass>, String> {
        CacheRepository::list_bypass(pool)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn add_bypass(pool: &SqlitePool, entry: TlsBypass) -> Result<(), String> {
        let entry = clean_bypass(entry)?;

        let existing = CacheRepository::get_bypass(pool, &entry.domain)
            .await
            .map_err(|e| e.to_string())?;

        if existing.is_some() {
            return Err(format!("{} is already on the list", entry.domain));
        }

        let count = CacheRepository::count_bypass(pool)
            .await
            .map_err(|e| e.to_string())?;

        if count >= MAX_BYPASS {
            return Err(format!("The list can have at most {} sites", MAX_BYPASS));
        }

        CacheRepository::add_bypass(pool, &entry)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn delete_bypass(pool: &SqlitePool, id: i64) -> Result<(), String> {
        let changed = CacheRepository::delete_bypass(pool, id)
            .await
            .map_err(|e| e.to_string())?;

        if changed == 0 {
            return Err(format!("List entry {} does not exist", id));
        }

        Ok(())
    }

    // ---------- certificate (public part only) ----------

    pub async fn get_ca(pool: &SqlitePool) -> Result<Option<CaRecord>, String> {
        CacheRepository::get_ca(pool)
            .await
            .map_err(|e| e.to_string())
    }

    // ---------- daily totals ----------

    pub async fn record_daily(pool: &SqlitePool, mut totals: CacheDaily) -> Result<(), String> {
        if !valid_day(&totals.day) {
            return Err("Day must look like 2026-12-14".into());
        }

        totals.hits = totals.hits.max(0);
        totals.misses = totals.misses.max(0);
        totals.bypassed = totals.bypassed.max(0);
        totals.stores = totals.stores.max(0);
        totals.evictions = totals.evictions.max(0);
        totals.bytes_from_cache = totals.bytes_from_cache.max(0);
        totals.bytes_from_origin = totals.bytes_from_origin.max(0);

        CacheRepository::add_daily(pool, &totals)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn list_daily(
        pool: &SqlitePool,
        days: Option<i64>,
    ) -> Result<Vec<CacheDaily>, String> {
        let days = days.unwrap_or(30).clamp(1, MAX_DAYS_LISTED);

        CacheRepository::list_daily(pool, days)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn prune_daily(pool: &SqlitePool) -> Result<u64, String> {
        CacheRepository::prune_daily(pool, DAILY_KEEP_DAYS)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::{av_schema::create_av_tables, cache_schema::create_cache_tables};
    use sqlx::sqlite::SqlitePoolOptions;

    async fn memory_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();

        create_av_tables(&pool).await.unwrap();
        create_cache_tables(&pool).await.unwrap();
        pool
    }

    fn rule(kind: &str, value: &str) -> CacheRule {
        CacheRule {
            id: None,
            priority: 100,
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

    fn bypass(domain: &str) -> TlsBypass {
        TlsBypass {
            id: None,
            domain: domain.into(),
            builtin: false,
            comment: None,
        }
    }

    #[tokio::test]
    async fn settings_can_be_read_changed_and_switched_on_and_off() {
        let pool = memory_pool().await;

        let mut settings = CacheService::get_settings(&pool).await.unwrap();
        assert!(!settings.enabled);

        settings.enabled = true;
        settings.ram_mb = 256;
        CacheService::set_settings(&pool, settings.clone()).await.unwrap();

        let read = CacheService::get_settings(&pool).await.unwrap();
        assert!(read.enabled);
        assert_eq!(read.ram_mb, 256);

        settings.enabled = false;
        CacheService::set_settings(&pool, settings).await.unwrap();
        assert!(!CacheService::get_settings(&pool).await.unwrap().enabled);
    }

    #[tokio::test]
    async fn bad_settings_are_refused_and_nothing_is_saved() {
        let pool = memory_pool().await;

        let mut settings = CacheService::get_settings(&pool).await.unwrap();
        settings.enabled = true;
        settings.ram_mb = 4;

        assert!(CacheService::set_settings(&pool, settings).await.is_err());
        assert!(!CacheService::get_settings(&pool).await.unwrap().enabled);
    }

    #[tokio::test]
    async fn the_cache_ports_cannot_clash_with_the_antivirus_proxy() {
        let pool = memory_pool().await;

        let mut settings = CacheService::get_settings(&pool).await.unwrap();
        settings.http_port = 3128;
        let err = CacheService::set_settings(&pool, settings).await.unwrap_err();
        assert!(err.contains("antivirus proxy"));

        let mut settings = CacheService::get_settings(&pool).await.unwrap();
        settings.https_port = 3128;
        assert!(CacheService::set_settings(&pool, settings).await.is_err());

        let mut av = AvRepository::get_settings(&pool).await.unwrap();
        av.proxy_port = 3500;
        AvRepository::set_settings(&pool, &av).await.unwrap();

        let mut settings = CacheService::get_settings(&pool).await.unwrap();
        settings.http_port = 3128;
        CacheService::set_settings(&pool, settings).await.unwrap();
    }

    #[tokio::test]
    async fn rules_can_be_added_changed_and_removed() {
        let pool = memory_pool().await;

        let id = CacheService::add_rule(&pool, rule("domain", " *.Updates.Example.com "))
            .await
            .unwrap();

        let list = CacheService::list_rules(&pool).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].match_value, "updates.example.com");

        let mut changed = rule("extension", ".EXE");
        changed.action = "pin".into();
        changed.class = "low".into();
        CacheService::update_rule(&pool, id, changed).await.unwrap();

        let list = CacheService::list_rules(&pool).await.unwrap();
        assert_eq!(list[0].match_value, "exe");
        assert_eq!(list[0].action, "pin");
        assert_eq!(list[0].class, "high");

        CacheService::delete_rule(&pool, id).await.unwrap();
        assert!(CacheService::list_rules(&pool).await.unwrap().is_empty());
        assert!(CacheService::delete_rule(&pool, id).await.is_err());
        assert!(CacheService::update_rule(&pool, id, rule("domain", "a.example.com"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bad_rules_are_refused() {
        let pool = memory_pool().await;

        assert!(CacheService::add_rule(&pool, rule("domain", "nodots")).await.is_err());
        assert!(CacheService::add_rule(&pool, rule("regex", "abc")).await.is_err());
        assert!(CacheService::list_rules(&pool).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_number_of_rules_is_limited() {
        let pool = memory_pool().await;

        for i in 0..MAX_RULES {
            CacheRepository::add_rule(&pool, &rule("domain", &format!("host{}.example.com", i)))
                .await
                .unwrap();
        }

        let err = CacheService::add_rule(&pool, rule("domain", "one-too-many.example.com"))
            .await
            .unwrap_err();
        assert!(err.contains("at most"));
    }

    #[tokio::test]
    async fn exceptions_reject_duplicates_even_when_typed_differently() {
        let pool = memory_pool().await;

        CacheService::add_exception(&pool, exception("domain", "Login.Example.com"))
            .await
            .unwrap();

        let err = CacheService::add_exception(&pool, exception("domain", "*.login.example.com"))
            .await
            .unwrap_err();
        assert!(err.contains("already exists"));

        CacheService::add_exception(&pool, exception("cidr", "10.1.2.3/16"))
            .await
            .unwrap();

        let list = CacheService::list_exceptions(&pool).await.unwrap();
        assert_eq!(list.len(), 2);

        let id = list[0].id.unwrap();
        CacheService::delete_exception(&pool, id).await.unwrap();
        assert!(CacheService::delete_exception(&pool, id).await.is_err());
        assert!(CacheService::add_exception(&pool, exception("mac", "aa:bb"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn the_do_not_open_list_can_be_extended_and_trimmed() {
        let pool = memory_pool().await;

        CacheService::add_bypass(&pool, bypass("MyBank.Example.com"))
            .await
            .unwrap();

        let err = CacheService::add_bypass(&pool, bypass("mybank.example.com"))
            .await
            .unwrap_err();
        assert!(err.contains("already on the list"));

        assert!(CacheService::add_bypass(&pool, bypass("nodots")).await.is_err());

        let list = CacheService::list_bypass(&pool).await.unwrap();
        assert_eq!(list.len(), 11);

        let custom = list.iter().find(|e| e.domain == "mybank.example.com").unwrap();
        assert!(!custom.builtin);

        CacheService::delete_bypass(&pool, custom.id.unwrap()).await.unwrap();
        assert!(CacheService::delete_bypass(&pool, custom.id.unwrap()).await.is_err());
        assert_eq!(CacheService::list_bypass(&pool).await.unwrap().len(), 10);
    }

    #[tokio::test]
    async fn the_certificate_is_empty_until_one_is_created() {
        let pool = memory_pool().await;
        assert!(CacheService::get_ca(&pool).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn daily_totals_are_validated_cleaned_and_listed() {
        let pool = memory_pool().await;

        let today: String = sqlx::query_scalar("SELECT date('now')")
            .fetch_one(&pool)
            .await
            .unwrap();

        let bad_day = CacheDaily {
            day: "14-12-2026".into(),
            hits: 1,
            ..CacheDaily::default()
        };
        assert!(CacheService::record_daily(&pool, bad_day).await.is_err());

        CacheService::record_daily(
            &pool,
            CacheDaily {
                day: today.clone(),
                hits: 5,
                misses: -3,
                bytes_from_cache: 1000,
                bytes_from_origin: -50,
                ..CacheDaily::default()
            },
        )
        .await
        .unwrap();

        CacheService::record_daily(
            &pool,
            CacheDaily {
                day: today.clone(),
                hits: 2,
                ..CacheDaily::default()
            },
        )
        .await
        .unwrap();

        CacheService::record_daily(
            &pool,
            CacheDaily {
                day: "2000-01-01".into(),
                hits: 9,
                ..CacheDaily::default()
            },
        )
        .await
        .unwrap();

        let list = CacheService::list_daily(&pool, None).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].day, today);
        assert_eq!(list[0].hits, 7);
        assert_eq!(list[0].misses, 0);
        assert_eq!(list[0].bytes_from_cache, 1000);
        assert_eq!(list[0].bytes_from_origin, 0);

        assert_eq!(CacheService::list_daily(&pool, Some(0)).await.unwrap().len(), 1);
        assert_eq!(CacheService::list_daily(&pool, Some(-5)).await.unwrap().len(), 1);

        assert_eq!(CacheService::prune_daily(&pool).await.unwrap(), 1);

        let left = CacheService::list_daily(&pool, None).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].day, today);
    }
}
