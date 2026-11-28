use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde_json::json;

use crate::{
    app_state::AppState,
    models::overlay::{OverlaySettings, OverlayTunnel},
    overlay::{commit::OverlayCommit, generator::OverlayGenerator, monitor},
    services::overlay_service::OverlayService,
};

fn server_error(e: String) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": e })),
    )
}

fn bad_request(e: String) -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": e })))
}

fn hide_secrets(text: &str) -> String {
    let mut out = String::new();

    for line in text.lines() {
        let trimmed = line.trim_start();

        if trimmed.starts_with("secret = ") {
            let indent = &line[..line.len() - trimmed.len()];
            out.push_str(&format!("{}secret = \"********\"\n", indent));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    out
}

pub async fn get_settings(State(state): State<AppState>) -> impl IntoResponse {
    match OverlayService::get_settings(&state.db).await {
        Ok(settings) => (StatusCode::OK, Json(json!(settings))),
        Err(e) => server_error(e),
    }
}

pub async fn set_settings(
    State(state): State<AppState>,
    Json(settings): Json<OverlaySettings>,
) -> impl IntoResponse {
    match OverlayService::save_settings(&state.db, settings).await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "note": "Saved. Commit the overlay to put it into effect."
            })),
        ),
        Err(e) => bad_request(e),
    }
}

pub async fn list_tunnels(State(state): State<AppState>) -> impl IntoResponse {
    match OverlayService::list_tunnels(&state.db).await {
        Ok(tunnels) => (StatusCode::OK, Json(json!(tunnels))),
        Err(e) => server_error(e),
    }
}

pub async fn get_tunnel(
    Path(id): Path<i64>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match OverlayService::get_tunnel(&state.db, id).await {
        Ok(tunnel) => (StatusCode::OK, Json(json!(tunnel))),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))),
    }
}

pub async fn add_tunnel(
    State(state): State<AppState>,
    Json(tunnel): Json<OverlayTunnel>,
) -> impl IntoResponse {
    match OverlayService::add_tunnel(&state.db, tunnel).await {
        Ok(id) => (StatusCode::OK, Json(json!({ "status": "ok", "id": id }))),
        Err(e) => bad_request(e),
    }
}

pub async fn update_tunnel(
    Path(id): Path<i64>,
    State(state): State<AppState>,
    Json(tunnel): Json<OverlayTunnel>,
) -> impl IntoResponse {
    match OverlayService::update_tunnel(&state.db, id, tunnel).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(e) => bad_request(e),
    }
}

pub async fn delete_tunnel(
    Path(id): Path<i64>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match OverlayService::delete_tunnel(&state.db, id).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(e) => bad_request(e),
    }
}

pub async fn status(State(state): State<AppState>) -> impl IntoResponse {
    let settings = match OverlayService::get_settings(&state.db).await {
        Ok(settings) => settings,
        Err(e) => return server_error(e),
    };

    let tunnels = match OverlayService::list_tunnels(&state.db).await {
        Ok(tunnels) => tunnels,
        Err(e) => return server_error(e),
    };

    let count = |wanted: &str| {
        tunnels
            .iter()
            .filter(|t| t.enabled && t.state == wanted)
            .count()
    };

    let report = json!({
        "enabled": settings.enabled,
        "site_name": settings.site_name,
        "tunnels_total": tunnels.len(),
        "tunnels_up": count("up"),
        "tunnels_down": count("down"),
        "tunnels_unknown": count("unknown"),
        "tunnels": tunnels,
    });

    (StatusCode::OK, Json(report))
}

pub async fn generate(State(state): State<AppState>) -> impl IntoResponse {
    match OverlayGenerator::load_input(&state.db).await {
        Ok(input) => (
            StatusCode::OK,
            Json(json!({
                "enabled": input.settings.enabled,
                "tunnels_active": OverlayGenerator::active_tunnels(&input).len(),
                "tunnel_service": hide_secrets(&OverlayGenerator::render_swanctl(&input)),
                "tunnel_service_options": OverlayGenerator::render_charon_conf(),
                "routing": OverlayGenerator::render_frr(&input),
                "interfaces": OverlayGenerator::render_ip_apply(&input),
            })),
        ),
        Err(e) => server_error(e),
    }
}

pub async fn probe_now(State(state): State<AppState>) -> impl IntoResponse {
    match monitor::check_now(&state.db).await {
        Ok(result) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "checked": result.checked,
                "changed": result.changed,
            })),
        ),
        Err(e) => server_error(e),
    }
}

pub async fn commit(State(state): State<AppState>) -> impl IntoResponse {
    match OverlayCommit::commit(&state.db, &state.commit_lock).await {
        Ok(message) => (
            StatusCode::OK,
            Json(json!({ "status": "ok", "message": message })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": e })),
        ),
    }
}

pub async fn rollback(State(state): State<AppState>) -> impl IntoResponse {
    match OverlayCommit::rollback(&state.db, &state.commit_lock).await {
        Ok(message) => (
            StatusCode::OK,
            Json(json!({ "status": "ok", "message": message })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "status": "error", "message": e })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        database::init::initialize_database, firewall::safe_commit::SafeCommit,
        services::login_throttle::LoginThrottle,
    };
    use axum::response::Response;
    use serde_json::Value;
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;

    async fn test_state() -> AppState {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();

        initialize_database(&db).await.unwrap();

        sqlx::query(
            "INSERT INTO sdwan_links (name, interface_name, gateway) VALUES ('wan1', 'eth0', '192.168.1.1')",
        )
        .execute(&db)
        .await
        .unwrap();

        AppState {
            db,
            commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            login_throttle: LoginThrottle::new(),
            safe_commit: SafeCommit::new(),
        }
    }

    async fn body_json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn tunnel() -> OverlayTunnel {
        serde_json::from_value(json!({
            "name": "hq",
            "link_id": 1,
            "remote_address": "203.0.113.10",
            "inner_local": "10.255.0.1/30",
            "inner_remote": "10.255.0.2",
            "psk": "a-long-enough-secret",
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn the_overlay_starts_off_and_needs_a_router_id_and_a_tunnel() {
        let state = test_state().await;

        let body = body_json(get_settings(State(state.clone())).await.into_response()).await;
        assert_eq!(body["enabled"], false);

        let mut settings: OverlaySettings = serde_json::from_value(body).unwrap();
        settings.enabled = true;

        let refused = set_settings(State(state.clone()), Json(settings.clone()))
            .await
            .into_response();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(body_json(refused).await["error"]
            .as_str()
            .unwrap()
            .contains("router ID"));

        let added = add_tunnel(State(state.clone()), Json(tunnel()))
            .await
            .into_response();
        assert_eq!(added.status(), StatusCode::OK);

        settings.router_id = Some("10.0.0.1".to_string());
        let accepted = set_settings(State(state.clone()), Json(settings))
            .await
            .into_response();
        assert_eq!(accepted.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn the_key_never_leaves_through_the_api() {
        let state = test_state().await;

        let added = add_tunnel(State(state.clone()), Json(tunnel()))
            .await
            .into_response();
        let id = body_json(added).await["id"].as_i64().unwrap();

        let list = body_json(list_tunnels(State(state.clone())).await.into_response()).await;
        assert_eq!(list[0]["psk_set"], true);
        assert!(!list.to_string().contains("a-long-enough-secret"));

        let one = get_tunnel(Path(id), State(state.clone()))
            .await
            .into_response();
        assert!(!body_json(one).await.to_string().contains("a-long-enough-secret"));

        let report = body_json(status(State(state.clone())).await.into_response()).await;
        assert!(!report.to_string().contains("a-long-enough-secret"));
        assert_eq!(report["tunnels_total"], 1);
    }

    #[tokio::test]
    async fn the_generated_preview_hides_the_key() {
        let state = test_state().await;

        add_tunnel(State(state.clone()), Json(tunnel()))
            .await
            .into_response();

        let mut settings = OverlayService::get_settings(&state.db).await.unwrap();
        settings.router_id = Some("10.0.0.1".to_string());
        OverlayService::save_settings(&state.db, settings).await.unwrap();
        OverlayService::set_enabled(&state.db, true).await.unwrap();

        let body = body_json(generate(State(state.clone())).await.into_response()).await;

        assert_eq!(body["tunnels_active"], 1);
        assert!(body["tunnel_service"].as_str().unwrap().contains("iqsoft-t1 {"));
        assert!(body["tunnel_service"].as_str().unwrap().contains("secret = \"********\""));
        assert!(!body.to_string().contains("a-long-enough-secret"));
        assert!(body["routing"].as_str().unwrap().contains("router ospf"));
    }

    #[tokio::test]
    async fn a_bad_tunnel_and_a_missing_tunnel_are_reported() {
        let state = test_state().await;

        let mut bad = tunnel();
        bad.remote_address = "not-an-address".to_string();
        let refused = add_tunnel(State(state.clone()), Json(bad))
            .await
            .into_response();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

        let missing = get_tunnel(Path(99), State(state.clone()))
            .await
            .into_response();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let deleted = delete_tunnel(Path(99), State(state.clone()))
            .await
            .into_response();
        assert_eq!(deleted.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn only_secret_lines_are_masked() {
        let text = "a {\n    secret = \"abc\"\n    id = x\n}\n";

        assert_eq!(
            hide_secrets(text),
            "a {\n    secret = \"********\"\n    id = x\n}\n"
        );
    }
}
