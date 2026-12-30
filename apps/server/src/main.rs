#![forbid(unsafe_code)]
mod admin;
#[cfg(unix)]
mod edge;
mod evidence;
mod http;
mod ingest;
mod notify;
mod release;
mod update;

use anyhow::{ensure, Result};
use ops_mqtt::{required, Broker};
use sqlx::postgres::PgPoolOptions;
use std::{net::SocketAddr, time::Duration};

#[tokio::main]
async fn main() -> Result<()> {
    let command = std::env::args().nth(1).unwrap_or_default();
    if command == "oidc-check" {
        return http::oidc::preflight().await;
    }
    ensure!(
        matches!(
            command.as_str(),
            "serve"
                | "serve-enterprise" | "device-edge" | "check-factors"
                | "migrate"
                | "partitions"
                | "bootstrap"
                | "provision"
                | "route"
                | "passwd"
                | "stage"
                | "confirm" | "import-release" | "package" | "prepare" | "summarize" | "retention"
        ),
        "usage: ops-server check-factors|oidc-check|migrate|partitions|bootstrap|provision|route|passwd|stage|confirm|import-release|package|prepare|summarize|retention|serve|serve-enterprise"
    );
    let db = PgPoolOptions::new()
        .max_connections(12)
        // SQLx must always resolve its migration ledger in public, even for a role named ops.
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET search_path TO public")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .acquire_timeout(Duration::from_secs(5))
        .connect(&required("DATABASE_URL")?)
        .await?;
    if command != "migrate" {
        admin::check_schema(&db).await?;
        let frozen: bool = sqlx::query_scalar("SELECT frozen FROM ops.ingest_lease")
            .fetch_one(&db)
            .await?;
        if command == "check-factors" {
            ensure!(frozen, "use an isolated restore");
            return http::verify_restored_factors(&db).await;
        }
        ensure!(!frozen, "restored database is in recovery isolation");
    }
    #[cfg(unix)]
    if command == "device-edge" {
        return edge::run(db).await;
    }
    if !matches!(command.as_str(), "serve" | "serve-enterprise") {
        return admin::run(&command, &db).await;
    }
    let address: SocketAddr = required("OPS_LISTEN")?.parse()?;
    ensure!(
        address.ip().is_loopback(),
        "HTTP listens on loopback only. Use HTTPS proxy for remote access."
    );
    let broker = Broker::load()?;
    let worker = ops_mqtt::id();
    let api = http::router(db.clone(), worker.clone(), command == "serve-enterprise").await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    release::start(db.clone())?;
    notify::start(db.clone())?;
    tokio::spawn(http::repair::watch(db.clone()));
    tokio::spawn(http::patrol::watch(db.clone()));
    tokio::spawn(ingest::run(db, broker, worker));
    println!("ops-server listening on {address}");
    axum::serve(listener, api)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
