// SPDX-License-Identifier: AGPL-3.0-only
//! Drops the Postgres databases the suite created. `tool/test-postgres.sh` runs
//! it after the suite, when no test runtime is left to hold a connection open.

mod common;

use common::postgres_url;
use sqlx::Connection;

#[tokio::test]
#[ignore = "run by tool/test-postgres.sh after the suite"]
async fn drop_the_suite_databases() {
    let Some(server) = postgres_url() else {
        return;
    };
    sqlx::any::install_default_drivers();
    let mut admin = <sqlx::AnyConnection as Connection>::connect(&server)
        .await
        .unwrap();
    let names: Vec<String> = sqlx::query_scalar("SELECT CAST(datname AS TEXT) FROM pg_database")
        .fetch_all(&mut admin)
        .await
        .unwrap();
    for name in names
        .iter()
        .filter(|name| name.starts_with("kodsync_test_"))
    {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {name} WITH (FORCE)"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
    }
}
