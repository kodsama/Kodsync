// SPDX-License-Identifier: AGPL-3.0-only
//! Kit packages: the sealed package of a pool's recovery kit, indexed by the
//! kit's id. The package and the id come from the accepted kit entries (genesis
//! and kit change), so a package exists only with the chain that names it. The
//! id is derived from the kit's entropy, so reading a package needs the words.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::AnyConnection;

use crate::error::ApiError;
use crate::ratelimit::{Admit, KitGet};
use crate::state::AppState;
use crate::wire::{b64u, decode_exact};

/// The kit id as its 32 bytes, in the one spelling a path may use: canonical
/// base64url, so two spellings cannot name two rows.
pub fn kit_id(text: &str) -> Result<String, ApiError> {
    // The strict decoder refuses non-zero trailing bits, so only the canonical spelling decodes.
    Ok(b64u(&decode_exact::<32>("kitId", text)?))
}

/// The pool's kit is now `kit_id`, with `package`, and the row it replaces goes,
/// so the old id answers `kit_not_found`. Returns false, changing nothing, when
/// another pool holds the id: the entry that names it is refused.
pub async fn replace(
    conn: &mut AnyConnection,
    pool_id: &str,
    kit_id: &str,
    package: &[u8],
) -> Result<bool, ApiError> {
    let holder: Option<String> =
        sqlx::query_scalar("SELECT pool_id FROM kit_packages WHERE kit_id = $1")
            .bind(kit_id)
            .fetch_optional(&mut *conn)
            .await?;
    if holder.is_some_and(|holder| holder != pool_id) {
        return Ok(false);
    }
    sqlx::query("DELETE FROM kit_packages WHERE pool_id = $1")
        .bind(pool_id)
        .execute(&mut *conn)
        .await?;
    // Postgres does not serialize two pools' kit writes, so another pool can
    // take the id between the check above and this insert. The conflict clause
    // then leaves that pool's row and inserts nothing. The caller's transaction
    // rolls back with this error, so the pool keeps its old row.
    let inserted = sqlx::query(
        "INSERT INTO kit_packages (pool_id, kit_id, package) VALUES ($1, $2, $3)
         ON CONFLICT (kit_id) DO NOTHING",
    )
    .bind(pool_id)
    .bind(kit_id)
    .bind(package)
    .execute(&mut *conn)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(kit_in_use());
    }
    Ok(true)
}

/// The refusal of a kit id another pool holds.
pub fn kit_in_use() -> ApiError {
    ApiError::conflict(
        "kit_exists",
        "That kit id is already in use by another pool.",
    )
}

/// Public: a recovering device reads the package before it has a device in the
/// pool. Only the current kit's id answers; a retired one is `kit_not_found`.
pub async fn get(
    State(state): State<AppState>,
    _gate: Admit<KitGet>,
    Path(kit): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let kit_id = kit_id(&kit)?;
    let package: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT package FROM kit_packages WHERE kit_id = $1")
            .bind(&kit_id)
            .fetch_optional(&state.db)
            .await?;
    let package = package.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "kit_not_found",
            "No kit package under that id.",
        )
    })?;
    Ok(Json(json!({ "package": b64u(&package) })))
}
