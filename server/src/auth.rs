// SPDX-License-Identifier: AGPL-3.0-only
//! Challenges, signatures, session tokens and the bearer extractors.

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::Method;
use axum::http::header::{self, AUTHORIZATION};
use axum::http::request::Parts;
use sha2::{Digest, Sha512};
use sqlx::{AnyConnection, AnyPool};

use crate::chain::{self, push_lp};
use crate::error::ApiError;
use crate::protocol::{CHALLENGE_TTL_SECS, SESSIONS_PER_DEVICE, TOKEN_TTL_SECS};
use crate::ratelimit::{ClientIp, site_key};
use crate::sign::SignPub;
use crate::state::AppState;
use crate::wire::{b64u, decode_exact, decode_signature};

pub fn sha512(bytes: &[u8]) -> [u8; 64] {
    Sha512::digest(bytes).into()
}

/// Compares without an early exit on the first differing byte.
pub fn digests_equal(a: &[u8; 64], b: &[u8; 64]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub async fn new_challenge(
    db: &sqlx::AnyPool,
    now: i64,
    source: &str,
) -> Result<(String, i64), ApiError> {
    let challenge = b64u(&crate::random_bytes::<32>());
    let expires_at = now + CHALLENGE_TTL_SECS;
    sqlx::query("INSERT INTO challenges (challenge, expires_at, source) VALUES ($1, $2, $3)")
        .bind(&challenge)
        .bind(expires_at)
        .bind(source)
        .execute(db)
        .await?;
    Ok((challenge, expires_at))
}

/// A device key whose signature verified outside the write transaction.
pub struct VerifiedKey(Vec<u8>);

/// Single use: the row is deleted by the read that finds it, so a replay burns
/// the challenge.
pub async fn consume_challenge(
    conn: &mut AnyConnection,
    challenge: &str,
    now: i64,
) -> Result<(), ApiError> {
    let expires_at: Option<i64> =
        sqlx::query_scalar("DELETE FROM challenges WHERE challenge = $1 RETURNING expires_at")
            .bind(challenge)
            .fetch_optional(&mut *conn)
            .await?;
    match expires_at {
        Some(t) if t > now => Ok(()),
        _ => Err(ApiError::challenge_invalid()),
    }
}

/// What a challenge signature covers: a label, the app, then the challenge,
/// pool and device. The app is in it so a signature made for one app is not
/// valid for another that shares the device key and server. `origin` is the
/// server the device dialed: a server that relays another's challenge gets a
/// signature the other refuses. None is the 1.3.0 form, without it.
pub fn challenge_message(
    purpose: &str,
    app: &str,
    challenge: &str,
    pool_id: &str,
    device_id: &str,
    origin: Option<&str>,
) -> Result<Vec<u8>, ApiError> {
    let mut m = format!("kodsync/2/{purpose}\n").into_bytes();
    push_lp(&mut m, app.as_bytes())?;
    m.extend_from_slice(format!("{challenge}\n{pool_id}\n{device_id}").as_bytes());
    if let Some(origin) = origin {
        m.extend_from_slice(format!("\n{origin}").as_bytes());
    }
    Ok(m)
}

/// The origins a device may have dialed to reach this server: the configured
/// public origin, and https with the Host the request names. Only https: a
/// client never signs in over plain http.
pub fn origins(public_origin: Option<&str>, headers: &HeaderMap) -> Vec<String> {
    let mut out: Vec<String> = public_origin.map(str::to_owned).into_iter().collect();
    if let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) {
        let origin = format!("https://{}", host.to_ascii_lowercase());
        if !out.contains(&origin) {
            out.push(origin);
        }
    }
    out
}

/// `purpose` is `session` or `delete-pool`. The signature verifies for one of
/// `origins`, or in the 1.3.0 form that names none.
#[allow(clippy::too_many_arguments)]
pub fn verify_signature(
    purpose: &str,
    app: &str,
    challenge: &str,
    pool_id: &str,
    device_id: &str,
    origins: &[String],
    public_key: &[u8],
    signature_b64: &str,
) -> Result<(), ApiError> {
    let signature = decode_signature("signature", signature_b64)?;
    let key = SignPub::cached(public_key).ok_or_else(ApiError::signature_invalid)?;
    let forms = origins.iter().map(|o| Some(o.as_str())).chain([None]);
    for origin in forms {
        let message = challenge_message(purpose, app, challenge, pool_id, device_id, origin)?;
        if key.verify(&message, &signature) {
            return Ok(());
        }
    }
    Err(ApiError::signature_invalid())
}

/// A fresh token for a device. Only its SHA-512 is stored.
pub async fn issue_session(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    now: i64,
) -> Result<serde_json::Value, ApiError> {
    let token = b64u(&crate::random_bytes::<64>());
    let expires_at = now + TOKEN_TTL_SECS;
    // The oldest go first, and the new token is only inserted after, so the
    // one just issued is never the one removed.
    let live: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT token_hash FROM sessions WHERE pool_id = $1 AND device_id = $2
         ORDER BY expires_at ASC",
    )
    .bind(pool_id)
    .bind(device_id)
    .fetch_all(&mut *conn)
    .await?;
    for hash in &live[..live.len().saturating_sub(SESSIONS_PER_DEVICE - 1)] {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(hash)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(
        "INSERT INTO sessions (token_hash, pool_id, device_id, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(sha512(token.as_bytes()).to_vec())
    .bind(pool_id)
    .bind(device_id)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(serde_json::json!({ "token": token, "expiresAt": expires_at }))
}

/// A fresh signature for a call a token alone may not make.
#[derive(serde::Deserialize)]
pub struct Proof {
    pub challenge: String,
    pub signature: String,
}

/// Session, device and pool columns read for a bearer token.
type SessionRow = (String, String, String, i64, i64, i64);

/// The device a bearer token belongs to, with what the version gates need.
pub struct Auth {
    pub pool_id: String,
    pub device_id: String,
    pub pool_protocol: u16,
    pub protocol_min: u16,
    pub protocol_max: u16,
}

/// Only an active device acts. Invited devices hold no session (the session
/// call activates them), so anything else is a stale token.
async fn check_status(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    status: &str,
) -> Result<(), ApiError> {
    match status {
        "active" => Ok(()),
        "removed" => Err(chain::device_removed(conn, pool_id, device_id).await?),
        _ => Err(ApiError::token_invalid()),
    }
}

impl Auth {
    /// Repeats the status check inside a write transaction. The extractor read
    /// it before the write lock, so a removal could have committed since.
    pub async fn recheck(&self, conn: &mut AnyConnection) -> Result<(), ApiError> {
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM devices WHERE pool_id = $1 AND id = $2")
                .bind(&self.pool_id)
                .bind(&self.device_id)
                .fetch_optional(&mut *conn)
                .await?;
        check_status(
            conn,
            &self.pool_id,
            &self.device_id,
            status.as_deref().unwrap_or("gone"),
        )
        .await
    }

    /// Deleting a pool or removing a device also needs a signature over a
    /// fresh challenge, `purpose` and `target`, by this device's key. A leaked
    /// token alone then cannot destroy anything. The signature is checked
    /// before the write transaction; [`Auth::confirm`] consumes the challenge
    /// and rereads the key inside it.
    pub async fn check_confirm(
        &self,
        db: &AnyPool,
        purpose: &str,
        target: &str,
        origins: &[String],
        proof: &Proof,
    ) -> Result<VerifiedKey, ApiError> {
        let (sign_pub, app): (Vec<u8>, String) = sqlx::query_as(
            "SELECT d.sign_pub, p.app FROM devices d JOIN pools p ON p.id = d.pool_id \
             WHERE d.pool_id = $1 AND d.id = $2",
        )
        .bind(&self.pool_id)
        .bind(&self.device_id)
        .fetch_one(db)
        .await?;
        verify_signature(
            purpose,
            &app,
            &proof.challenge,
            &self.pool_id,
            target,
            origins,
            &sign_pub,
            &proof.signature,
        )?;
        Ok(VerifiedKey(sign_pub))
    }

    /// Consumes the proof's challenge and checks the key is still the one
    /// [`Auth::check_confirm`] verified.
    pub async fn confirm(
        &self,
        conn: &mut AnyConnection,
        proof: &Proof,
        verified: VerifiedKey,
    ) -> Result<(), ApiError> {
        consume_challenge(conn, &proof.challenge, crate::now()).await?;
        sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM devices WHERE pool_id = $1 AND id = $2 AND sign_pub = $3",
        )
        .bind(&self.pool_id)
        .bind(&self.device_id)
        .bind(&verified.0)
        .fetch_optional(conn)
        .await?
        .ok_or_else(ApiError::signature_invalid)?;
        Ok(())
    }

    /// The token must belong to the pool in the path.
    pub fn for_pool(&self, path_pool_id: &str) -> Result<(), ApiError> {
        crate::wire::check_pool_id("poolId", path_pool_id)?;
        if self.pool_id == path_pool_id {
            Ok(())
        } else {
            Err(ApiError::pool_mismatch())
        }
    }
}

/// Public so the fuzz target reaches the header parse without a router.
pub fn bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let auth = Self::authenticate(parts, state).await?;
        // Charged before any write takes the pool's lock, so a flood of writes
        // from one device cannot queue behind the lock for the other pools.
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            state
                .limits
                .device_writes
                .check(&format!("{}/{}", auth.pool_id, auth.device_id))
                .await?;
        }
        Ok(auth)
    }
}

impl Auth {
    /// The session check, without the write budget.
    async fn authenticate(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts)
            .ok_or_else(ApiError::token_invalid)?
            .to_owned();
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT s.pool_id, s.device_id, d.status, d.protocol_min, d.protocol_max, p.protocol
             FROM sessions s
             JOIN devices d ON d.pool_id = s.pool_id AND d.id = s.device_id
             JOIN pools p ON p.id = s.pool_id
             WHERE s.token_hash = $1 AND s.expires_at > $2",
        )
        .bind(sha512(token.as_bytes()).to_vec())
        .bind(crate::now())
        .fetch_optional(&state.db)
        .await?;
        let Some((pool_id, device_id, status, min, max, protocol)) = row else {
            // A refused bearer costs a read; the budget per site caps how many reads
            // a site can make with bearers that match nothing.
            let ClientIp(ip) = ClientIp::from_request_parts(parts, state)
                .await
                .unwrap_or_else(|never| match never {});
            state.limits.bearer_failures.check(&site_key(&ip)).await?;
            return Err(ApiError::token_invalid());
        };
        check_status(
            &mut *state.db.acquire().await?,
            &pool_id,
            &device_id,
            &status,
        )
        .await?;
        Ok(Self {
            pool_id,
            device_id,
            pool_protocol: protocol as u16,
            protocol_min: min as u16,
            protocol_max: max as u16,
        })
    }
}

/// The SHA-512 of the offer's owner token: the secret the new device sent
/// when it posted the offer. Only it may cancel the offer, so a QR code seen
/// over a shoulder cannot. Anyone may read the offer's files, which are
/// sealed under the offer secret the server never sees.
pub struct OfferOwner(pub [u8; 64]);

impl FromRequestParts<AppState> for OfferOwner {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts).ok_or_else(ApiError::token_invalid)?;
        let raw: [u8; 64] = decode_exact("Authorization", token)?;
        Ok(Self(sha512(&raw)))
    }
}

/// The admin token, compared as SHA-512 digests. Admin routes are `404` when
/// no token is configured.
pub struct Admin;

impl FromRequestParts<AppState> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let expected = state
            .config
            .admin_token_hash
            .ok_or_else(ApiError::not_found)?;
        let given = bearer(parts).map_or([0u8; 64], |t| sha512(t.as_bytes()));
        // A missing header hashes to zeros, which never equals a real digest, so
        // the comparison still runs for every request.
        if digests_equal(&expected, &given) && bearer(parts).is_some() {
            return Ok(Self);
        }
        // Only refusals are counted. A right token from an address that has
        // guessed wrong still gets in, and a guesser gets 429 after ten misses.
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state)
            .await
            .unwrap_or_else(|never| match never {});
        state.limits.admin_failures.check(&ip).await?;
        Err(ApiError::new(
            axum::http::StatusCode::UNAUTHORIZED,
            "token_invalid",
            "The admin token is missing or wrong.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_that_is_the_public_origin_is_listed_once() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "Pool.Example".parse().unwrap());
        assert_eq!(
            origins(Some("https://pool.example"), &headers),
            ["https://pool.example"]
        );
        assert_eq!(
            origins(Some("https://other.example"), &headers),
            ["https://other.example", "https://pool.example"]
        );
        assert_eq!(origins(None, &headers), ["https://pool.example"]);
        assert!(origins(None, &HeaderMap::new()).is_empty());
    }

    #[test]
    fn digest_comparison_sees_a_difference_in_any_byte() {
        let a = sha512(b"a");
        assert!(digests_equal(&a, &a));
        for i in 0..64 {
            let mut b = a;
            b[i] ^= 1;
            assert!(!digests_equal(&a, &b), "byte {i}");
        }
    }
}
