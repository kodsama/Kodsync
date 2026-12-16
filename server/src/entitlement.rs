// SPDX-License-Identifier: AGPL-3.0-only
//! Optional gate on pool creation. The app's own backend checks the purchase
//! and signs a token for one pool id; this server only checks the signature,
//! so it never learns who the user is. Binding the token to the pool id makes
//! it single use without a server-side ledger: a second create with the same
//! id fails with `pool_exists`.

use std::collections::HashMap;

use axum::http::StatusCode;
use serde::Deserialize;

use crate::cms;
use crate::error::ApiError;
use crate::sign::SignPub;
use crate::wire::decode_b64u;

/// Prefixed to the payload before signing, so an app backend's key can never
/// be tricked into signing something that also passes here.
pub const CONTEXT: &[u8] = b"kodsync/2/entitlement\n";

/// Longest a token may run past now. A token only has to outlive the create
/// call, so a long-lived one is refused even when its signature is good.
const MAX_LIFETIME_SECS: i64 = 3600;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claims {
    app: String,
    /// The server origin the token is for. Without it, a token leaked from one
    /// deployment could create pools on any other that trusts the same key.
    aud: String,
    pool_id: String,
    exp: i64,
}

fn required() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "entitlement_required",
        "Creating a pool on this server needs a valid entitlement token from the app.",
    )
}

/// Empty `keys` means the gate is off. Every failure gives the same error so
/// the reply says nothing about which check failed. `audience` is this
/// server's canonical origin.
pub fn check(
    keys: &HashMap<String, SignPub>,
    token: Option<&str>,
    app: &str,
    pool_id: &str,
    audience: &str,
    now: i64,
) -> Result<(), ApiError> {
    if keys.is_empty() {
        return Ok(());
    }
    let key = keys.get(app).ok_or_else(required)?;
    // The token is one P1 container. Its eContent is the context, then the claims.
    let token = decode_b64u("entitlement", token.ok_or_else(required)?).map_err(|_| required())?;
    if token.len() > crate::protocol::ENTITLEMENT_MAX_BYTES {
        return Err(required());
    }
    let message = cms::content(&token).ok_or_else(required)?;
    let payload = message.strip_prefix(CONTEXT).ok_or_else(required)?;
    if !cms::verify_p1(key, message, &token) {
        return Err(required());
    }
    let claims: Claims = serde_json::from_slice(payload).map_err(|_| required())?;
    if claims.app != app
        || claims.aud != audience
        || claims.pool_id != pool_id
        || claims.exp <= now
        || claims.exp > now + MAX_LIFETIME_SECS
    {
        return Err(required());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SignKey;
    use crate::wire::b64u;

    const POOL: &str = "ABCDEFGHJKMNPQRS";

    fn token(key: &SignKey, payload: &str) -> String {
        b64u(&cms::sign_p1(key, &[CONTEXT, payload.as_bytes()].concat()))
    }

    fn setup() -> (SignKey, HashMap<String, SignPub>) {
        let key = SignKey::from_seed(&[7; 32]);
        let public = SignPub::from_bytes(&key.public()).unwrap();
        (key, HashMap::from([("photos".to_owned(), public)]))
    }

    const AUD: &str = "https://sync.example.com";

    fn claims(app: &str, pool: &str, exp: i64) -> String {
        format!(r#"{{"app":"{app}","aud":"{AUD}","poolId":"{pool}","exp":{exp}}}"#)
    }

    #[test]
    fn no_keys_means_open() {
        assert!(check(&HashMap::new(), None, "photos", POOL, AUD, 0).is_ok());
    }

    #[test]
    fn a_valid_token_passes() {
        let (key, keys) = setup();
        let t = token(&key, &claims("photos", POOL, 100));
        assert!(check(&keys, Some(&t), "photos", POOL, AUD, 99).is_ok());
    }

    #[test]
    fn every_mismatch_is_refused() {
        let (key, keys) = setup();
        let other = SignKey::from_seed(&[8; 32]);
        let good = claims("photos", POOL, 100);
        let cases = [
            (None, "photos", POOL, AUD, 0),
            (Some("garbage".to_owned()), "photos", POOL, AUD, 0),
            (Some("!!!.AAAA".to_owned()), "photos", POOL, AUD, 0),
            (
                Some(format!("{}.!!!", b64u(good.as_bytes()))),
                "photos",
                POOL,
                AUD,
                0,
            ),
            (Some(token(&other, &good)), "photos", POOL, AUD, 0),
            (
                Some(token(&key, &good)),
                "photos",
                "SRQPNMKJHGFEDCBA",
                AUD,
                0,
            ),
            (Some(token(&key, &good)), "photos", POOL, AUD, 100),
            (Some(token(&key, &good)), "notes", POOL, AUD, 0),
            (
                Some(token(&key, &claims("notes", POOL, 100))),
                "photos",
                POOL,
                AUD,
                0,
            ),
            (
                Some(token(&key, &good)),
                "photos",
                POOL,
                "https://other.example.com",
                0,
            ),
            (
                Some(token(&key, r#"{"app":"photos","poolId":"x","exp":1}"#)),
                "photos",
                POOL,
                AUD,
                0,
            ),
            (
                Some(token(
                    &key,
                    r#"{"app":"photos","aud":"https://sync.example.com","poolId":"x","exp":1,"x":1}"#,
                )),
                "photos",
                POOL,
                AUD,
                0,
            ),
        ];
        for (t, app, pool, aud, now) in cases {
            let err = check(&keys, t.as_deref(), app, pool, aud, now).unwrap_err();
            assert_eq!(err.code, "entitlement_required", "{t:?} {app} {pool} {now}");
        }
    }

    #[test]
    fn a_token_that_lives_too_long_is_refused_even_when_signed() {
        let (key, keys) = setup();
        let at_the_limit = token(&key, &claims("photos", POOL, 3600));
        assert!(check(&keys, Some(&at_the_limit), "photos", POOL, AUD, 0).is_ok());
        let too_long = token(&key, &claims("photos", POOL, 3601));
        let err = check(&keys, Some(&too_long), "photos", POOL, AUD, 0).unwrap_err();
        assert_eq!(err.code, "entitlement_required");
    }

    #[test]
    fn a_signature_without_the_context_prefix_is_refused() {
        let (key, keys) = setup();
        let payload = claims("photos", POOL, 100);
        let t = b64u(&cms::sign_p1(&key, payload.as_bytes()));
        assert!(check(&keys, Some(&t), "photos", POOL, AUD, 0).is_err());
    }
}
