use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kodsync::cms::sign_p1;
use kodsync::sign::SignKey;

pub struct EntitlementKey {
    key: SignKey,
}

impl EntitlementKey {
    /// The 32-byte FIPS 204 key generation seed, kept apart from every other key.
    pub fn from_seed(xi: [u8; 32]) -> Self {
        Self { key: SignKey::from_seed(&xi) }
    }

    /// The value for `KODSYNC_ENTITLEMENT_KEYS=<app>=<this>` on the sync server.
    pub fn public_b64u(&self) -> String {
        B64.encode(self.key.public())
    }

    /// `aud` is the sync server's canonical origin, the value of its `KODSYNC_PUBLIC_ORIGIN`.
    pub fn mint(&self, app: &str, aud: &str, pool_id: &str, now: i64) -> String {
        let payload =
            serde_json::json!({"app": app, "aud": aud, "poolId": pool_id, "exp": now + 600})
                .to_string();
        let message = [b"kodsync/2/entitlement\n".as_slice(), payload.as_bytes()].concat();
        B64.encode(sign_p1(&self.key, &message))
    }
}
