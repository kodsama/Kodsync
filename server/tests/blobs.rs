// SPDX-License-Identifier: AGPL-3.0-only
//! Blob chunks: the chunk size is exact, numbers are canonical and bounded,
//! the pool and protocol checks apply, bytes count toward the quota, and a
//! pool's blobs go with the pool.

mod common;

use axum::http::Method;
use common::envelope as fixtures;
use common::*;
use kodsync::protocol::{BLOB_CHUNK_BYTES, BLOB_SEALED_BYTES};
use serde_json::json;

fn chunk_uri(pool: &Pool, blob: &str, n: u32) -> String {
    format!("/v1/pools/{}/blobs/{blob}/chunks/{n}", pool.id)
}

/// A chunk: a P3 envelope under a symmetric key, with one block of content
/// filled with `fill`.
fn sealed(fill: u8) -> Vec<u8> {
    fixtures::p3(
        b"blob-chunk-key",
        &[3; 40],
        &vec![fill; BLOB_CHUNK_BYTES],
        &[5; 16],
    )
}

/// The size of every sealed chunk: the envelope's fixed fields and one block.
fn sealed_len() -> i64 {
    sealed(0).len() as i64
}

async fn put(h: &Harness, pool: &Pool, blob: &str, n: u32, body: Vec<u8>) -> Reply {
    h.send_bytes(
        Method::PUT,
        &chunk_uri(pool, blob, n),
        Some(&pool.token),
        &[("Kodsync-Protocol", "2")],
        body,
    )
    .await
}

/// A chunk is a P3 envelope whose content is one block of `BLOB_CHUNK_BYTES`.
/// A shorter or longer block is refused, and so is anything not a P3 envelope.
#[tokio::test]
async fn a_chunk_is_a_p3_envelope_of_one_block() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &pool, &blob, 0, sealed(2)).await.expect(204);
    let short = fixtures::p3(
        b"blob-chunk-key",
        &[3; 40],
        &vec![1; BLOB_CHUNK_BYTES - 1],
        &[5; 16],
    );
    put(&h, &pool, &blob, 1, short)
        .await
        .expect_error(400, "invalid_request");
    let long = fixtures::p3(
        b"blob-chunk-key",
        &[3; 40],
        &vec![1; BLOB_CHUNK_BYTES + 1],
        &[5; 16],
    );
    put(&h, &pool, &blob, 2, long)
        .await
        .expect_error(400, "invalid_request");
    put(&h, &pool, &blob, 3, vec![1; BLOB_CHUNK_BYTES])
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_full_chunk_round_trips_and_is_listed() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &pool, &blob, 0, sealed(7)).await.expect(204);
    put(&h, &pool, &blob, 2, sealed(9)).await.expect(204);

    let got = h
        .send(
            Method::GET,
            &chunk_uri(&pool, &blob, 2),
            Some(&pool.token),
            &[],
            None,
        )
        .await;
    got.expect(200);
    assert_eq!(got.headers["content-type"], "application/octet-stream");

    let listed = h
        .get(
            &format!("/v1/pools/{}/blobs/{blob}", pool.id),
            Some(&pool.token),
        )
        .await;
    listed.expect(200);
    assert_eq!(listed.body, json!({"chunks": [0, 2]}));
}

#[tokio::test]
async fn a_chunk_of_any_other_size_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    // The last chunk of a file is padded too, so a short body would tell the
    // server the file's length.
    put(
        &h,
        &pool,
        &blob,
        0,
        sealed(1)[..sealed_len() as usize - 1].to_vec(),
    )
    .await
    .expect_error(400, "invalid_request");
    put(&h, &pool, &blob, 0, vec![1; BLOB_SEALED_BYTES + 1])
        .await
        .expect_error(413, "chunk_too_large");
    put(&h, &pool, &blob, 0, vec![])
        .await
        .expect_error(400, "invalid_request");
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM blob_chunks WHERE pool_id = $1",
            &pool.id
        )
        .await,
        0
    );
}

#[tokio::test]
async fn a_chunk_number_must_be_canonical_and_in_range() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    for bad in ["1024", "007", "-1", "x"] {
        let uri = format!("/v1/pools/{}/blobs/{blob}/chunks/{bad}", pool.id);
        h.send_bytes(
            Method::PUT,
            &uri,
            Some(&pool.token),
            &[("Kodsync-Protocol", "2")],
            sealed(1),
        )
        .await
        .expect_error(400, "invalid_request");
    }
    put(&h, &pool, &blob, 1023, sealed(1)).await.expect(204);
}

#[tokio::test]
async fn a_missing_chunk_is_not_found() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    h.send(
        Method::GET,
        &chunk_uri(&pool, &blob, 0),
        Some(&pool.token),
        &[],
        None,
    )
    .await
    .expect_error(404, "chunk_not_found");
}

#[tokio::test]
async fn a_chunk_write_needs_the_pool_protocol_header() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    h.send_bytes(
        Method::PUT,
        &chunk_uri(&pool, &blob, 0),
        Some(&pool.token),
        &[("Kodsync-Protocol", "1")],
        sealed(1),
    )
    .await
    .expect_error(409, "protocol_mismatch");
    h.send_bytes(
        Method::PUT,
        &chunk_uri(&pool, &blob, 0),
        Some(&pool.token),
        &[],
        sealed(1),
    )
    .await
    .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_token_of_another_pool_reaches_no_chunk() {
    let h = Harness::new().await;
    let mine = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &mine, &blob, 0, sealed(3)).await.expect(204);

    // Each route, with the other pool's token against this pool's path.
    let theirs = format!("/v1/pools/{}/blobs/{blob}", mine.id);
    h.get(&theirs, Some(&other.token))
        .await
        .expect_error(403, "pool_mismatch");
    h.send(
        Method::GET,
        &chunk_uri(&mine, &blob, 0),
        Some(&other.token),
        &[],
        None,
    )
    .await
    .expect_error(403, "pool_mismatch");
    h.send_bytes(
        Method::PUT,
        &chunk_uri(&mine, &blob, 1),
        Some(&other.token),
        &[("Kodsync-Protocol", "2")],
        sealed(4),
    )
    .await
    .expect_error(403, "pool_mismatch");
    h.delete(&theirs, Some(&other.token))
        .await
        .expect_error(403, "pool_mismatch");
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM blob_chunks WHERE pool_id = $1",
            &mine.id
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_request_without_a_session_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    h.send_bytes(
        Method::PUT,
        &chunk_uri(&pool, &blob, 0),
        None,
        &[("Kodsync-Protocol", "2")],
        sealed(1),
    )
    .await
    .expect_error(401, "token_invalid");
}

#[tokio::test]
async fn blob_bytes_count_toward_the_pool_quota() {
    let h = Harness::with_config(|c| c.pool_bytes = 2 * sealed_len()).await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &pool, &blob, 0, sealed(1)).await.expect(204);
    put(&h, &pool, &blob, 1, sealed(2)).await.expect(204);
    // Replacing a chunk of the same size grows nothing.
    put(&h, &pool, &blob, 1, sealed(3)).await.expect(204);
    put(&h, &pool, &blob, 2, sealed(4))
        .await
        .expect_error(507, "quota_exceeded");
    assert_eq!(
        h.sql_i64("SELECT bytes FROM pools WHERE id = $1", &pool.id)
            .await,
        2 * sealed_len()
    );
}

#[tokio::test]
async fn deleting_a_blob_frees_its_bytes_and_is_idempotent() {
    let h = Harness::with_config(|c| c.pool_bytes = 2 * sealed_len()).await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &pool, &blob, 0, sealed(1)).await.expect(204);
    put(&h, &pool, &blob, 1, sealed(1)).await.expect(204);
    let uri = format!("/v1/pools/{}/blobs/{blob}", pool.id);
    h.delete(&uri, Some(&pool.token)).await.expect(204);
    h.delete(&uri, Some(&pool.token)).await.expect(204);
    assert_eq!(
        h.sql_i64("SELECT bytes FROM pools WHERE id = $1", &pool.id)
            .await,
        0
    );
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM blob_chunks WHERE pool_id = $1",
            &pool.id
        )
        .await,
        0
    );
    // The freed room is usable again.
    put(&h, &pool, &blob, 0, sealed(2)).await.expect(204);
}

#[tokio::test]
async fn deleting_a_pool_takes_its_blobs() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    put(&h, &pool, &blob, 0, sealed(1)).await.expect(204);
    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect(204);
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM blob_chunks WHERE pool_id = $1",
            &pool.id
        )
        .await,
        0
    );
}

/// The client seals a chunk under a 44-byte key id: 4194504 bytes on the wire,
/// the envelope's fixed fields and the id around one 4 MiB block. The server
/// takes exactly that, whatever the id's length.
#[tokio::test]
async fn a_chunk_sealed_by_the_client_is_accepted() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let blob = b64u(&random::<16>());
    let sealed = fixtures::p3(&[1; 32], &[3; 40], &vec![9u8; BLOB_CHUNK_BYTES], &[5; 16]);
    assert_eq!(sealed.len(), 4_194_504);
    put(&h, &pool, &blob, 0, sealed).await.expect(204);
}
