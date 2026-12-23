#!/usr/bin/env bash
# Runs the Dart package's e2e tests against a real server on a scratch database, so the two halves
# are checked against each other rather than against their own reading of the spec.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
port="${KODSYNC_E2E_PORT:-18471}"
# Test-only: public half of the gate key. Its fixed seeds live in
# kodsync/test/e2e/e2e_test.dart and are not secret. Never reuse this key outside tests.
gate_key="uWe-ZGgap-PGvKoQdu4blMWBTN_OoriD2CnSspziZcYd9eKvV1WRLq8jHqLrjLmjPt4hUchHDOKWhFGTHXpJwNAZy4PTctldSTuY5pMyjxCRHwRDnireYLxRuPKomGOCV5ugOSOab45HcjjB3Zs6-PyHxbZaSXDh4YkwOUPWw2eg289l9NdnsDUgQ3UNOGfRvu-NGr3MwDyEo_lRedUz5-LU9OVT5UvuWL_U_DO_TTx9TuUJdsXJUo29n9UDDrAwZfp3RrzFMQcM0n7oWxFo3ITsSXCPCKV78AMZOp8TDvnXKHG__X-RfPsVcud-9GO_r8M8PXf6hZOFRDLDmejB1_hUGey8QaA2-Ht8kcvYmIliCp7bwUnQvFrDLSiyTASwiBxnL_e-tHNneavGaiY3AEwFxCfd6F5KvZ8bkGGpboWxfI2e-N-3ZasugGzuJtWzIPRqlyMiu1nl1KV-0mXpMhY_NtqQ_sJkeDGSDxpLSn2tJ9lrOMSjBqli4r45p7GOA7BOcnhCimgoeD9Jv9yBHo4kVty6-LvVHH6jTzQtusAZrDbMytNdf4EBrr-1sFOBwWMukz4CUsk_MSmloa2Irhr9AgmnAC_5ijcr7Mp4J9EMKF_uYh3wCq3nd5BAHF1qOBnghW8VJKvxVxEUvwB9SeOofMo3NNtR9Tz3KPBbZEGYSQhmrf2WE6WQ6ZOCnf1YzI1wwAx7AQ4O7V1QSj0534qushwrxHUbWv0LTVwwlLF7J60IAd9l6wTRIbNP91LcxiwznCwPJIUd4Mn4KY7nZ69KfJmA8i1mAUxvc4cna4WOxD1RNo150pY7l37MR9j-SkcqAS7mreht5fgrnfFqdM_TIGczS7DswfuhY8EgveJb4HiWvgslvKqx1h09gNA_CIbkvgIXeOTF6op8yataA662xB3MQYruz6fhAmmWBb0XgzAZnQCU3C0DMjAyEhOhOmjf4rh5zh6I9LXv_IDA35DN1s4EJtPQBPaHHe_wXvT7DWaBgifhU4Rp6UtiMlY88qyuObk2qaGkhq51aO6aipZoF0Wo9Sm7Zr7f9Z5Neb6Uya9WzyQL23CETUrCz8JwhyM2_68-qm1nk-JB-mBykKdW4dmYwLyU1LBwrX-Omaga_A1T4MxDEguOLH6SQfAhhu9ZL2d1lZI933NZrdKYx01ktu15ac05rhl6-FjAbkD0NUGnsdJwXqS2dCl7jStSrVxMEu23UguJb5DGJVq74G3Ltrwg-au5-IIm3A98QEbKu9DSPNCwM1RRl0GJ-dN8TLBkmhONzhpRK01nfsinLuWByHGNVJzRClgh1hblze413wP370GyeDW0BWV4KbsRUlNSk8Uq2oNmWZTL-4PZd5jQE_-M7zeLTAkS_e0NFEUUAB2md3kXcnpypSAxJrBUxYpcM22KBl6FCzx7Rbad-cKrHzln-jgpWyJhwoMrn6LoZfvbtOWe5gVRswYpULj0-qNH7XlAM6DTycJH2NmjpiJ1X_8SiU6xbdr5NKBzBBEqKNAMfGi-3pP-7a2dYAsEVRbsTjBnOCo9NEW8atadaZOjocQDxvTpBcxIeJfyGjuLcJF7QaLRIn91oU9ObsWRsGRqX6n8bXEWT-JlHDdKi49mvWhTGxUOInUM-nXQZebwceiX9ixiGs6ZK69_uo3KhJ3XiLsGkydu04q3cF1dfCU-8xsxz5HTqMqUaE6LV2Sff7nhuquEbZ8ulGLV9ZxqFtRVwLE3uHBltdm5rA-alpmRX-c2R2p7gTshDJjc3_Dks-EywgmiicCAfMdqRlqjwnXXa9QeXVVwAflThN6pnpNvAKNr5KAt03u8KqcW1EwjDfPN6yh2FcF1nmNJe0B4LgqIUYJpWXuqezN4aP634zkl9hUHX5bO02fygwicsQQn9uEPio3H5XJVow-N0xuu_6C8IJj9YSAWFdP6Nh_Jg4ReRjox9ZOqPZBFAZ7FRSDO-A5Qa7LrNSA8uZ2HJQWAASZkUqRtGsts0gKibFvwLNbc0vhR-J8faovjXlaixmYbKR8QvdrX7htKPAzwnf9GCUSJrQT3-2gCrvXwllID_kp6IzxVZUynHScOjW95U6hKweOz8nFGjlQJV5tk8GpjsSZkNovQHJpdzKbyLlF25JJo-B9b4TT4XPj5LVnNzL-WvuF5KCMkLiOR6yVrpWH0NXMHfTrGg5PeB22NLYjplWswUVH83ks6t0BvBsVWi1-uNLJJMeef8R5gABPhix8my4D21nruyLhKHeXPEqqqzQWGoTMjzVQJ-1nJBI-4t0rQZdzSsfrHS8USgTYFenI0C2Ibrg6cKhNOTJVnMALMGuywzmUhNfHVdOfQJo-dmpnnRQxF_Sg3JVxHd6Cd2vE3CS_9RsIuom14b_rHVQIMD6MG63dmdEhmTvXl26wv5ScooS0t6b-9jBzIYx1XX8kqq6q0ieh7QCUe83GvnVcwKJEwgxNDVzBzGVPKzBce6wSTcta0yEOEDoe9nmDzNpPCUeLElGoQ5VCP3bouL6iWU9ENOSpT32KdGdDEHk2gR9EEj3b6B_g7YUb6QJqFnBLZUdComWi17t8JmdT7aTHD4qwBg5okxygukkFmBbWDE8n39hc52hugHMrjfjj4pra2MMTStHAOMVnh1wUN60vGjfV847QmbhJOgUcaZ8SrG7rJWZSNjCqnJV8vVBuy2mbMNV6i-moRCSICQJgxN194baC8w8LbXpf3AIopZfz0MO2_TXZ_x2uY-ofKCdn95Ja3bhW0H2iuh0G0VtVb8PysMmx1oZsK5jg3EmKbNhQRx4NDo6IBpX3LDsOnDkruMnoKKQsoK2mffttpDFkTfkMHAxozQtLTqTXzyVfId8ZFbBmNMiRCpZ3CGP7SjxPTSG4Qgs7wmPXuRX9ZvuBDM1V4-XQwkThfa8upJQu-MnQLRQv3RtVvaC13Ywl1xAf0KxG-ChS_zvfKT2w3Jcq-LbBKIIQDLtVw6c5CxFPvNUFKtZ0QqwJH_CSCYRZrZokLQiKofQLGp4KRAJbV4giJcTyOEM96s1H5ql-NL2vNTZZkodKJTowJ4AL4aSmbbky7FWHj4VZUx7p5YXtQD0CP9Zc42Xj2rn0Y1P4rdEW3MxcCOuwyMpm65v0QzGQc_AUkdAYTqoJUayjL8aeTsA_rVQHuuiKyjkk_XXjk4XNxa7qFNQSBd7l4GFy0KKZqQF8IM8_64ICb_yB6ZAyP9ZS3cAB3s4FRMORO120-uzB82Du82w2uilvD00tMUto2gBGJW2S4XB0MkvG81ZBLOpwlnu4MkLyt1Nm94Z_9cWE76vIzUf6g7hI90VaTvt5DjiBey3DJwb2ObWDbIiCtiPzLeDK3OeE5AHgc3XpU0pyompRLNTn3r1eV0AJ8q-yVzJf02av61adz77Bjo3IdflNwRaA9QFNDmZ-K0ivJM9qUR31dPPt5B0j_xcH3xY-kNGoQX9MV"
work="$(mktemp -d)"
pids=()

# shellcheck disable=SC2329 # Invoked by the EXIT trap below, which shellcheck cannot see.
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  # CI runners have no trash command; the scratch directory is ours alone and is left for the runner.
  if command -v trash >/dev/null; then trash "$work"; else echo "trash not found; left $work"; fi
}
trap cleanup EXIT

(cd "$root/server" && cargo build --locked --quiet)

# start <name> <port> [VAR=value...]
start() {
  local name="$1" p="$2"
  shift 2
  env KODSYNC_ADDR="127.0.0.1:$p" \
    KODSYNC_DATABASE="$work/$name.db" \
    KODSYNC_RATE_LIMITS=off \
    KODSYNC_RECOVERY_WAIT_HOURS=0 \
    RUST_LOG="${RUST_LOG:-warn}" \
    "$@" \
    "$root/server/target/debug/kodsync" >"$work/$name.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:$p/healthz" >/dev/null 2>&1; then return; fi
    sleep 0.2
  done
  cat "$work/$name.log"
  exit 1
}

# front <name> <plain port>: ends TLS in front of a server, as the bundled proxy does, since the
# package speaks https only. Sets front_url to the https URL; the certificate lands in $work.
front() {
  local name="$1" p="$2"
  (cd "$root/kodsync" && exec dart tool/tls_front.dart "$p" "$work/$name.pem") \
    >"$work/$name-front.out" 2>"$work/$name-front.log" &
  pids+=($!)
  for _ in $(seq 1 100); do
    front_url="$(head -n 1 "$work/$name-front.out" 2>/dev/null || true)"
    if [[ -n "$front_url" ]]; then return; fi
    sleep 0.2
  done
  cat "$work/$name-front.log"
  exit 1
}

start open "$port" KODSYNC_OPEN_POOL_CREATION=true
front open "$port"
open_url="$front_url"
# The gated server's origin is its front's, which only exists once the front listens.
gated_plain=$((port + 2))
front gated "$gated_plain"
gated_url="$front_url"
start gated "$gated_plain" KODSYNC_ENTITLEMENT_KEYS="photos=$gate_key" \
  KODSYNC_PUBLIC_ORIGIN="$gated_url"

status=0
(cd "$root/kodsync" &&
  KODSYNC_E2E_URL="$open_url" \
  KODSYNC_E2E_GATED_URL="$gated_url" \
  KODSYNC_E2E_CA="$work/open.pem" \
  KODSYNC_E2E_GATED_CA="$work/gated.pem" \
  dart test -P e2e "$@") || status=$?
if [[ $status -ne 0 ]]; then
  for name in open gated; do
    echo "--- $name server log ---"
    tail -n 50 "$work/$name.log"
    echo "--- $name TLS front log ---"
    tail -n 20 "$work/$name-front.log"
  done
fi
exit $status
