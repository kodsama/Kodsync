# Kodsync server

<img src="../docs/brand/mark.svg" alt="" height="64" align="right">

The sync server for Kodsync pools. It is zero-knowledge: it stores public
keys, sealed bytes and the counters it needs to order and limit them, and it
verifies ML-DSA-87 signatures over server challenges. It never derives or opens anything. The contract is [`docs/protocol.md`](../docs/protocol.md); the
field-level reference is `openapi.yaml`, served at `/openapi.yaml` with Swagger
UI at `/docs`.

## Build and run

```sh
cargo run --release                    # listens on 127.0.0.1:8080
cargo test                             # integration tests, each on its own temp SQLite file
tool/test-postgres.sh                  # the same suite on Postgres (see Several processes)
```

Docker:

```sh
docker build -t kodsync .
docker run --rm -p 127.0.0.1:8080:8080 -v kodsync-data:/data \
  -e KODSYNC_PUBLIC_ORIGIN=https://sync.example.com kodsync
```

The image's health check runs `kodsync healthcheck`, which asks `/healthz` on `KODSYNC_ADDR`
and exits 0 only for `200 ok`. The image has no shell or curl to ask it any other way.

The image is distroless and runs as a non-root user. The database lives in the
`/data` volume. The image serves plain HTTP with no TLS and no per-connection limits at the
edge: run it on loopback only, as above, and put the bundled proxy (see "Deploying with TLS")
in front of it on any public address.

## Settings

All from the environment. A bad value stops the server at start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `KODSYNC_ADDR` | `127.0.0.1:8080` | Listen address. The image sets `0.0.0.0:8080`. |
| `KODSYNC_DATABASE_URL` | unset | `postgres://...` or `sqlite://...`. Chooses the backend. Unset, the SQLite file of `KODSYNC_DATABASE` is used. A URL of another scheme refuses to start. |
| `KODSYNC_DATABASE` | `./kodsync.db` | SQLite file, used when `KODSYNC_DATABASE_URL` is unset. Created on first start. The image sets `/data/kodsync.db`. |
| `KODSYNC_DATABASE_URL_FILE` | unset | Path to a file holding the same URL as `KODSYNC_DATABASE_URL`, trimmed. Use it when the password must stay out of the environment; see Secrets. Setting both variables refuses to start. |
| `KODSYNC_ADMIN_TOKEN_FILE` | unset | Path to a file holding the admin token, at least 32 characters after trimming, with at least 16 different characters. Unset turns the admin routes off (`404`). A short or repetitive token refuses to start. |
| `KODSYNC_TRUST_PROXY` | `false` | Read the client address from the last entry of the last `X-Forwarded-For` header, when that entry is an IP address and the connection comes from loopback, a private IPv4 range or an IPv6 unique local address; otherwise use the socket address. Only behind a proxy that sets it. On a public address the server logs a warning at start. |
| `KODSYNC_API_DOCS` | `false` | Serve `/openapi.yaml` and `/docs`. Off by default; set `true` to enable. The docs page loads pinned Swagger UI from jsDelivr. |
| `KODSYNC_RATE_LIMITS` | `on` | `off` turns every rate limiter into allow-all and logs a warning at start. On a non-loopback `KODSYNC_ADDR` or `KODSYNC_ADMIN_ADDR` it refuses to start: the limits also bound admin token guesses. For end-to-end runs from one address. Any other value refuses to start. |
| `KODSYNC_POOL_BYTES` | `268435456` | Sealed bytes one pool may hold. One device may hold half of it on the shared paths (`wraps/`, `offers/`, `clock/`, `recover/`, `blobs/`). |
| `KODSYNC_ENTITLEMENT_KEYS` | unset | `app=key,app=key`: public keys (base64url; raw ML-DSA-87, 2592 bytes) of app backends that sign entitlement tokens. Set, pool creation needs a token, see `docs/protocol.md`. Unset, creation needs `KODSYNC_OPEN_POOL_CREATION`. A malformed entry refuses to start. |
| `KODSYNC_PUBLIC_ORIGIN` | unset | Canonical origin of this server, `https://host[:port]`, with no path, query, user or uppercase. `http://` refuses to start. Required on a public `KODSYNC_ADDR`: a server that has none refuses to start there, since sign-ins are bound to this origin and the Host header is not trusted. Unset is accepted only on a loopback address (development), where the https origin of the request's Host is used. Entitlement tokens must name it as `aud`. Required when `KODSYNC_ENTITLEMENT_KEYS` is set; startup fails otherwise. Compose requires it: `docker compose` stops when it is unset. |
| `KODSYNC_OPEN_POOL_CREATION` | `false` | `true` lets anyone create pools while `KODSYNC_ENTITLEMENT_KEYS` is unset; on a non-loopback `KODSYNC_ADDR` it refuses to start without the keys. Otherwise pool creation answers `403 pool_creation_closed`. The server logs its pool creation mode at start. |
| `KODSYNC_MAX_CHALLENGES` | `100000` | Live challenges at which `POST /v1/challenges` answers `503 server_busy`. |
| `KODSYNC_MAX_OFFERS` | `20000` | Live offers at which a new offer answers `503 server_busy`. |
| `KODSYNC_MAX_POOLS` | `1000` | Pools at which pool creation answers `503 server_busy`. `0` is no limit. Bounds the disk pools can fill (256 MiB each by default). |
| `KODSYNC_MAX_CONCURRENCY` | `512` | Requests in flight. A request past it answers `503 server_busy` once its body is read (at most 10 seconds); it is not queued. |
| `KODSYNC_MAX_CONNECTIONS` | `1024` | Connections open at once. Past it the accept loop waits for one to close, so new connections queue in the kernel's backlog. A server with no proxy in front needs this bound; behind the bundled proxy it sits under the proxy's own limits. |
| `KODSYNC_PEERS` | `false` | Opt-in for the peer features: rendezvous (`/v1/rendezvous/{topic}`) and the WebSocket relay at `/v1/relay/{token}`, which pairs two peers that cannot reach each other directly. The relay copies their bytes, opaque, so enable it only when you accept that. Off, those routes answer `404` and `/v1/meta` has no `relay`. Each pairing is capped at 64 MiB and 10 minutes; a listener waits 60 seconds for a dialer; a site may hold 4 relay sockets (IPv6: per /48). Compose passes it through, default off. |
| `KODSYNC_MAX_RELAY_PAIRINGS` | `64` | Relayed pairings open at once. Past it a dialer gets `503 server_busy` before the upgrade. Waiting listeners are capped at four per allowed pairing, and a listener past that gets `503 server_busy` before the upgrade. |
| `KODSYNC_MAX_CHALLENGES_PER_ADDRESS` | `200` | Live challenges per address (IPv6: per /48, so one site's /64s share it). Past it that source's `POST /v1/challenges` answers `503 server_busy`. |
| `KODSYNC_MAX_OFFERS_PER_ADDRESS` | `200` | Live offers per address (IPv6: per /48). Past it that source's new offer answers `503 server_busy`. |
| `KODSYNC_MAX_OFFER_BYTES` | `268435456` | Bytes of live offer files the server holds (256 MiB). Past it an offer write answers `507 quota_exceeded`. Each offer is at most about 97 KiB, so this bounds the table by bytes as `KODSYNC_MAX_OFFERS` bounds it by count. |
| `KODSYNC_MAX_OFFER_BYTES_PER_ADDRESS` | `16777216` | Bytes of live offer files per address (IPv6: per /48), 16 MiB by default. Past it that source's writes answer `507 quota_exceeded`. Concurrent writes from one source may overshoot by the bytes in flight. |
| `KODSYNC_MAX_DEVICES_PER_POOL` | `32` | Devices a pool holds at once: its members, the invited, the kit, and each removed device that still holds bytes on the server. A removed device's slot frees once its files are deleted. Past it the chain's adds are not admitted, so the device gets no key and cannot sign in. The default leaves room for a family or team pool with invitations pending. A recovery is not capped, so a lost device can be replaced in a full pool. A kit admits one device, but any member may make a new kit, so recoveries can take a pool past the cap by one device per recovery wait. |
| `KODSYNC_ADMIN_ADDR` | unset | Listen address for the admin routes alone, for example `127.0.0.1:8082`. A non-loopback address refuses to start unless `KODSYNC_ADMIN_ALLOW_PUBLIC_BIND=true`. The public listener never serves `/admin`. Unset, the admin routes do not run at all, and a token in `KODSYNC_ADMIN_TOKEN_FILE` is then ignored, with a warning in the log. The compose file sets `172.30.250.2:8082`, the sync service's address on the `front` network, with that opt-in, and publishes no host port for it. |
| `KODSYNC_ADMIN_ALLOW_PUBLIC_BIND` | `false` | `true` lets `KODSYNC_ADMIN_ADDR` name a non-loopback address. The admin routes take their token over plain http, so without this the server refuses to start with such an address. Set it only for an address that no peer but the proxy can reach, as the compose file does. A wildcard address (`0.0.0.0`, `[::]`) would answer on every network the container joins, so the server refuses to start with one. |
| `KODSYNC_MAX_BODY_BYTES` | `268435456` | Request body bytes held at once, across all requests (256 MiB). A request past it answers `503 server_busy`. Keep it, with the pool and database memory, under the container limit. |
| `KODSYNC_MAX_BODY_BYTES_PER_ADDRESS` | `8388608` | Request body bytes held at once per site (IPv6: per /48), 8 MiB by default. A body holds budget only for the bytes it has sent. Past it that source's new request answers `503 server_busy`. |

Entitlement tokens: `exp` is at most one hour after issue. A token is not single-use. Until `exp` it can be replayed, but it only creates its own pool id, once (a second create is `pool_exists`), on its own app and server origin.

A server that binds a non-loopback address with `KODSYNC_OPEN_POOL_CREATION=true`
and `KODSYNC_ENTITLEMENT_KEYS` unset refuses to start, since anyone could then
create pools. Set the keys or bind a loopback address.

Everything else is a constant: a pool file at most 8 MiB, a feed segment at most
8 MiB, a chain entry at most 20 KiB, offers open for 15 minutes, session tokens
3600 s, challenges 60 s. A JSON body over 1 MiB answers
`413 body_too_large`.

Budgets. A file costs at least 1 KiB of the pool's byte limit (`KODSYNC_POOL_BYTES`).
Two more limits apply inside it:

- A device id holds at most half the limit across its own files: its feed segments and its
  files under `wraps/`, `offers/`, `clock/`, `recover/` and `blobs/`. A member's removal of
  another device still in the pool is not refused for this budget; further removals of the same
  device in one segment pay. A device removing itself pays like any other write, so a sybil
  cannot exempt itself.
- A write that applies no chain entry stops at three quarters of the limit. The last quarter
  is kept for chain entries, so a removal is not refused for quota while other writes fill
  the pool. Only chain entries that apply count: an entry that verifies but changes nothing earns
  no more room than no entry, and so does a recovery file that is not a start or complete the
  pool applies. Writes that apply chain entries, recovery files included, may use the whole limit.

The budgets are per device id, and `KODSYNC_MAX_DEVICES_PER_POOL` bounds how many ids adds
admit, so adds hand out at most that many budgets; a recovery admits its id even past it. The
pool's limit bounds the bytes whatever the number of ids. A delete
frees what its file was charged. A file written before the 1 KiB minimum was charged its
length, so deleting it frees up to 1 KiB more than it counted, and the count stops at zero.
Files written before the budgets were added count against no device.

Upgrade note for migration 0019. Its `pool_keys` backfill holds only the keys devices had
when the migration ran. A key a device rekeyed away before that is not recorded, so a new
device could claim it. Replaying every feed at upgrade to rebuild the set was not worth it.

Upgrade note for migration 0022. Keys recorded before it have no owner, so no rekey may take
them, including the device's own earlier keys. Current keys get their owner at upgrade.

Upgrade note for migration 0020. It drops the pool's owner column, its owner seq and the table
of waiting chain entries. The server no longer records an owner: a pool's members keep the
authority they have, and the owner a pool recorded before is not kept.

Each device may make 2048 file writes a minute in each pool it belongs to. The server verifies each
chain entry of a segment, so each one counts as a write too. A device past it answers
`429 rate_limited`. An address may write 40 offer files an hour (one
pairing writes four) and make 60 relay connects a minute (per /48 for IPv6). It may ask 60
challenges and 30 sign-ins a minute. Per /48 for IPv6, it may create 10 pools an hour and 20 a
day, and send 300 requests a minute with a session token that fails. A pool creation counts
before its token and chain are checked, so refused ones count too.

Rate limits are per address, with IPv6 clients counted by their /64. Challenges and
sign-ins also count per /48, at ten times a /64's budget, so one site's /64s cannot
multiply theirs. The challenge and offer tables share their per-source cap by /48, so one
site's /64s cannot take a share each. The app reads a request body (up to 1 MiB, or 8 MiB for a pool file, within 10
seconds) before it checks these limits, so a refused request has already cost its body.
The bundled proxy sends `nosniff`, `Referrer-Policy: no-referrer` and HSTS on every answer. It also limits sign-in and recovery requests to 5 a second per address,
with bursts of 30, and every other route to 50 a second, with bursts of 100. Refused
requests answer `429`; see "Limits at the edge".
Failed admin logins are limited to 10 a minute per address, per /48 for IPv6. On Postgres the same
limits count across every process on the database.

`RUST_LOG` sets the log level (default `info`). The app logs no addresses, ids or
request contents. The bundled proxy logs one line per request (time, status, method,
response size, duration), with no address or path. Its limit refusals are not logged
at the default level.

## Secrets

A secret can come from the environment or from a file. The `*_FILE` variant
reads the value from the path it names, which is how Docker secrets arrive:
`KODSYNC_ADMIN_TOKEN_FILE` and `KODSYNC_DATABASE_URL_FILE` read files. The Compose
file mounts `./secrets/sync` at `/run/secrets` in the sync service, and
`./secrets/postgres` in the Postgres service, both read-only. Each service sees only
the files it reads.

The compose file reads only files: `docker inspect`, the process environment and shell
history then do not show the password. Local runs take the plain variables instead
(`KODSYNC_DATABASE_URL`; `../tool/dev-server.sh` sets `KODSYNC_DATABASE` to a scratch file); compose does not.

Ownership matters as much as the mode. A bind mount keeps the host's owner, so each
container must own what it reads: the sync service runs as uid 65532, and the proxy's
master process runs as root with its capabilities dropped to the three it needs.

```sh
mkdir -p secrets/sync secrets/postgres secrets/tls
# Use hex for the password: base64 characters (/, +, =) break the URL.
pw=$(openssl rand -hex 32)
printf '%s' "postgres://kodsync:$pw@postgres:5432/kodsync" > secrets/sync/database_url
printf '%s' "$pw" > secrets/postgres/postgres_password
sudo chown 65532:65532 secrets/sync/* && sudo chmod 400 secrets/sync/*
chmod 600 secrets/postgres/postgres_password
```

The TLS key comes later, in "TLS proxy", with its own `chown`.

`../tool/serve.sh` checks these owners before it starts the stack. For any file that is
wrong it prints the `chown` and `chmod` to run. A mode of `600` owned by the operator
is unreadable to uid 65532 in `sync` and to the proxy's root once the capability is
dropped, so the stack fails to start. Docker Desktop for macOS may present bind-mounted
files with other owners; the check reads the host owner, so confirm the first start in
the logs.

The database URL file must hold the same password as `postgres_password`.

## Several processes (Postgres)

Set `KODSYNC_DATABASE_URL=postgres://user:password@host:5432/kodsync` and every
process that serves the same pools points at the same database. SQLite stays the
default for one process; a SQLite file must not be shared by two processes.

What the processes share, through the database:

- Every write. Writes to one pool take an advisory lock on that pool, so its files
  and quota stay exact across processes. Writes that check a server-wide cap (pool
  creation, offers) take one server-wide lock, but the count they check is the cached
  one described below.
  Writes to different pools run in parallel. SQLite has one write lock for all.
- Rate limits: one counter per client key and limit, in the `rate_windows` table.
  The key is an HMAC-SHA512 of the address, under a random secret that every process
  reads from `server_secrets`, so no row holds an address. The secret is in the same
  database: a full copy of it lets anyone test a guessed address against the rows.
- Maintenance: a sweep takes a session advisory lock. A process that finds the lock
  taken skips the round; the sweeps of the other processes do the work.
- Schema: migrations run at start, under the migrator's own lock, so processes may
  start together.

What each process keeps for itself, and what to set the same everywhere:

- The relay pairs listeners and dialers in memory. Two processes behind one address do not pair with
  each other, so run one process when `KODSYNC_PEERS=true` is on, or route every request for a relay
  token to the same process.
- `KODSYNC_MAX_BODY_BYTES`, `KODSYNC_MAX_BODY_BYTES_PER_ADDRESS` and
  `KODSYNC_MAX_CONCURRENCY` count per process. With N processes the server admits about N times the value.
- `KODSYNC_MAX_CHALLENGES`, `KODSYNC_MAX_OFFERS`, `KODSYNC_MAX_CHALLENGES_PER_ADDRESS`,
  `KODSYNC_MAX_OFFERS_PER_ADDRESS` and `KODSYNC_MAX_POOLS` count the
  rows of the database, read at most once a second per process, so a cap can be
  overshot by about one request per process in that second. Each process keeps its own
  count, on Postgres too. A request that takes a slot and then fails gives it back in
  the process that took it; the other processes keep the slot until their next count.
- `KODSYNC_ENTITLEMENT_KEYS`, `KODSYNC_PUBLIC_ORIGIN`, `KODSYNC_OPEN_POOL_CREATION`, `KODSYNC_TRUST_PROXY`, `KODSYNC_POOL_BYTES`
  must match on every process, or the processes disagree about who may create
  pools and how full a pool may get.
- `KODSYNC_ADMIN_TOKEN_FILE` must hold the same token on every process if the
  dashboard is to work through any of them.

Moving from SQLite: migrations run at start. No tool copies pools from SQLite to Postgres, and none is planned yet. To
move, point the processes at an empty Postgres database and create pools there
afresh. Pools on the old SQLite server stay there until that server is retired.

CI runs the suite on Postgres 19, the version in `docker-compose.yml`.

Moving Postgres to a new major version: a data directory from one major version does not
start under another. Before switching the image, dump the database with the old version
(`docker compose exec postgres pg_dump -U kodsync -Fc kodsync > kodsync.dump`), stop the
stack, move the old volume aside, start the new image on an empty volume and restore with
`pg_restore -U kodsync -d kodsync`. The compose file mounts the volume at `/var/lib/postgresql`,
where Postgres 18 and later keep data, under `<major>/docker`. See
[docs/security.md](../docs/security.md).

Tests: `cargo test` runs the suite on SQLite. `tool/test-postgres.sh` runs the same
suite with `KODSYNC_TEST_BACKEND=postgres`, against `KODSYNC_TEST_POSTGRES_URL` if
set, else a scratch local cluster, else a Docker container pinned by digest. With
none of those it prints `SKIP` and exits 0. Under `CI=true` the same case exits 1, so
CI cannot pass with the Postgres leg unrun. The multi-instance tests in
`tests/postgres.rs` run only on Postgres; without a server they print a skip line.

## Deploying with TLS

`docker-compose.yml` runs the server behind nginx, which terminates TLS, and a Postgres 19
service the server stores its data in. A public server runs Postgres; SQLite is for local,
test and small private use. Compose puts the server on two internal networks: `front`, shared
with the proxy alone, and `data`, shared with Postgres. The `front` subnet is `172.30.250.0/24`, fixed
so the admin listener can bind the server's address on it; change both if that subnet is taken on the host. Neither has a route out, so the server
cannot make outbound connections. Compose sets `KODSYNC_TRUST_PROXY=true` because nginx sets
`X-Forwarded-For` to the client address it sees. The server defaults to `false`, so a
deployment without a proxy in front never trusts that header. Compose has the API listen on
the server's `front` address alone, so Postgres, on `data`, cannot reach it to send the header.
Do not publish port 8080 of `sync`: a published port lets clients send the header directly.

### TLS proxy

The proxy offers TLS 1.3 only, with one key exchange group (`MLKEM1024`, ML-KEM-1024,
FIPS 203), one signature algorithm (`mldsa87`, ML-DSA-87, FIPS 204) and one cipher
suite (`TLS_AES_256_GCM_SHA384`). The policy is in `proxy/default.conf.template`. nginx
needs OpenSSL 3.5 or later; the pinned image is built on Debian trixie. Clients that do
not offer ML-KEM-1024 or verify ML-DSA-87 cannot connect.

No public CA issues ML-DSA-87 certificates that the clients here trust, so the operator
makes one. Put a CA the clients trust in their `SyncConfig` trust anchors, issue a server
certificate from it with the same key type, and place the two files in `./secrets/tls`.
`-newkey ML-DSA-87` needs the OpenSSL 3.5 binary. On macOS the system `openssl` is
LibreSSL; use the one from `brew install openssl@4`.

```sh
openssl req -newkey ML-DSA-87 -noenc \
  -keyout secrets/tls/privkey.pem -out secrets/tls/req.pem -subj "/CN=sync.example.com"
# Sign req.pem with your CA as a server certificate for sync.example.com, with
# subjectAltName=DNS:sync.example.com, and write it to secrets/tls/fullchain.pem.
# Anything that signs with ML-DSA-87 works: OpenSSL 3.5 or later, or a private CA
# tool that supports it.
sudo chown root:root secrets/tls/privkey.pem && sudo chmod 600 secrets/tls/privkey.pem
```

Rotate the certificate by replacing both files and restarting the proxy. The private key
stays on the host, owned by root and mode 600. The proxy's root master reads it, and no
other host user can. There is no revocation path for the server key: a leaked key means
a new certificate, and clients with the old trust anchor must be updated.

### Start

Set `KODSYNC_DOMAIN` to the public name, point DNS at the host, open port 443, create the
secrets (see "Secrets"), then:

```sh
KODSYNC_DOMAIN=sync.example.com \
KODSYNC_PUBLIC_ORIGIN=https://sync.example.com \
KODSYNC_ENTITLEMENT_KEYS="notes=<key>,photos=<key>" \
docker compose up -d --build
```

### Limits at the edge

The proxy bounds what reaches the app, per source address (IPv6: per /64):

- 64 open connections per address and 2000 on the whole listener. Refusals are `429`.
- Sign-ins and recovery: 5 requests a second, bursts of 30. Every other route: 50 a second,
  bursts of 100.
- Request bodies pass to the app as they arrive, so its body budget sees every byte. Bodies
  are capped at 1 MiB, and at 8 MiB for a pool file. The app then holds a file to its
  4 MiB plus envelope.
- Headers, bodies and idle keep-alive connections time out after 10, 15 and 10 seconds.
- Requests whose Host is not `KODSYNC_DOMAIN` answer `421` at the proxy and never reach the sync server.
- Container logs rotate at 10 MB, three files per service. The proxy logs no address or
  path.

The proxy cannot stop a flood of new connections from many addresses at the application
layer, since a TLS handshake comes before any request. Run the host rule on the host,
before Docker's NAT:

```sh
sudo server/tool/edge-firewall.sh
```

It caps new HTTPS connections at 5 a second per IPv4 address and per IPv6 /64, burst 20.
Docker publishes ports past ufw, so the rule goes in `DOCKER-USER`. The rules are not
persisted: run the script again after each boot. On the author's Apple M3, one full
handshake costs the server about 4.6 ms of CPU (about 215 a second per core, before TLS
record and nginx overhead); measure the figure for your own machine with `openssl s_time -new`
before you set a ceiling. A botnet larger than that ceiling is for the network provider to
stop, through scrubbing or a CDN in front. No app setting does it.

Behind a load balancer or CDN, nginx sees the balancer's address for every client, so all
clients share one budget. Add `set_real_ip_from` with that balancer's address range,
`real_ip_header X-Forwarded-For` and `real_ip_recursive on` to the proxy's template, and
only with that range. Nothing in the bundled setup does this for you.

Operators can watch the proxy's counters on the loopback listener (`/nginx_status`, see
"Admin dashboard"). To close pool creation or peers during an attack, set
`KODSYNC_OPEN_POOL_CREATION=false` or `KODSYNC_PEERS=false` in the environment and run
`docker compose up -d sync`, which restarts only the sync service.

### Check

With the proxy running and a CA file that signed its certificate, check the policy with
OpenSSL 3.5 or later:

```sh
openssl s_client -connect sync.example.com:443 -CAfile ca.pem -verify_hostname sync.example.com \
  -tls1_3 -groups MLKEM1024 -sigalgs mldsa87 -ciphersuites TLS_AES_256_GCM_SHA384 </dev/null \
  | grep -E 'Negotiated TLS1.3 group|Peer signature type'
```

A client that offers only `X25519MLKEM768` or only ECDSA must fail the handshake.

Without a domain, `KODSYNC_DOMAIN` defaults to `localhost`. Rate limits are off in tests
only: `KODSYNC_RATE_LIMITS=off` is for a stack checked from one address and never belongs
in production. Without the compose file, any TLS proxy works the same way if it applies
the same policy.

Do not enable `TRUST_PROXY` when the server is reachable without the proxy. The header
is read only from a connection on loopback or a private network, so a client on a public
address cannot pick its own, but a client on the same private network could.

## Recovery kit packages

A recovery kit's sealed package (366 bytes, a P3 envelope) travels inside the pool's
kit chain entries: the genesis entry, and each kit change. On acceptance the server
indexes it by the kit's id, one row per pool. `GET /v1/kits/{kitId}` is public and
rate limited to 120 a minute per address. A kit change replaces the row, so the
retired kit id answers `404 kit_not_found`. The row goes with the pool. The server
never opens a package.

## Backups

With SQLite, the whole state is one file in WAL mode. Copying the file while the
server runs can miss the `-wal` file. Use SQLite's online backup:

```sh
sqlite3 /data/kodsync.db ".backup '/backups/kodsync-$(date +%F).db'"
```

Restore by stopping the server, putting the backup at `KODSYNC_DATABASE`
and starting it. With Postgres, use `pg_dump --format=custom` and restore with
`pg_restore` into an empty database, with every process stopped. The file holds only public keys and sealed bytes, but session
token hashes and offers are in it too, so keep backups private.

## Folder listings

A folder listing names at most 16384 entries, one level down. A folder past that answers
`413 listing_too_large`, so a listing's size does not grow with the pool. Clients list one
device's feed, which grows by one name a segment, far below the cap. A listing is charged to the
reader's byte budget for its names before they are read, as a file read is. A listing refused as
too large is charged the names it counted.

The recovery kit names its files under `recover/` by their bytes, so it could fill the folder. It
may add one only while the folder holds fewer than 8192 files, half the listing cap, and members
can still list it and see the start they may veto. It writes no countersign. Members name their
countersigns by their bytes too, so no writer may add one once the folder holds 16384 files.

## Admin dashboard

The public proxy route hides the dashboard and its API: `/admin` and `/admin/*` return `404`
unless `KODSYNC_ADMIN_PUBLIC=true` is set for the `proxy` service. The default keeps them
off the internet. To reach them, open an SSH tunnel to the host and use the loopback listener
that compose publishes on `127.0.0.1:8081`:

```sh
ssh -N -L 8081:127.0.0.1:8081 you.example.com   # on your machine, keep it open
# then open http://localhost:8081/admin
```

The admin routes listen on `KODSYNC_ADMIN_ADDR` (`172.30.250.2:8082` in the compose file), an address
on the `front` network, which only the proxy reaches. Postgres, on `data`, cannot. The public port never serves an admin route, so a client that reaches
port 8080 directly gets `404`, and without `KODSYNC_ADMIN_ADDR` no admin route runs at all.
The shell (`/admin` and `/admin/app.js`) is served on that listener without a token: it holds
no data, and the JSON API under `/admin/v1/` needs the token. The loopback listener serves `/admin`, the health route
`/healthz` and nginx's counters at `/nginx_status`, and answers `404` for everything else,
the sync API included. It is plain HTTP, and SSH encrypts the tunnel. Any local user on the
host can reach this listener, so on a shared host keep the admin token long. The admin routes
also need `KODSYNC_ADMIN_TOKEN_FILE` set; without it they return `404`.

Write a long random token to `secrets/sync/admin_token`, for
example `openssl rand -base64 48 > secrets/sync/admin_token`, owned by uid 65532 with
mode 400 (see "Secrets"), and uncomment `KODSYNC_ADMIN_TOKEN_FILE` in
`docker-compose.yml`; compose passes only the variables it lists. Open `/admin` and type the
token. The page keeps it in `sessionStorage` (it ends with the tab) and sends
it only to this server. It shows stats cards, a pool table with filters by app,
protocol and days inactive, a per-pool view of devices and versions, and a
delete button that asks for the pool id to be typed. The page loads nothing from
other origins.

The JSON behind it is under `/admin/v1/` (see `openapi.yaml`) and takes
`Authorization: Bearer <token>`. Tokens are compared as SHA-512 digests. No
admin view shows keys, only counts, versions and days.

## Stopping

SIGINT (Ctrl-C) and SIGTERM (what `docker stop` sends) stop accepting connections and let open
ones finish. After 5 seconds the process exits and closes what is left.

## Maintenance

A background task runs `maintenance::sweep` every ten minutes. Each delete
statement removes at most 5000 rows, in its own short transaction, so a large
backlog never holds the write lock for long. It removes:

- expired challenges and sessions, and expired presences;
- offer files at their expiry (an offer's four files expire together);
- removed devices after 90 days, once they hold no bytes: a removed device whose files stay keeps
  its row, and its slot under `KODSYNC_MAX_DEVICES_PER_POOL`, until a member deletes them;
- deleted pools, with their files, devices and keys, 90 days after the server applies their delete
  entry;
- on Postgres, rate counters past the longest window.

## What the server stores

See "What the server stores" in [`docs/protocol.md`](../docs/protocol.md). The
schema is in `migrations/sqlite/` and `migrations/postgres/`, one copy per backend.
Activity is kept as days (`YYYY-MM-DD`),
never times; only expiries are timestamps. IP addresses are never stored. Rate-limit
counters live in memory on SQLite; on Postgres they are `rate_windows` rows keyed by
an HMAC of the address, deleted a day after their window opened.

Authority. A chain entry changes what the server lets write only when its signer
holds the authority its kind needs. Every active member holds the same authority: any
member may remove a device, itself included, replace the kit, or add a member. A
device may rekey its own keys. The recovery kit signs only recovery entries. A pool
has no owner. An entry that fails this
changes nothing, and the segment that carries it is still stored. A removal names a
device the pool still holds; the kit's device is never removed by a chain entry.
A device id the pool has held, removed ones included, cannot be added or recovered
again, and neither can a public key a device of the pool has held, past keys included. A rekey is
held to the same rule, except that a device may rekey to a key its own device held before.

Deleted pools. A delete entry from an active device sets the pool's deletion day. A file write to
the pool then answers `410 pool_deleted`. Reads, listings, sign-in and file deletes still work, so
devices read the tombstone and remove the rest. The sweep purges the pool and everything under it
90 days after that day, the day the server applied the delete, and its id stays retired.

Offer files. An `answer`, `reveal` or `welcome` file does not need the owner token.
Every offer file is sealed and authenticated under keys derived from the QR secret,
so a party without that secret can at most occupy a write-once file, which the
operator could do anyway.

## Migrations

SQLite and Postgres keep separate migration folders, and the same number can name a different
change in each. `server/migrations/README.md` maps them.

## Protocol versions

`src/protocol.rs` holds `PROTOCOL_MIN`, `PROTOCOL_MAX` and
`PROTOCOL_RECOMMENDED` (all 2 today) and `DEPRECATIONS`, an empty list.

To announce that protocol 2 will end, in a release that also supports a newer
protocol:

1. Raise `PROTOCOL_MAX` and `PROTOCOL_RECOMMENDED` to the new protocol. Pools
   still on 2 now get an `upgrade_available` notice in `/v1/meta` and pool info.
2. Add `Deprecation { protocol: 2, sunset: "YYYY-MM-DD", message: "..." }` to
   `DEPRECATIONS`. Those pools also get `protocol_deprecated` with the sunset.
3. From the sunset day on, file writes to pools on that protocol answer
   `426 protocol_retired`. Reads stay open so data can be exported or migrated.
4. Once no pool is on the old protocol (see `byProtocol` in the admin stats),
   raise `PROTOCOL_MIN` and drop the entry. Devices that only speak the old
   protocol then get `426 protocol_unsupported`.

This build has no upgrade route: a pool stays on the protocol it was created with.

## API pentest suite

`server/tests/pentest_*.rs` attacks the server the way the OWASP API Security
Top 10 (2023) does. It runs in CI on every pull request and on every push to `main`, on SQLite and
on Postgres 19, and weekly. Any finding fails the run.

| Test file | Categories |
|---|---|
| `pentest_access.rs` | API1 object level, API2 authentication, API5 function level |
| `pentest_input.rs` | API3 mass assignment, API10 unsafe consumption: malformed JSON, bad encodings, bad ids and paths, oversized bodies, bad segment bytes |
| `pentest_resources.rs` | API4 resource consumption: body limits, query size, stalled uploads, per-address and per-instance budgets |
| `pentest_flows.rs` | API6 business flows (offer races, replay, recovery, entitlement), API7 no outbound requests |
| `pentest_misconfig.rs` | API8 misconfiguration: headers, CORS, redirects, method override, traversal |
| `pentest_inventory.rs` | API9 inventory: every documented operation answers, undocumented methods and paths refuse |

The access and inventory sweeps read `openapi.yaml` at test time, so a route
added to the spec is attacked without a new test.

Run the suite on SQLite:

```sh
cd server
cargo test --locked --test pentest_inventory --test pentest_access --test pentest_input \
  --test pentest_resources --test pentest_flows --test pentest_misconfig
```

Run it on Postgres with `tool/test-postgres.sh`, or point `KODSYNC_TEST_POSTGRES_URL`
at a server and set `KODSYNC_TEST_BACKEND=postgres`. The property test is seeded:
set `KODSYNC_PENTEST_SEED` to replay a run, which CI sets to the run id.

See [`SECURITY.md`](../SECURITY.md#automated-api-pentest) for what each category
does not cover.
