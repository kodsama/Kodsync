<p align="center"><img src="docs/brand/lockup.svg" alt="Kodsync" height="96"></p>

# Kodsync

Zero-knowledge, post-quantum sync between a person's devices, for any app that wants to sync its
settings or data without a server that can read them.

A device joins a **pool** by showing a QR code that a device already in the pool scans. The pool's keys travel sealed from one device to the other. The server stores
public keys and sealed bytes, and can read neither names nor data. Every pool has a two-word
**keyword**, the same on every member, so a person can see which pool a device is in before it
joins or moves.

## Run it

```sh
tool/check.sh          # every test and lint gate; --quick skips Postgres and the e2e run
tool/serve.sh          # server and nginx TLS proxy in Docker on https://localhost, waits for /healthz
tool/dev-server.sh     # server without Docker on 127.0.0.1:8080, open pool creation, scratch database
```

Then [docs/quickstart.md](docs/quickstart.md): one server, one package, two devices.

| Part | Path | Language |
| --- | --- | --- |
| Client package | [`kodsync/`](kodsync/) | Dart (VM and Flutter native), no Flutter dependency |
| Server | [`server/`](server/) | Rust (axum, Postgres or SQLite) |
| Protocol and API | [`docs/protocol.md`](docs/protocol.md) | |
| OpenAPI | [`server/openapi.yaml`](server/openapi.yaml), Swagger UI at `/docs` | |
| App integration | [`docs/integration.md`](docs/integration.md) | |
| Security | [`docs/security.md`](docs/security.md) | |
| Pool modes | [`docs/modes.md`](docs/modes.md) | Hosted, personal storage and peer to peer |
| Logo | [`docs/brand.md`](docs/brand.md) | |
| Operations | [`server/README.md`](server/README.md) | |

## Versions

- API: `/v1/`
- Protocol: 2. Each pool records the protocol it is on; each device reports the range it
  supports. See [Versioning rules](docs/protocol.md#versioning-rules).
- Package: `kodsync` 1.0, reads and writes protocol 2. It bundles OpenSSL 4.1.1 through its build
  hook; see [docs/integration.md](docs/integration.md#openssl-and-trust-anchors).
- Server: `kodsync-server` 1.0, accepts protocol 2.
- Every algorithm is from CNSA 2.0: ML-DSA-87, ML-KEM-1024, AES-256-GCM and SHA-512.

## Checks

`tool/check.sh` runs every gate in order and stops at the first failure. CI runs these gates as parallel jobs, adds the coverage floors, the OSV scan, a load of the bundled OpenSSL on Linux, macOS and Windows, and the deployment-file checks (shellcheck, `docker compose config`, `nginx -t`), and formats the whole package, not only `lib test tool`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the
[contributor agreement](CLA.md). Report vulnerabilities privately, as [SECURITY.md](SECURITY.md)
describes, never in a public issue.

## License

Kodsync is licensed under the GNU Affero General Public License v3.0; see [LICENSE](LICENSE).
An app that ships the package, or anyone who runs a modified server for others, must publish
the source of that work under the same license.

For use under other terms, for example in a closed-source app, the copyright holder offers
commercial licenses. Contributions are accepted only under the [contributor agreement](CLA.md),
which allows them to be released under both licenses.

The Kodsync name and logo are not covered by the license. A fork must use its own name and logo.
