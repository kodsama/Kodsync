// SPDX-License-Identifier: AGPL-3.0-only
//! Runs the real `kodsync` binary. Startup is the only code that reads the
//! process environment and binds the port, so these checks go through a child
//! process rather than the library.

use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

mod common;

use common::{b64u, signing_key};
use tempfile::TempDir;

fn spawn(dir: &TempDir, bind: &str, extra: &[(&str, &str)]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kodsync"));
    // Keep the rest of the environment: coverage runs need LLVM_PROFILE_FILE to reach the child.
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("KODSYNC_")) {
        command.env_remove(name);
    }
    command
        .env("KODSYNC_ADDR", bind)
        .env(
            "KODSYNC_DATABASE_URL",
            format!(
                "sqlite://{}?mode=rwc",
                dir.path().join("kodsync.db").display()
            ),
        )
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in extra {
        command.env(name, value);
    }
    command.spawn().expect("start kodsync")
}

/// A child serving on a port it chose itself. Picking a free port in the test
/// and handing it over races the other tests' children for that port.
struct Running {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    log: String,
}

/// A test that panics before `stop` would leave its server running.
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the server on port 0 of `host` and reads its log until it listens.
fn serve(dir: &TempDir, host: &str, extra: &[(&str, &str)]) -> Running {
    let mut child = spawn(dir, &format!("{host}:0"), extra);
    let mut lines = BufReader::new(child.stdout.take().expect("child stdout")).lines();
    let mut log = String::new();
    for line in lines.by_ref() {
        let line = line.expect("read child log");
        log.push_str(&line);
        log.push('\n');
        if line.contains("sync server listening") {
            return Running { child, lines, log };
        }
    }
    let status = child.wait().expect("reap child");
    panic!("kodsync exited before serving ({status}): {log}");
}

/// The port a log line names as `addr=host:port`, colour codes stripped.
fn port_in(log: &str, event: &str) -> u16 {
    let line = log
        .lines()
        .find(|line| line.contains(event))
        .unwrap_or_else(|| panic!("no {event} in log: {log}"));
    let plain: String = line.split('\u{1b}').fold(String::new(), |mut out, part| {
        out.push_str(part.split_once('m').map_or(part, |(_, rest)| rest));
        out
    });
    let addr = plain.rsplit("addr=").next().expect("addr field");
    let port = addr.rsplit(':').next().expect("port").trim();
    port.parse()
        .unwrap_or_else(|_| panic!("bad port in: {plain}"))
}

/// Asks `/healthz` on the child's sync port and returns the status line.
fn health(running: &Running) -> String {
    let port = port_in(&running.log, "sync server listening");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .expect("send request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response.lines().next().unwrap_or_default().to_owned()
}

/// Stops the child this test started with SIGINT and returns its whole log.
fn stop(running: Running) -> String {
    stop_with(running, "-INT")
}

/// Sends `signal` to the child and asserts it exits cleanly and returns its
/// whole log. SIGKILL would skip the exit that writes coverage data.
fn stop_with(mut running: Running, signal: &str) -> String {
    let status = Command::new("kill")
        .args([signal, &running.child.id().to_string()])
        .status()
        .expect("send a signal to child started by this test");
    assert!(status.success(), "kill {signal} failed");
    // A child that ignores the signal must fail the test, not hang it. Dropping
    // `running` on the panic kills it.
    let deadline = Instant::now() + Duration::from_secs(20);
    let exit = loop {
        if let Some(exit) = running.child.try_wait().expect("poll child") {
            break exit;
        }
        assert!(
            Instant::now() < deadline,
            "child still running 20 s after kill {signal}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(exit.success(), "child did not exit cleanly: {exit}");
    let mut log = std::mem::take(&mut running.log);
    for line in running.lines.by_ref() {
        log.push_str(&line.expect("read child log"));
        log.push('\n');
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = running.child.stderr.take() {
        pipe.read_to_string(&mut stderr).expect("read child stderr");
    }
    log.push_str(&stderr);
    log
}

#[test]
fn refuses_to_start_on_an_invalid_setting() {
    let dir = TempDir::new().expect("temp dir");
    let child = spawn(&dir, "127.0.0.1:0", &[("KODSYNC_RATE_LIMITS", "maybe")]);
    let output = child.wait_with_output().expect("wait for exit");

    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("KODSYNC_RATE_LIMITS"), "stderr: {log}");
}

#[test]
fn serves_health_and_warns_about_unsafe_settings() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[("KODSYNC_RATE_LIMITS", "off")]);
    let status = health(&running);
    let log = stop(running);

    assert!(status.starts_with("HTTP/1.1 200"), "status: {status}");
    assert!(log.contains("rate limits are OFF"), "log: {log}");
}

#[test]
fn open_pool_creation_refuses_to_start_on_a_public_address() {
    let dir = TempDir::new().expect("temp dir");
    let child = spawn(
        &dir,
        "0.0.0.0:0",
        &[
            ("KODSYNC_OPEN_POOL_CREATION", "true"),
            ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
        ],
    );
    let output = child.wait_with_output().expect("wait for exit");

    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("KODSYNC_OPEN_POOL_CREATION"), "stderr: {log}");
}

#[test]
fn a_gated_server_names_its_gated_apps_at_startup() {
    let dir = TempDir::new().expect("temp dir");
    let key = b64u(&signing_key().public());
    let running = serve(
        &dir,
        "127.0.0.1",
        &[
            ("KODSYNC_ENTITLEMENT_KEYS", &format!("photos={key}")),
            // Gated servers must name their own origin, the audience tokens bind to.
            ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
        ],
    );
    let status = health(&running);
    let log = stop(running);

    assert!(status.starts_with("HTTP/1.1 200"), "status: {status}");
    assert!(log.contains("gated: photos"), "log: {log}");
    assert!(!log.contains("pool creation is open"), "log: {log}");
}

/// With no pool creation setting, the log says creation is closed.
#[test]
fn pool_creation_is_reported_closed_by_default() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[]);
    let status = health(&running);
    let log = stop(running);

    assert!(status.starts_with("HTTP/1.1 200"), "status: {status}");
    assert!(log.contains("\"closed\""), "log: {log}");
}

#[test]
fn open_pool_creation_is_reported_open() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[("KODSYNC_OPEN_POOL_CREATION", "true")]);
    let log = stop(running);

    assert!(log.contains("\"open\""), "log: {log}");
}

/// A proxy header that a client may set is trusted only behind a proxy, so a
/// public address with it on is warned about at start.
#[test]
fn a_trusted_proxy_on_a_public_address_is_warned_about() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(
        &dir,
        "0.0.0.0",
        &[
            ("KODSYNC_TRUST_PROXY", "true"),
            ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
        ],
    );
    let log = stop(running);

    assert!(log.contains("trusted proxy"), "log: {log}");
}

/// `KODSYNC_ADMIN_ADDR` opens a listener of its own, and the log names it.
/// The image's health check asks the server's own `/healthz`: it exits 0 for a
/// serving server and 1 when nothing answers on the address.
#[test]
fn the_healthcheck_subcommand_passes_a_serving_server_and_fails_a_silent_address() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[]);
    let listen = format!(
        "127.0.0.1:{}",
        port_in(&running.log, "sync server listening")
    );
    let healthy = Command::new(env!("CARGO_BIN_EXE_kodsync"))
        .arg("healthcheck")
        .env("KODSYNC_ADDR", &listen)
        .output()
        .expect("run the healthcheck");
    assert!(
        healthy.status.success(),
        "a serving server: {}",
        String::from_utf8_lossy(&healthy.stderr)
    );
    stop(running);

    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("address");
    let silent = Command::new(env!("CARGO_BIN_EXE_kodsync"))
        .arg("healthcheck")
        .env("KODSYNC_ADDR", closed.to_string())
        .status()
        .expect("run the healthcheck");
    assert!(!silent.success(), "a silent address: {silent}");
}

/// An admin token with no admin address runs no admin routes, and the log says
/// so, since the token is otherwise silently unused.
#[test]
fn an_admin_token_without_an_admin_address_is_warned_about() {
    let dir = TempDir::new().expect("temp dir");
    let token = dir.path().join("admin_token");
    std::fs::write(&token, "admin-token-0123456789-abcdefghij-xyz").expect("write token");
    let running = serve(
        &dir,
        "127.0.0.1",
        &[(
            "KODSYNC_ADMIN_TOKEN_FILE",
            token.to_str().expect("utf-8 path"),
        )],
    );
    let log = stop(running);
    assert!(log.contains("admin routes are off"), "log: {log}");
}

#[test]
fn an_admin_address_opens_its_own_listener() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[("KODSYNC_ADMIN_ADDR", "127.0.0.1:0")]);
    let admin_port = port_in(&running.log, "admin listening");
    TcpStream::connect(("127.0.0.1", admin_port)).expect("admin listener accepts");
    let log = stop(running);

    assert!(log.contains("admin listening"), "log: {log}");
}

#[test]
fn a_public_address_without_rate_limits_refuses_to_start() {
    let dir = TempDir::new().expect("temp dir");
    let child = spawn(
        &dir,
        "0.0.0.0:0",
        &[
            ("KODSYNC_RATE_LIMITS", "off"),
            ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
        ],
    );
    let output = child.wait_with_output().expect("wait for exit");

    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("KODSYNC_RATE_LIMITS"), "stderr: {log}");
}

/// Sign-ins are bound to the configured origin, so a public server must name it.
#[test]
fn a_public_address_without_an_origin_refuses_to_start() {
    let dir = TempDir::new().expect("temp dir");
    let child = spawn(&dir, "0.0.0.0:0", &[]);
    let output = child.wait_with_output().expect("wait for exit");

    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("KODSYNC_PUBLIC_ORIGIN"), "stderr: {log}");
}

/// The admin routes run over plain http, so their listener stays on this machine
/// unless the operator opts in.
#[test]
fn a_public_admin_address_refuses_to_start_without_the_opt_in() {
    let dir = TempDir::new().expect("temp dir");
    let child = spawn(&dir, "127.0.0.1:0", &[("KODSYNC_ADMIN_ADDR", "0.0.0.0:0")]);
    let output = child.wait_with_output().expect("wait for exit");

    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("KODSYNC_ADMIN_ADDR"), "stderr: {log}");
}

#[test]
fn sqlite_on_a_public_address_warns_at_start() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(
        &dir,
        "0.0.0.0",
        &[("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com")],
    );
    let status = health(&running);
    let log = stop(running);

    assert!(status.starts_with("HTTP/1.1 200"), "status: {status}");
    assert!(log.contains("SQLite serves a public address"), "log: {log}");
}

/// Docker stops a container with SIGTERM, not SIGINT.
#[test]
fn sigterm_shuts_down_gracefully() {
    let dir = TempDir::new().expect("temp dir");
    let running = serve(&dir, "127.0.0.1", &[]);
    stop_with(running, "-TERM");
}
