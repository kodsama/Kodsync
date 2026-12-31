// SPDX-License-Identifier: AGPL-3.0-only
//! The bundled proxy's template, its nginx.conf and the compose file. nginx renders the template
//! with envsubst, so the checks substitute the same variables the image does.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The template as the nginx image renders it for `KODSYNC_ADMIN_PUBLIC`.
fn rendered(admin_public: &str) -> String {
    read("proxy/default.conf.template")
        .replace("${KODSYNC_DOMAIN}", "sync.example.com")
        .replace("${KODSYNC_ADMIN_PUBLIC}", admin_public)
}

/// Every block that opens on a line starting with `opener`, as (header, body), where
/// the body runs from its `{` to the matching `}`. Comment lines never match.
fn blocks(text: &str, opener: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with(opener) {
            let from = &text[offset + (line.len() - trimmed.len())..];
            let open = from.find('{').expect("block opens");
            let mut depth = 0usize;
            let mut close = None;
            for (i, c) in from[open..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(open + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close = close.expect("block closes");
            out.push((
                from[..open].trim_end().to_string(),
                from[open..=close].to_string(),
            ));
        }
        offset += line.len();
    }
    out
}

fn locations(text: &str) -> Vec<(String, String)> {
    blocks(text, "location ")
}

fn servers(text: &str) -> Vec<String> {
    blocks(text, "server {")
        .into_iter()
        .map(|(_, body)| body)
        .collect()
}

fn upstream(text: &str, name: &str) -> String {
    blocks(text, &format!("upstream {name} "))
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("upstream {name}"))
        .1
}

#[test]
fn the_admin_dashboard_is_off_the_public_site_by_default() {
    let compose = read("docker-compose.yml");
    assert!(
        compose.contains("KODSYNC_ADMIN_PUBLIC: ${KODSYNC_ADMIN_PUBLIC:-false}"),
        "compose passes the toggle with a false default"
    );
    assert!(rendered("false").contains(r#"set $kodsync_admin_public "false";"#));
}

#[test]
fn the_toggle_gates_the_admin_location_on_the_public_listener() {
    let public = rendered("true");
    assert!(public.contains(r#"set $kodsync_admin_public "true";"#));
    let server = &servers(&public)[0];
    let admin = locations(server)
        .into_iter()
        .find(|(h, _)| h == "location ^~ /admin")
        .expect("admin location")
        .1;
    assert!(admin.contains(r#"if ($kodsync_admin_public != "true") {"#));
    assert!(admin.contains("return 404;"));
    assert!(admin.contains("proxy_pass http://sync_admin;"));
}

/// The admin routes are served on their own port, which the public listener's
/// `/` never proxies to: a request on the public port cannot reach them.
/// Only a request whose Host is the configured name reaches the sync server. The
/// default server answers every other name with 421, and the public listener is
/// not the default.
#[test]
fn an_unknown_host_is_refused_before_the_api() {
    let public = rendered("false");
    let default = servers(&public)
        .into_iter()
        .find(|s| s.contains("default_server"))
        .expect("default server");
    assert!(default.contains("listen 8443 ssl default_server;"));
    assert!(default.contains("server_name _;"));
    // A return would answer before the limits apply, so try_files answers.
    assert!(default.contains("try_files /nonexistent =421;"));
    assert!(!default.contains("return 421;"));
    for limit in [
        "limit_conn perip 64;",
        "limit_conn allconn 2000;",
        "limit_req zone=public burst=100 nodelay;",
    ] {
        assert!(default.contains(limit), "the default server lacks {limit}");
    }
    assert!(!default.contains("proxy_pass"));
    let public_server = &servers(&public)[0];
    assert!(!public_server.contains("default_server"));
    assert!(public_server.contains("server_name sync.example.com;"));
}

#[test]
fn the_public_listener_proxies_the_api_to_the_public_port_only() {
    let public = rendered("false");
    let server = &servers(&public)[0];
    let root = locations(server)
        .into_iter()
        .find(|(h, _)| h == "location /")
        .expect("public location")
        .1;
    assert!(root.contains("proxy_pass http://sync_api;"));
    assert!(!root.contains("8082"));
    assert!(upstream(&public, "sync_api").contains("server 172.30.250.2:8080;"));
    assert!(!upstream(&public, "sync_api").contains("8082"));
}

/// Sign-ins and recovery share a request limit per address, so a flood of them
/// is refused at the proxy before the app spends its budgets on them.
#[test]
fn sign_ins_and_recovery_are_rate_limited_at_the_proxy() {
    let template = rendered("false");
    assert!(template.contains("limit_req_zone $signin_key zone=signin"));
    assert!(template.contains("~^/v1/(challenges|sessions)$"));
    assert!(template.contains("~^/v1/kits/"));
    assert!(template.contains("limit_req zone=signin burst=30 nodelay;"));
}

#[test]
fn the_proxy_names_no_server_version() {
    assert!(rendered("false").contains("server_tokens off;"));
}

#[test]
fn the_loopback_listener_serves_only_the_admin_dashboard() {
    let template = read("proxy/default.conf.template");
    let block = servers(&template)
        .into_iter()
        .find(|s| s.contains("listen 8081;"))
        .expect("loopback listener");
    assert!(
        block.contains("location ^~ /admin {"),
        "the dashboard is proxied"
    );
    assert!(
        block.contains("location / {\n        return 404;"),
        "all else is 404"
    );
    assert!(
        !block.contains("/v1"),
        "no sync API on the loopback listener"
    );
}

/// Each service mounts only its own secrets directory, so the Postgres container
/// never sees the admin token or the sync service's database URL.
#[test]
fn each_service_mounts_only_its_own_secrets() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains("- ./secrets/sync:/run/secrets:ro"));
    assert!(compose.contains("- ./secrets/postgres:/run/secrets:ro"));
    assert!(
        !compose.contains("- ./secrets:/run/secrets"),
        "no service mounts the whole secrets directory"
    );
}

/// The admin port is reachable only on the front network, not from the
/// database network, and is published to no host port.
#[test]
fn the_admin_port_is_exposed_on_the_front_network_only() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains("KODSYNC_ADMIN_ADDR: 172.30.250.2:8082"));
    // The API too listens on the front address alone: the database, on the data
    // network, cannot reach it to forge X-Forwarded-For.
    assert!(compose.contains("KODSYNC_ADDR: 172.30.250.2:8080"));
    assert!(compose.contains("ipv4_address: 172.30.250.2"));
    assert!(compose.contains("subnet: 172.30.250.0/24"));
    assert!(!compose.contains("KODSYNC_ADMIN_ADDR: 0.0.0.0"));
    assert!(compose.contains("\"8082\""));
    assert!(!compose.contains("\"8082:8082\"") && !compose.contains("8082:8082"));
}

#[test]
fn the_tls_policy_is_the_documented_one() {
    let t = read("proxy/default.conf.template");
    for line in [
        "ssl_protocols TLSv1.3;",
        "ssl_ecdh_curve MLKEM1024;",
        "ssl_conf_command SignatureAlgorithms mldsa87;",
        "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
        "ssl_session_tickets off;",
        "ssl_early_data off;",
    ] {
        assert!(t.contains(line), "{line}");
    }
}

/// The proxy binds an unprivileged port inside the container, so it needs no
/// capability beyond the three it drops privileges with.
#[test]
fn the_proxy_listens_unprivileged_and_publishes_443_on_8443() {
    let t = read("proxy/default.conf.template");
    let compose = read("docker-compose.yml");
    assert!(t.contains("listen 8443 ssl;"));
    assert!(!t.contains("listen 443"));
    assert!(compose.contains(r#""${KODSYNC_HTTPS_PORT:-443}:8443""#));
    assert!(compose.contains("cap_add: [CHOWN, SETGID, SETUID]"));
    assert!(!compose.contains("NET_BIND_SERVICE"));
}

/// The health route on the loopback listener reaches the sync server, so the
/// operator's probe answers from the same handler the public port uses.
#[test]
fn the_loopback_listener_answers_the_health_route() {
    let t = read("proxy/default.conf.template");
    let lo = servers(&t)
        .into_iter()
        .find(|s| s.contains("listen 8081;"))
        .expect("loopback listener");
    let health = locations(&lo)
        .into_iter()
        .find(|(h, _)| h == "location = /healthz")
        .expect("health location")
        .1;
    assert!(health.contains("proxy_pass http://sync_api;"));
}

/// Every proxied location hands the body to the app as it arrives, so nginx
/// never spools a body to a tmpfs the app's budget cannot see.
#[test]
fn every_proxied_location_streams_request_bodies() {
    let t = read("proxy/default.conf.template");
    let proxied: Vec<_> = locations(&t)
        .into_iter()
        .filter(|(_, body)| body.contains("proxy_pass"))
        .collect();
    assert!(
        proxied.len() >= 4,
        "public, pool file, admin and health routes"
    );
    for (header, body) in proxied {
        assert!(
            body.contains("proxy_request_buffering off;"),
            "{header} buffers request bodies"
        );
    }
}

/// A body over a size limit is refused by nginx before the app, with the
/// app's JSON error: `file_too_large` on the pool file route, `body_too_large`
/// elsewhere, as the app answers them.
#[test]
fn an_oversize_body_gets_the_json_error() {
    let t = read("proxy/default.conf.template");
    let public = &servers(&t)[0];
    assert!(public.contains("error_page 413 @body_too_large;"));
    let all = locations(&t);
    let page = |name: &str| {
        all.iter()
            .find(|(h, _)| h == &format!("location @{name}"))
            .unwrap_or_else(|| panic!("no @{name} location"))
            .1
            .clone()
    };
    for name in ["body_too_large", "file_too_large"] {
        let body = page(name);
        assert!(body.contains("default_type application/json;"));
        assert!(body.contains(&format!("return 413 '{{\"error\":{{\"code\":\"{name}\"")));
    }
    let files = all
        .iter()
        .find(|(h, _)| h.contains("/files/"))
        .expect("pool file location");
    assert!(files.1.contains("error_page 413 @file_too_large;"));
}

/// nginx's `client_max_body_size` in bytes, from its `k` or `m` form.
fn body_limit(block: &str) -> usize {
    let value = block
        .lines()
        .find_map(|l| l.trim().strip_prefix("client_max_body_size "))
        .expect("a body limit")
        .trim_end_matches(';');
    let (n, unit) = value.split_at(value.len() - 1);
    let n: usize = n.parse().expect("a number");
    match unit {
        "k" => n * 1024,
        "m" => n * 1024 * 1024,
        _ => panic!("unit {unit}"),
    }
}

/// The pool file route takes the largest file the server stores, and only it
/// does; every other route takes the largest JSON body.
#[test]
fn only_the_pool_file_route_takes_a_pool_files_body() {
    let t = read("proxy/default.conf.template");
    let server = &servers(&t)[0];
    assert_eq!(body_limit(server), kodsync::intake::JSON_LIMIT);
    let routes = read("src/routes/mod.rs");
    assert!(routes.contains("\"/v1/pools/{poolId}/files/{*path}\""));
    let sized: Vec<_> = locations(server)
        .into_iter()
        .filter(|(_, body)| body.contains("client_max_body_size"))
        .collect();
    assert_eq!(sized.len(), 1, "one route with its own body limit");
    let (header, body) = &sized[0];
    assert!(
        header.contains("location ~ ^/v1/pools/[^/]+/files/"),
        "{header}"
    );
    assert_eq!(body_limit(body), kodsync::feed::SEGMENT_MAX_BYTES);
}

/// Every path the sign-in limit names is a route the server has.
#[test]
fn the_sign_in_limit_names_live_routes() {
    let routes = read("src/routes/mod.rs");
    for route in [
        "\"/v1/challenges\"",
        "\"/v1/sessions\"",
        "\"/v1/kits/{kitId}\"",
    ] {
        assert!(routes.contains(route), "{route}");
    }
    let t = read("proxy/default.conf.template");
    assert!(!t.contains("/recover"), "no route ends in /recover");
}

#[test]
fn the_nginx_cache_tmpfs_has_a_size_limit() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains("target: /var/cache/nginx\n        tmpfs:\n          size: 16m"));
}

#[test]
fn access_logs_keep_no_address_and_no_request_target() {
    let conf = read("proxy/nginx.conf");
    assert!(conf.contains(
        "log_format sync '$time_local $status $request_method $body_bytes_sent $request_time';"
    ));
    assert!(conf.contains("access_log /dev/stdout sync;"));
    assert!(
        !read("proxy/default.conf.template").contains("access_log"),
        "the server blocks inherit the one format"
    );
}

#[test]
fn rejections_by_the_limiters_are_logged_below_the_error_level() {
    let conf = read("proxy/nginx.conf");
    assert!(conf.contains("limit_req_log_level info;"));
    assert!(conf.contains("limit_conn_log_level info;"));
}

#[test]
fn connections_and_timeouts_are_bounded() {
    let conf = read("proxy/nginx.conf");
    for line in [
        "worker_connections 4096;",
        "worker_rlimit_nofile 16384;",
        "client_header_timeout 10s;",
        "client_body_timeout 15s;",
        "send_timeout 15s;",
        "keepalive_timeout 10s;",
        "keepalive_requests 200;",
    ] {
        assert!(conf.contains(line), "{line}");
    }
}

#[test]
fn the_container_file_limit_covers_the_worker_connections() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains("nofile: { soft: 16384, hard: 16384 }"));
}

#[test]
fn nginx_conf_is_the_one_mounted_and_it_loads_the_template() {
    let compose = read("docker-compose.yml");
    let conf = read("proxy/nginx.conf");
    assert!(compose.contains("./proxy/nginx.conf:/etc/nginx/nginx.conf:ro"));
    assert!(conf.contains("include /etc/nginx/conf.d/*.conf;"));
}

#[test]
fn upstreams_keep_connections_open_to_the_sync_server() {
    let t = read("proxy/default.conf.template");
    let api = upstream(&t, "sync_api");
    assert!(api.contains("server 172.30.250.2:8080;"));
    assert!(api.contains("keepalive 32;"));
    let admin = upstream(&t, "sync_admin");
    assert!(admin.contains("server sync:8082;"));
    assert!(admin.contains("keepalive 8;"));
    assert!(!t.contains("proxy_pass http://sync:"));
    assert!(
        t.contains(r#"default upgrade;"#) && t.contains(r#""" "";"#),
        "non-upgrade requests drop the Connection header, so keep-alive holds"
    );
}

/// Each address (IPv6: each /64) gets one request budget on every public route,
/// so a flood on /healthz or /v1/meta is refused like any other route.
#[test]
fn every_public_route_shares_a_request_budget_per_client_net() {
    let t = read("proxy/default.conf.template");
    assert!(t.contains("limit_req_zone $client_net zone=public:10m rate=50r/s;"));
    let server = &servers(&t)[0];
    assert!(server.contains("limit_req zone=public burst=100 nodelay;"));
    let root = locations(server)
        .into_iter()
        .find(|(h, _)| h == "location /")
        .expect("public location")
        .1;
    assert!(
        root.contains("limit_req zone=public burst=100 nodelay;"),
        "a location with its own limit_req does not inherit the server's"
    );
}

#[test]
fn the_whole_server_has_a_connection_ceiling() {
    let t = read("proxy/default.conf.template");
    assert!(t.contains("map $server_port $allconn_key {"));
    assert!(t.contains("limit_conn_zone $allconn_key zone=allconn:1m;"));
    let server = &servers(&t)[0];
    assert!(server.contains("limit_conn allconn 2000;"));
    assert!(server.contains("limit_conn perip 64;"));
}

#[test]
fn refused_requests_answer_429() {
    let conf = read("proxy/nginx.conf");
    assert!(conf.contains("limit_req_status 429;"));
    assert!(conf.contains("limit_conn_status 429;"));
}

#[test]
fn the_loopback_listener_exposes_nginx_counters() {
    let t = read("proxy/default.conf.template");
    let lo = servers(&t)
        .into_iter()
        .find(|s| s.contains("listen 8081;"))
        .expect("loopback listener");
    assert!(lo.contains("location = /nginx_status {"));
    assert!(lo.contains("stub_status;"));
}

#[test]
fn every_service_rotates_its_logs() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains(r#"x-logging: &logging"#));
    assert!(compose.contains(r#"max-size: "10m""#));
    assert!(compose.contains(r#"max-file: "3""#));
    assert_eq!(
        compose.matches("logging: *logging").count(),
        3,
        "sync, proxy and postgres"
    );
}

/// Postgres is part of the public deployment, so it starts with the stack and
/// the sync service reads its URL from a secret file.
#[test]
fn postgres_is_part_of_the_default_deployment() {
    let compose = read("docker-compose.yml");
    assert!(!compose.contains("profiles:"));
    assert!(!compose.contains("COMPOSE_PROFILES"));
    assert!(compose.contains("KODSYNC_DATABASE_URL_FILE: /run/secrets/database_url"));
    assert!(compose.contains("POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password"));
    assert!(compose.contains("condition: service_healthy"));
}

#[test]
fn peer_features_are_off_unless_the_operator_turns_them_on() {
    let compose = read("docker-compose.yml");
    assert!(compose.contains("KODSYNC_PEERS: ${KODSYNC_PEERS:-false}"));
}

/// Docker publishes 443 through its own chain, which bypasses ufw. The host rule
/// counts new connections per source on that chain, where the port is the one nginx
/// listens on after DNAT, so it matches the original destination port.
#[test]
fn the_host_firewall_limits_new_connections_per_source() {
    let script = read("tool/edge-firewall.sh");
    assert!(script.contains("DOCKER-USER"));
    assert!(script.contains("--ctorigdstport"));
    assert!(script.contains("--hashlimit-above 5/sec"));
    assert!(script.contains("--hashlimit-burst 20"));
    assert!(script.contains("--hashlimit-srcmask 64"));
}

#[test]
fn secrets_stay_out_of_the_build_context() {
    let ignore = read(".dockerignore");
    for entry in ["secrets/", "*.pem", "*.key", "coverage/"] {
        assert!(ignore.lines().any(|l| l == entry), "{entry}");
    }
}

/// The operator's secrets are readable by the containers' users, so serve.sh
/// checks ownership and prints the fix, and the health probe it waits on is
/// the loopback route that answers.
#[test]
fn serve_sh_checks_secret_owners_and_probes_the_loopback_health_route() {
    let script = read("../tool/serve.sh");
    assert!(script.contains("chown 65532:65532"));
    assert!(script.contains("http://127.0.0.1:8081/healthz"));
}

/// Streams (events, relay) go quiet between writes for longer than the 15 s
/// `send_timeout` the http block sets, so every location that holds a stream open
/// lifts it along with the read timeout.
#[test]
fn every_streaming_location_keeps_its_send_timeout_open() {
    let t = read("proxy/default.conf.template");
    let streaming: Vec<_> = locations(&t)
        .into_iter()
        .filter(|(_, body)| body.contains("proxy_read_timeout 620s;"))
        .collect();
    assert!(streaming.len() >= 3, "public, chunk and admin routes");
    for (header, body) in streaming {
        assert!(
            body.lines().any(|l| l.trim() == "send_timeout 620s;"),
            "{header} would drop a quiet stream after 15 s"
        );
    }
}

/// Both server blocks send the hardening headers with every answer, errors
/// included.
#[test]
fn every_server_block_sends_the_hardening_headers() {
    let t = read("proxy/default.conf.template");
    for header in [
        r#"add_header Strict-Transport-Security "max-age=31536000" always;"#,
        r#"add_header X-Content-Type-Options "nosniff" always;"#,
        r#"add_header Referrer-Policy "no-referrer" always;"#,
    ] {
        assert_eq!(t.matches(header).count(), 2, "{header}");
    }
}
