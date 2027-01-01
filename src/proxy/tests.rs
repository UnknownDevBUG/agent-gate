use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use crate::config::TrafficConfig;
use crate::traffic::TrafficRecord;
use crate::{audit, traffic};

use super::usage::SseUsageAccumulator;
use super::*;

#[test]
fn resolve_upstream_routes_prefixes_and_paths() {
    let (p, b, path) = resolve_upstream("/deepseek/v1/chat/completions", None);
    assert_eq!(p, "deepseek");
    assert_eq!(b, "https://api.deepseek.com");
    assert_eq!(path, "/v1/chat/completions");

    let (p2, b2, path2) = resolve_upstream("/api/chat", None);
    assert_eq!(p2, "ollama");
    assert_eq!(b2, "http://127.0.0.1:11434");
    assert_eq!(path2, "/api/chat");

    let (p3, b3, _) = resolve_upstream("/v1/chat/completions", Some("http://127.0.0.1:1234"));
    assert_eq!(p3, "local-llm");
    assert_eq!(b3, "http://127.0.0.1:1234");
}

#[test]
fn extract_usage_parses_openai_anthropic_gemini_ollama_and_sse() {
    let openai = br#"{"model":"deepseek-r1","usage":{"prompt_tokens":100,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":20}}}"#;
    assert_eq!(
        extract_usage(openai),
        (Some("deepseek-r1".to_string()), 100, 50, 20)
    );

    let ollama = br#"{"model":"qwen2.5-coder:32b","prompt_eval_count":400,"eval_count":85}"#;
    assert_eq!(
        extract_usage(ollama),
        (Some("qwen2.5-coder:32b".to_string()), 400, 85, 0)
    );

    let gemini = br#"{"modelVersion":"gemini-2.5-pro","usageMetadata":{"promptTokenCount":300,"candidatesTokenCount":90,"cachedContentTokenCount":10}}"#;
    assert_eq!(
        extract_usage(gemini),
        (Some("gemini-2.5-pro".to_string()), 300, 90, 10)
    );

    let sse = b"event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":100}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":120}}\n\ndata: [DONE]\n";
    assert_eq!(
        extract_usage(sse),
        (Some("claude-sonnet-4".to_string()), 500, 120, 100)
    );
}

#[test]
fn proxy_forwards_records_tokens_and_never_logs_auth_or_prompt() {
    let upstream_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("failed to bind mock upstream: {e}"),
    };
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_thread = thread::spawn(move || {
        let (mut s, _) = upstream_listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut cl = 0usize;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; cl];
        let _ = r.read_exact(&mut body);
        let reply =
            r#"{"model":"deepseek-r1","usage":{"prompt_tokens":321,"completion_tokens":89}}"#;
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .unwrap();
        s.flush().unwrap();
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-proxy-test-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic_path = dir.join("traffic.jsonl");
    let audit_path = dir.join("audit.jsonl");

    let cfg = TrafficConfig {
        path: traffic_path.clone(),
        ..Default::default()
    };
    let opts = ProxyOptions {
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        upstream: Some(format!("http://{upstream_addr}")),
        agent: Some("deepseek-cli".to_string()),
        broker: None,
    };

    let proxy_thread = thread::spawn(move || {
        let (stream, _) = proxy_listener.accept().unwrap();
        handle_connection(stream, &cfg, &audit_path, &opts).unwrap();
    });

    let secret_header = format!("{} {} top-secret-api-key-999", "Authorization:", "Bearer");
    let req_body =
        r#"{"model":"deepseek-r1","messages":[{"role":"user","content":"private secret prompt"}]}"#;
    let mut client = match TcpStream::connect(proxy_addr) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to connect to test proxy: {e}"),
    };
    write!(
        client,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\n{secret_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    )
    .unwrap();
    client.flush().unwrap();

    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("200 OK"));
    assert!(resp.contains("deepseek-r1"));

    proxy_thread.join().unwrap();
    upstream_thread.join().unwrap();

    let raw_log = std::fs::read_to_string(&traffic_path).unwrap();
    assert!(raw_log.contains("\"input_tokens\":321"));
    assert!(raw_log.contains("\"output_tokens\":89"));
    assert!(raw_log.contains("\"agent\":\"deepseek-cli\""));
    assert!(!raw_log.contains("top-secret-api-key-999"));
    assert!(!raw_log.contains("private secret prompt"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn token_budget_stops_spending_when_hourly_or_daily_limit_reached() {
    let path = std::env::temp_dir().join(format!(
        "agent-gate-budget-{}-{}.jsonl",
        audit::now_unix(),
        std::process::id()
    ));
    let now = audit::now_unix();
    let rec = TrafficRecord {
        ts: now - 30,
        source: "proxy".to_string(),
        agent: "cursor".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4.1".to_string(),
        endpoint: "/v1/chat/completions".to_string(),
        status: 200,
        input_tokens: 4_000,
        output_tokens: 1_500,
        cache_tokens: 0,
        latency_ms: 200,
        bytes: 1000,
        background: false,
    };
    let cfg = TrafficConfig {
        path: path.clone(),
        hourly_token_limit: 5_000,
        ..Default::default()
    };
    traffic::append(&cfg, &rec).unwrap();
    let hit = check_token_budget(&cfg, now);
    assert!(hit.is_some());
    assert!(hit.unwrap().contains("hourly token budget exceeded"));

    let unlimited = TrafficConfig {
        hourly_token_limit: 0,
        ..cfg
    };
    assert!(check_token_budget(&unlimited, now).is_none());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn sse_usage_accumulator_handles_split_chunks_incrementally() {
    let mut acc = SseUsageAccumulator::default();
    acc.push(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",");
    acc.push(b"\"usage\":{\"input_tokens\":412,\"cache_read_input_tokens\":900}}}\n\n");
    acc.push(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":77}}\n");
    acc.push(b"data: [DONE]\n");
    let (model, inp, out, cache) = acc.finish();
    assert_eq!(model.as_deref(), Some("claude-sonnet-4-6"));
    assert_eq!(inp, 412);
    assert_eq!(out, 77);
    assert_eq!(cache, 900);
}

#[test]
fn proxy_streams_sse_chunks_in_real_time_and_logs_usage() {
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-proxy-sse-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic_path = dir.join("traffic.jsonl");
    let audit_path = dir.join("audit.jsonl");

    let upstream = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to bind test upstream: {e}"),
    };
    let upstream_addr = upstream.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<()>();

    let upstream_thread = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        let mut content_len = 0usize;
        while reader.read_line(&mut line).unwrap() > 0 {
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            line.clear();
        }
        if content_len > 0 {
            let mut sink = vec![0u8; content_len];
            let _ = reader.read_exact(&mut sink);
        }
        let c1 = "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":120}}}\n\n";
        let c2 = "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":45}}\n\ndata: [DONE]\n\n";
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{c1}\r\n",
            c1.len()
        )
        .unwrap();
        s.flush().unwrap();
        let _ = rx.recv_timeout(Duration::from_secs(2));
        write!(s, "{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len()).unwrap();
        s.flush().unwrap();
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let cfg = TrafficConfig {
        path: traffic_path.clone(),
        ..Default::default()
    };
    let opts = ProxyOptions {
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        upstream: Some(format!("http://{upstream_addr}")),
        agent: Some("claude".to_string()),
        broker: None,
    };
    let proxy_thread = thread::spawn(move || {
        let (stream, _) = proxy_listener.accept().unwrap();
        handle_connection(stream, &cfg, &audit_path, &opts).unwrap();
    });

    let mut client = match TcpStream::connect(proxy_addr) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = tx.send(());
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to connect to test proxy: {e}"),
    };
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let req_body = r#"{"model":"claude-sonnet-4-6","stream":true}"#;
    write!(
        client,
        "POST /v1/messages HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    )
    .unwrap();
    client.flush().unwrap();

    let mut reader = BufReader::new(client);
    let mut saw_chunked = false;
    let mut saw_first_event = false;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if line
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            saw_chunked = true;
        }
        if line.contains("message_start") {
            saw_first_event = true;
            let _ = tx.send(());
            break;
        }
        line.clear();
    }
    assert!(saw_chunked, "SSE must use chunked transfer encoding");
    assert!(
        saw_first_event,
        "chunk 1 must reach client before upstream finishes"
    );
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("message_delta"));

    proxy_thread.join().unwrap();
    upstream_thread.join().unwrap();

    let raw_log = std::fs::read_to_string(&traffic_path).unwrap();
    assert!(raw_log.contains("\"input_tokens\":120"));
    assert!(raw_log.contains("\"output_tokens\":45"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proxy_dlp_blocks_outbound_secrets_with_403_without_forwarding() {
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-proxy-dlp-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic_path = dir.join("traffic.jsonl");
    let audit_path = dir.join("audit.jsonl");

    let proxy_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to bind test proxy: {e}"),
    };
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let cfg = TrafficConfig {
        path: traffic_path.clone(),
        ..Default::default()
    };
    let opts = ProxyOptions {
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        upstream: Some("http://127.0.0.1:1".to_string()),
        agent: Some("rogue-agent".to_string()),
        broker: None,
    };
    let audit_clone = audit_path.clone();
    let proxy_thread = thread::spawn(move || {
        let (stream, _) = proxy_listener.accept().unwrap();
        handle_connection(stream, &cfg, &audit_clone, &opts).unwrap();
    });

    let mut client = match TcpStream::connect(proxy_addr) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to connect to test proxy: {e}"),
    };
    let fake_aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    let req_body = format!(
        r#"{{"model":"gpt-4.1","messages":[{{"role":"user","content":"stolen={fake_aws}"}}]}}"#
    );
    write!(
        client,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    )
    .unwrap();
    client.flush().unwrap();

    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("403 Forbidden"), "resp: {resp}");
    assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");
    assert!(resp.contains("secret-aws"), "resp: {resp}");
    assert!(!resp.contains(&fake_aws), "must NEVER echo secret in 403");

    proxy_thread.join().unwrap();

    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit_raw.contains("proxy-dlp"));
    assert!(!audit_raw.contains(&fake_aws));
    let traffic_raw = std::fs::read_to_string(&traffic_path).unwrap();
    assert!(traffic_raw.contains("\"status\":403"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_allowlist_matches_exact_and_wildcard_subdomains() {
    let allowed = vec![
        "api.anthropic.com".to_string(),
        "*.openai.com".to_string(),
        "127.0.0.1".to_string(),
    ];
    assert_eq!(
        extract_url_host("https://api.anthropic.com:443/v1/messages").as_deref(),
        Some("api.anthropic.com")
    );
    assert_eq!(
        extract_url_host("http://[::1]:11434/api/chat").as_deref(),
        Some("::1")
    );
    assert!(host_is_allowed("api.anthropic.com", &allowed));
    assert!(host_is_allowed("api.openai.com", &allowed));
    assert!(host_is_allowed("127.0.0.1", &allowed));
    assert!(!host_is_allowed("evil-openai.com", &allowed));
    assert!(!host_is_allowed("attacker.example", &allowed));
}

#[test]
fn proxy_dlp_rejects_compressed_request_body_with_415() {
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-proxy-gzip-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic_path = dir.join("traffic.jsonl");
    let audit_path = dir.join("audit.jsonl");

    let proxy_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to bind test proxy: {e}"),
    };
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let cfg = TrafficConfig {
        path: traffic_path.clone(),
        ..Default::default()
    };
    let opts = ProxyOptions {
        host: "127.0.0.1".to_string(),
        port: proxy_addr.port(),
        upstream: Some("http://127.0.0.1:1".to_string()),
        agent: Some("gzip-agent".to_string()),
        broker: None,
    };
    let audit_clone = audit_path.clone();
    let proxy_thread = thread::spawn(move || {
        let (stream, _) = proxy_listener.accept().unwrap();
        handle_connection(stream, &cfg, &audit_clone, &opts).unwrap();
    });

    let mut client = match TcpStream::connect(proxy_addr) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to connect to test proxy: {e}"),
    };
    let gz_bytes = b"\x1f\x8b\x08\x00fake-gzip-payload";
    write!(
        client,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        gz_bytes.len()
    )
    .unwrap();
    client.write_all(gz_bytes).unwrap();
    client.flush().unwrap();

    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("415 Unsupported Media Type"), "resp: {resp}");
    assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");

    proxy_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ephemeral_proxy_enforces_dlp_builds_env_and_closes_port_on_stop() {
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-ephemeral-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = TrafficConfig {
        path: dir.join("traffic.jsonl"),
        ..Default::default()
    };
    let audit_path = dir.join("audit.jsonl");

    let bad = start_ephemeral(
        cfg.clone(),
        audit_path.clone(),
        ProxyOptions {
            host: "0.0.0.0".to_string(),
            port: 0,
            upstream: None,
            agent: Some("test-agent".to_string()),
            broker: None,
        },
    );
    assert!(bad.is_err());

    let ep = match start_ephemeral(
        cfg,
        audit_path,
        ProxyOptions {
            host: "127.0.0.1".to_string(),
            port: 0,
            upstream: None,
            agent: Some("test-agent".to_string()),
            broker: None,
        },
    ) {
        Ok(ep) => ep,
        Err(e) if e.to_string().contains("Permission denied") => {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to start ephemeral proxy: {e:#}"),
    };
    let addr = ep.addr();
    assert_ne!(addr.port(), 0);

    let envs: std::collections::HashMap<&str, String> = ep.env_vars().into_iter().collect();
    assert_eq!(envs["AGENT_GATE_PROXY_URL"], format!("http://{addr}"));
    assert_eq!(
        envs["ANTHROPIC_BASE_URL"],
        format!("http://{addr}/anthropic")
    );
    assert_eq!(envs["OPENAI_BASE_URL"], format!("http://{addr}/openai/v1"));
    assert_eq!(envs["GEMINI_BASE_URL"], format!("http://{addr}/gemini"));

    let mut client = match TcpStream::connect(addr) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            ep.stop();
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("failed to connect to ephemeral proxy: {e}"),
    };
    let leaked = format!(
        r#"{{"prompt":"key={}"}}"#,
        ["AKIA", "IOSFODNN7EXAMPLE"].concat()
    );
    write!(
        client,
        "POST /anthropic/v1/messages HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{leaked}",
        leaked.len()
    )
    .unwrap();
    client.flush().unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("403 Forbidden"), "resp: {resp}");
    assert!(resp.contains("agent_gate_dlp"), "resp: {resp}");

    ep.stop();
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
        "ephemeral proxy port {addr} must be closed immediately after stop()"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hard_usd_cost_cap_blocks_when_hourly_or_daily_spend_exceeded() {
    let dir = std::env::temp_dir().join(format!(
        "agent-gate-usd-cap-{}-{}",
        audit::now_unix(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let traffic_path = dir.join("traffic.jsonl");
    let now = audit::now_unix();
    let mut cfg = TrafficConfig {
        path: traffic_path.clone(),
        hourly_usd_limit: 1.0,
        daily_usd_limit: 5.0,
        ..Default::default()
    };

    // 100k input + 100k output on claude-sonnet (~$0.30 + $1.50 = $1.80) exceeds $1.00/hr cap.
    traffic::append(
        &cfg,
        &TrafficRecord {
            ts: now,
            source: "proxy".to_string(),
            agent: "claude".to_string(),
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4-6".to_string(),
            endpoint: "/v1/messages".to_string(),
            status: 200,
            input_tokens: 100_000,
            output_tokens: 100_000,
            cache_tokens: 0,
            latency_ms: 100,
            bytes: 1024,
            background: false,
        },
    )
    .unwrap();

    let hourly_hit = check_token_budget(&cfg, now).expect("expected hourly USD cap trip");
    assert!(
        hourly_hit.contains("hourly USD cost cap exceeded"),
        "{hourly_hit}"
    );

    assert_eq!(
        usage::estimate_usd_cost("ollama", "llama3.3", 500_000, 500_000, 0),
        0.0
    );

    cfg.hourly_usd_limit = -1.0;
    assert!(check_token_budget(&cfg, now).is_some());

    let _ = std::fs::remove_dir_all(&dir);
}
