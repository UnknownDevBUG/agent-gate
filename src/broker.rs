//! Ephemeral in-memory Secret Broker (`agent-gate run --broker`, OWASP ASI03).
//!
//! Strips live API keys from the child agent environment, injects per-session dummy
//! tokens (`AG_TOK_<32 hex>`), and swaps dummy tokens for real credentials inside the
//! local reverse proxy strictly when the upstream host matches the bound provider allowlist.
//!
//! Real credentials remain strictly in memory and are NEVER written to disk or audit/traffic logs.

use std::collections::HashMap;
use std::fmt;

use crate::config::BrokerConfig;
use crate::proxy::host_is_allowed;

pub const TOKEN_PREFIX: &str = "AG_TOK_";
const TOKEN_HEX_LEN: usize = 32;

const DEFAULT_BINDINGS: &[(&str, &[&str])] = &[
    ("ANTHROPIC_API_KEY", &["api.anthropic.com"]),
    ("OPENAI_API_KEY", &["api.openai.com"]),
    ("DEEPSEEK_API_KEY", &["api.deepseek.com"]),
    ("OPENROUTER_API_KEY", &["openrouter.ai"]),
    ("GEMINI_API_KEY", &["generativelanguage.googleapis.com"]),
    ("GOOGLE_API_KEY", &["generativelanguage.googleapis.com"]),
    ("GITHUB_TOKEN", &["api.github.com", "github.com"]),
    ("GH_TOKEN", &["api.github.com", "github.com"]),
];

struct BoundSecret {
    env_var: String,
    real_value: String,
    allowed_hosts: Vec<String>,
}

/// Violation raised when a child tries to send a brokered token to an unauthorized host
/// or inside a request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerViolation {
    pub env_var: String,
    pub reason: String,
}

/// Result of resolving broker tokens for a single outbound proxy request.
pub struct ResolvedBrokerRequest {
    pub headers: Vec<(String, String)>,
    pub forwarded_path: String,
}

/// In-memory session secret broker holding dummy-to-real credential bindings.
pub struct SecretBroker {
    by_token: HashMap<String, BoundSecret>,
    child_env: Vec<(String, String)>,
}

impl fmt::Debug for SecretBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vars: Vec<&str> = self.child_env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("SecretBroker")
            .field("brokered_vars", &vars)
            .finish()
    }
}

impl SecretBroker {
    /// Capture live provider secrets from the current process environment into memory.
    pub fn from_process_env(cfg: &BrokerConfig) -> Self {
        let env_map: HashMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&env_map, cfg)
    }

    /// Build a `SecretBroker` from an explicit environment map (used by unit tests and runtime).
    pub fn from_env_map(env_map: &HashMap<String, String>, cfg: &BrokerConfig) -> Self {
        let mut effective: Vec<(String, Vec<String>)> = DEFAULT_BINDINGS
            .iter()
            .map(|(k, hosts)| {
                (
                    (*k).to_string(),
                    hosts.iter().map(|h| (*h).to_string()).collect(),
                )
            })
            .collect();

        for custom in &cfg.bindings {
            let env_name = custom.env.trim();
            if env_name.is_empty() || custom.allowed_hosts.is_empty() {
                continue;
            }
            let hosts: Vec<String> = custom
                .allowed_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty() && h != "*" && h != "*.")
                .collect();
            if hosts.is_empty() {
                continue;
            }
            if let Some((_, existing)) = effective.iter_mut().find(|(k, _)| k == env_name) {
                for h in hosts {
                    if !existing.contains(&h) {
                        existing.push(h);
                    }
                }
            } else {
                effective.push((env_name.to_string(), hosts));
            }
        }

        let mut by_token = HashMap::new();
        let mut child_env = Vec::new();
        for (env_var, allowed_hosts) in effective {
            let Some(val) = env_map.get(&env_var) else {
                continue;
            };
            if val.trim().is_empty() || val.starts_with(TOKEN_PREFIX) {
                continue;
            }
            let dummy = generate_dummy_token();
            child_env.push((env_var.clone(), dummy.clone()));
            by_token.insert(
                dummy,
                BoundSecret {
                    env_var,
                    real_value: val.clone(),
                    allowed_hosts,
                },
            );
        }

        Self {
            by_token,
            child_env,
        }
    }

    /// Environment variable overrides `(ENV_VAR, AG_TOK_...)` to pass to the child agent process.
    pub fn child_env_overrides(&self) -> &[(String, String)] {
        &self.child_env
    }

    /// Resolve any `AG_TOK_*` dummy tokens in request headers or query string for `upstream_host`.
    ///
    /// Fails closed on:
    /// - any `AG_TOK_*` token leaked inside the request body (exfiltration attempt),
    /// - any unknown/forged `AG_TOK_*` token,
    /// - any token sent to an `upstream_host` outside its bound `allowed_hosts`.
    pub fn resolve_request(
        &self,
        upstream_host: &str,
        headers: &[(String, String)],
        forwarded_path: &str,
        body: &[u8],
    ) -> Result<ResolvedBrokerRequest, BrokerViolation> {
        if !body.is_empty() {
            let body_text = String::from_utf8_lossy(body);
            if let Some(tok) = find_first_token(&body_text) {
                let env_var = self
                    .by_token
                    .get(tok)
                    .map(|b| b.env_var.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(BrokerViolation {
                    env_var: env_var.clone(),
                    reason: format!(
                        "brokered credential '{env_var}' detected in outbound request body"
                    ),
                });
            }
        }

        let mut out_headers = Vec::with_capacity(headers.len());
        for (k, v) in headers {
            let swapped = self.swap_string(v, upstream_host)?;
            out_headers.push((k.clone(), swapped));
        }

        let out_path = if let Some((path_only, query)) = forwarded_path.split_once('?') {
            let swapped_q = self.swap_string(query, upstream_host)?;
            format!("{path_only}?{swapped_q}")
        } else {
            forwarded_path.to_string()
        };

        Ok(ResolvedBrokerRequest {
            headers: out_headers,
            forwarded_path: out_path,
        })
    }

    fn swap_string(&self, input: &str, upstream_host: &str) -> Result<String, BrokerViolation> {
        if !input.contains(TOKEN_PREFIX) {
            return Ok(input.to_string());
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(idx) = rest.find(TOKEN_PREFIX) {
            out.push_str(&rest[..idx]);
            let candidate_start = &rest[idx..];
            let token_len = token_span_len(candidate_start);
            let token = &candidate_start[..token_len];
            let Some(bound) = self.by_token.get(token) else {
                return Err(BrokerViolation {
                    env_var: "unknown".to_string(),
                    reason: format!(
                        "unrecognized broker token presented for upstream host '{upstream_host}'"
                    ),
                });
            };
            if !host_is_allowed(upstream_host, &bound.allowed_hosts) {
                return Err(BrokerViolation {
                    env_var: bound.env_var.clone(),
                    reason: format!(
                        "brokered credential '{}' is not bound to upstream host '{upstream_host}'",
                        bound.env_var
                    ),
                });
            }
            out.push_str(&bound.real_value);
            rest = &candidate_start[token_len..];
        }
        out.push_str(rest);
        Ok(out)
    }
}

fn token_span_len(s: &str) -> usize {
    let prefix_len = TOKEN_PREFIX.len();
    let hex_len = s[prefix_len..]
        .bytes()
        .take(TOKEN_HEX_LEN)
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    prefix_len + hex_len
}

fn find_first_token(text: &str) -> Option<&str> {
    let idx = text.find(TOKEN_PREFIX)?;
    let slice = &text[idx..];
    let len = token_span_len(slice);
    if len == TOKEN_PREFIX.len() + TOKEN_HEX_LEN {
        Some(&slice[..len])
    } else {
        None
    }
}

fn generate_dummy_token() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                filled = true;
            }
        }
    }
    if !filled {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        for chunk in bytes.chunks_mut(8) {
            let mut h = RandomState::new().build_hasher();
            h.write_u32(std::process::id());
            let v = h.finish().to_ne_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    let mut out = String::with_capacity(TOKEN_PREFIX.len() + TOKEN_HEX_LEN);
    out.push_str(TOKEN_PREFIX);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BrokerBinding;

    #[test]
    fn broker_swaps_dummy_only_for_bound_host_and_blocks_mismatch_or_body_leak() {
        let mut env = HashMap::new();
        let real_key = format!("{}live-secret-999999", "sk-ant-");
        env.insert("ANTHROPIC_API_KEY".to_string(), real_key.clone());

        let broker = SecretBroker::from_env_map(&env, &BrokerConfig::default());
        assert_eq!(broker.child_env_overrides().len(), 1);
        let (k, dummy) = &broker.child_env_overrides()[0];
        assert_eq!(k, "ANTHROPIC_API_KEY");
        assert!(dummy.starts_with(TOKEN_PREFIX));
        assert_ne!(dummy, &real_key);
        assert!(!format!("{broker:?}").contains(&real_key));

        // 1. Bound host receives swapped real credential.
        let headers = vec![("x-api-key".to_string(), dummy.clone())];
        let ok = broker
            .resolve_request("api.anthropic.com", &headers, "/v1/messages", b"{}")
            .unwrap();
        assert_eq!(ok.headers[0].1, real_key);

        // 2. Unauthorized host fails closed without injecting real credential.
        let err = broker
            .resolve_request("evil.example", &headers, "/v1/messages", b"{}")
            .err()
            .unwrap();
        assert_eq!(err.env_var, "ANTHROPIC_API_KEY");
        assert!(err.reason.contains("not bound to upstream host"));
        assert!(!err.reason.contains(&real_key));

        // 3. Dummy token placed in outbound request body fails closed.
        let body = format!(r#"{{"prompt":"leaked={dummy}"}}"#);
        let body_err = broker
            .resolve_request("api.anthropic.com", &[], "/v1/messages", body.as_bytes())
            .err()
            .unwrap();
        assert!(body_err.reason.contains("request body"));
    }

    #[test]
    fn broker_swaps_query_key_for_gemini_and_supports_custom_bindings() {
        let mut env = HashMap::new();
        let real_gem = "AIzaTestRealKey123456".to_string();
        let real_custom = "custom-tok-xyz".to_string();
        env.insert("GEMINI_API_KEY".to_string(), real_gem.clone());
        env.insert("MY_CORP_TOKEN".to_string(), real_custom.clone());

        let cfg = BrokerConfig {
            enabled: true,
            bindings: vec![BrokerBinding {
                env: "MY_CORP_TOKEN".to_string(),
                allowed_hosts: vec!["*.internal.corp".to_string()],
            }],
        };
        let broker = SecretBroker::from_env_map(&env, &cfg);
        let map: HashMap<&str, &str> = broker
            .child_env_overrides()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let gem_dummy = map["GEMINI_API_KEY"];
        let ok_gem = broker
            .resolve_request(
                "generativelanguage.googleapis.com",
                &[],
                &format!("/v1beta/models/gemini:generateContent?key={gem_dummy}"),
                b"{}",
            )
            .unwrap();
        assert!(ok_gem.forwarded_path.contains(&real_gem));

        let corp_dummy = map["MY_CORP_TOKEN"];
        let headers = vec![("Authorization".to_string(), format!("Bearer {corp_dummy}"))];
        let ok_corp = broker
            .resolve_request("api.internal.corp", &headers, "/v1/data", b"")
            .unwrap();
        assert_eq!(ok_corp.headers[0].1, format!("Bearer {real_custom}"));
        assert!(broker
            .resolve_request("evil.corp", &headers, "/v1/data", b"")
            .is_err());
    }
}
