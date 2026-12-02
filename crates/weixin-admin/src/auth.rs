use http::{header, HeaderMap};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const SESSION_COOKIE_NAME: &str = "weixin_admin_session";

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(s) = raw.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn build_clear_cookie(secure: bool) -> String {
    let mut cookie =
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn verify_csrf_header(expected: &str, headers: &HeaderMap) -> bool {
    let Some(actual) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let e = expected.as_bytes();
    let a = actual.trim().as_bytes();
    if e.is_empty() || e.len() != a.len() {
        return false;
    }
    bool::from(e.ct_eq(a))
}

pub const REAL_IP_HEADER: &str = "x-wx-auth-real-ip";

pub fn extract_actor_ip(headers: &HeaderMap, peer: Option<&str>) -> String {
    let mut vals = headers.get_all(REAL_IP_HEADER).iter();
    if let (Some(first), None) = (vals.next(), vals.next()) {
        if let Ok(s) = first.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.replace(['\r', '\n'], "_");
            }
        }
    }
    peer.unwrap_or("unknown").replace(['\r', '\n'], "_")
}

pub struct LoginRateLimiter {
    window: Duration,
    max_attempts: usize,
    attempts: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(300), 5)
    }
}

impl LoginRateLimiter {
    pub fn new(window: Duration, max_attempts: usize) -> Self {
        Self {
            window,
            max_attempts,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_blocked(&self, ip: &str, username: &str) -> Option<u64> {
        let now = Instant::now();
        let mut map = self.attempts.lock().expect("limiter mutex poisoned");
        Self::prune_map(&mut map, now, self.window);

        let keys = [format!("ip:{ip}"), format!("user:{ip}:{username}")];
        for key in &keys {
            if let Some(q) = map.get(key) {
                if q.len() >= self.max_attempts {
                    if let Some(oldest) = q.front() {
                        let elapsed = now.saturating_duration_since(*oldest);
                        let remain = self.window.saturating_sub(elapsed).as_secs().max(1);
                        return Some(remain);
                    }
                }
            }
        }
        None
    }

    pub fn record_failure(&self, ip: &str, username: &str) {
        let now = Instant::now();
        let mut map = self.attempts.lock().expect("limiter mutex poisoned");
        Self::prune_map(&mut map, now, self.window);
        for key in [format!("ip:{ip}"), format!("user:{ip}:{username}")] {
            map.entry(key).or_default().push_back(now);
        }
    }

    pub fn reset_user(&self, ip: &str, username: &str) {
        let mut map = self.attempts.lock().expect("limiter mutex poisoned");
        map.remove(&format!("user:{ip}:{username}"));
    }

    fn prune_map(map: &mut HashMap<String, VecDeque<Instant>>, now: Instant, window: Duration) {
        map.retain(|_, q| {
            while let Some(front) = q.front() {
                if now.saturating_duration_since(*front) > window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limiter_blocks_after_max_attempts() {
        let limiter = LoginRateLimiter::new(Duration::from_secs(60), 3);
        assert!(limiter.check_blocked("127.0.0.1", "admin").is_none());
        limiter.record_failure("127.0.0.1", "admin");
        limiter.record_failure("127.0.0.1", "admin");
        assert!(limiter.check_blocked("127.0.0.1", "admin").is_none());
        limiter.record_failure("127.0.0.1", "admin");
        assert!(limiter.check_blocked("127.0.0.1", "admin").is_some());

        limiter.reset_user("127.0.0.1", "admin");
        // IP key still blocks
        assert!(limiter.check_blocked("127.0.0.1", "other").is_some());
    }

    #[test]
    fn test_extract_actor_ip_uses_x_wx_auth_real_ip_only() {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "5.6.7.8".parse().unwrap());
        h.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        assert_eq!(extract_actor_ip(&h, Some("127.0.0.1")), "127.0.0.1");

        h.insert("x-wx-auth-real-ip", "10.88.8.2".parse().unwrap());
        assert_eq!(extract_actor_ip(&h, Some("127.0.0.1")), "10.88.8.2");

        h.append("x-wx-auth-real-ip", "1.2.3.4".parse().unwrap());
        assert_eq!(extract_actor_ip(&h, Some("127.0.0.1")), "127.0.0.1");
    }
}
