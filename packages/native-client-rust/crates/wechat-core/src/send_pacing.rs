//! Per-account outbound send pacing (minimum spacing, random jitter and sliding
//! per-minute cap) to smooth bursty automated message delivery.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacingPolicy {
    pub(crate) min_interval: Duration,
    pub(crate) max_jitter: Duration,
    pub(crate) max_per_minute: usize,
}

impl PacingPolicy {
    pub(crate) fn from_env() -> Self {
        #[cfg(test)]
        let (default_min_ms, default_jitter_ms, default_max_per_min) = (0u64, 0u64, 0usize);
        #[cfg(not(test))]
        let (default_min_ms, default_jitter_ms, default_max_per_min) = (1500u64, 1200u64, 20usize);

        let min_ms = parse_u64_env("AGENT_WECHAT_SEND_MIN_INTERVAL_MS", default_min_ms);
        let jitter_ms = parse_u64_env("AGENT_WECHAT_SEND_JITTER_MS", default_jitter_ms);
        let max_per_minute =
            parse_usize_env("AGENT_WECHAT_SEND_MAX_PER_MINUTE", default_max_per_min);

        Self {
            min_interval: Duration::from_millis(min_ms),
            max_jitter: Duration::from_millis(jitter_ms),
            max_per_minute,
        }
    }

    fn is_disabled(self) -> bool {
        self.min_interval.is_zero() && self.max_jitter.is_zero() && self.max_per_minute == 0
    }
}

#[derive(Default)]
struct AccountPaceState {
    next_allowed_at: Option<Instant>,
    recent_sends: VecDeque<Instant>,
}

pub(crate) struct SendPacer {
    policy: PacingPolicy,
    accounts: Mutex<BTreeMap<String, AccountPaceState>>,
}

impl Default for SendPacer {
    fn default() -> Self {
        Self::new(PacingPolicy::from_env())
    }
}

impl SendPacer {
    pub(crate) fn new(policy: PacingPolicy) -> Self {
        Self {
            policy,
            accounts: Mutex::new(BTreeMap::new()),
        }
    }

    /// Wait until the next send slot for `account` is available under the active
    /// pacing policy. Call before acquiring the account network lock so incoming
    /// sync and heartbeat traffic are never stalled while pacing outbound sends.
    pub(crate) async fn wait_turn(&self, account: &str) {
        if self.policy.is_disabled() {
            return;
        }
        let sleep_for = self.reserve_delay(account, Instant::now(), random_u64());
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    fn reserve_delay(&self, account: &str, now: Instant, random_bits: u64) -> Duration {
        let mut map = match self.accounts.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let state = map.entry(account.to_owned()).or_default();

        // Prune timestamps that fell outside the 60-second sliding window.
        while let Some(&front) = state.recent_sends.front() {
            if now.saturating_duration_since(front) >= WINDOW {
                state.recent_sends.pop_front();
            } else {
                break;
            }
        }

        let mut scheduled = now;
        if let Some(next_allowed) = state.next_allowed_at {
            if next_allowed > scheduled {
                scheduled = next_allowed;
            }
        }
        if self.policy.max_per_minute > 0 && state.recent_sends.len() >= self.policy.max_per_minute
        {
            if let Some(&oldest) = state.recent_sends.front() {
                let window_open = oldest + WINDOW;
                if window_open > scheduled {
                    scheduled = window_open;
                }
            }
        }

        let jitter_ms = u64::try_from(self.policy.max_jitter.as_millis()).unwrap_or(u64::MAX);
        let jitter = if jitter_ms > 0 {
            Duration::from_millis(random_bits % (jitter_ms + 1))
        } else {
            Duration::ZERO
        };

        state.recent_sends.push_back(scheduled);
        state.next_allowed_at = Some(scheduled + self.policy.min_interval + jitter);

        scheduled.saturating_duration_since(now)
    }
}

fn parse_u64_env(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_usize_env(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

fn random_u64() -> u64 {
    wechat_protocol::crypto::random::<8>()
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_spacing_jitter_and_sliding_minute_cap() {
        let pacer = SendPacer::new(PacingPolicy {
            min_interval: Duration::from_millis(1500),
            max_jitter: Duration::from_millis(1000),
            max_per_minute: 2,
        });
        let t0 = Instant::now();

        // First send goes immediately; next slot scheduled at t0 + 1500 + (500 % 1001) = t0 + 2000ms.
        assert_eq!(pacer.reserve_delay("acc", t0, 500), Duration::ZERO);

        // Second send at t0 + 500ms must wait 1500ms until t0 + 2000ms.
        let t1 = t0 + Duration::from_millis(500);
        assert_eq!(
            pacer.reserve_delay("acc", t1, 0),
            Duration::from_millis(1500)
        );

        // Third send at t0 + 4000ms hits the 2/min cap and waits until t0 + 60s.
        let t2 = t0 + Duration::from_secs(4);
        assert_eq!(pacer.reserve_delay("acc", t2, 0), Duration::from_secs(56));
    }
}
