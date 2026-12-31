//! Proactive risk-control safeguards: detect live WeChat security restriction
//! notices from `weixin` and immediately halt local session activity before the
//! server issues a forced disconnect (~90-110s later), preventing repeat retries
//! during a restriction window.

use crate::Core;
use serde_json::json;
use wechat_protocol::wire::AddMessage;

fn circuit_breaker_enabled() -> bool {
    std::env::var("AGENT_WECHAT_RISK_CIRCUIT_BREAKER").as_deref() != Ok("0")
}

/// Returns `true` when `message` is an inbound WeChat security restriction
/// notice pushed by the official `weixin` system account (e.g. `scene_type=8`
/// "微信安全提醒" warning of abnormal/unofficial client usage).
pub(crate) fn is_security_restriction_notice(message: &AddMessage) -> bool {
    if message.outgoing || message.from != "weixin" {
        return false;
    }
    let Ok(body) = std::str::from_utf8(&message.content) else {
        return false;
    };
    let has_security_title = body.contains("微信安全提醒")
        || body.contains("WeChat Security")
        || body.contains("security_center");
    let has_restriction_signal = body.contains("scene_type=8")
        || body.contains("scene_type=\"8\"")
        || body.contains("scene_type='8'")
        || body.contains("非官方客户端")
        || body.contains("限制扫码登录")
        || body.contains("异常的使用行为")
        || body.contains("限制在其他设备登录")
        || body.contains("unofficial client");
    has_security_title && has_restriction_signal
}

impl Core {
    /// Log a visible warning and trip a local-only sign-out immediately when a
    /// live security restriction notice arrives from `weixin`.
    pub(crate) fn maybe_trip_security_circuit_breaker(
        &self,
        account: &str,
        origin: &str,
        message: &AddMessage,
    ) {
        if origin != "live" || !circuit_breaker_enabled() {
            return;
        }
        if !is_security_restriction_notice(message) {
            return;
        }
        eprintln!(
            "[risk-guard] account={account} received live WeChat security restriction notice from `weixin`; tripping local logout circuit breaker to prevent retry escalation"
        );
        let dedupe_key = format!(
            "risk-guard:security-notice:{}",
            message
                .server_message_id
                .as_deref()
                .unwrap_or("live")
        );
        let _ = self.store.append_event_once(
            account,
            &dedupe_key,
            &wechat_store::Diagnostic::new(
                wechat_store::EventKind::AccountPush,
                json!({
                    "state": "risk_circuit_breaker",
                    "reason": "weixin_security_notice",
                    "action": "local_logout"
                }),
            ),
        );
        if let Err(error) = self.logout_local(account) {
            eprintln!(
                "[risk-guard] account={account} failed to execute local logout circuit breaker: {error}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_msg(from: &str, outgoing: bool, content: &str) -> AddMessage {
        AddMessage {
            from: from.into(),
            to: "wxid_self".into(),
            peer: from.into(),
            sender_id: Some(from.into()),
            outgoing,
            server_message_id: Some("1001".into()),
            numbered1: 0,
            message_type: 49,
            content: content.as_bytes().to_vec(),
            content_text: None,
            numbered6: 0,
            numbered7: 0,
            inline_data: vec![],
            created_at: 1_700_000_000,
            msgsource: None,
            opaque11: None,
            numbered13: None,
            server_sequence: None,
            raw: vec![],
        }
    }

    #[test]
    fn detects_only_inbound_weixin_security_restriction_notices() {
        let notice = sample_msg(
            "weixin",
            false,
            "<msg><appmsg><title>微信安全提醒</title><des>该微信号因存在异常的使用行为（如使用辅助工具、模拟器等非官方客户端程序）</des><url>https://weixin110.qq.com?scene_type=8</url></appmsg></msg>",
        );
        assert!(is_security_restriction_notice(&notice));

        // Ordinary friend quoting the same text must never trip the breaker.
        let friend = sample_msg(
            "wxid_friend",
            false,
            "微信安全提醒 非官方客户端 scene_type=8",
        );
        assert!(!is_security_restriction_notice(&friend));

        // Outgoing messages must never trip the breaker.
        let outgoing = sample_msg("weixin", true, "微信安全提醒 非官方客户端 scene_type=8");
        assert!(!is_security_restriction_notice(&outgoing));

        // Benign weixin update notice without restriction signals must not trip.
        let benign = sample_msg("weixin", false, "<msg><appmsg><title>微信安全提醒</title><des>欢迎使用新版微信</des></appmsg></msg>");
        assert!(!is_security_restriction_notice(&benign));
    }
}
