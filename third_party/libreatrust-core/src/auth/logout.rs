use serde_json::Value;

/// Only a closed set of categories leaves the response parser. The web API
/// does not always supply a reason when an online session is invalidated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutReason {
    Timeout,
    Administrator,
    OtherLogin,
    OutsideHours,
    Ended,
}

pub(super) fn reason(body: &Value) -> Option<LogoutReason> {
    // Some gateways expose the aTrust logout event subtype, others only a
    // fixed reason. Never search arbitrary descriptions for "timeout"/"kick".
    let value = [
        "/data/logoutReason",
        "/logoutReason",
        "/data/subType",
        "/subType",
        "/data/reason",
        "/reason",
        "/message",
        "/msg",
    ]
    .iter()
    .find_map(|field| body.pointer(field)?.as_str())?;
    if value.len() > 96 {
        return None;
    }
    Some(match value.trim().to_ascii_lowercase().as_str() {
        "user.logout_by_session_timeout"
        | "user.timeout_offline"
        | "user.logout_by_no_operation_timeout"
        | "user.logout_by_reach_online_duration"
        | "logout_timeout"
        | "session_timeout"
        | "session timeout"
        | "session timed out"
        | "会话超时"
        | "登录会话超时"
        | "登录超时" => LogoutReason::Timeout,
        "user.logout_by_admin"
        | "logout_adminkick"
        | "admin_kick"
        | "被管理员强制注销"
        | "管理员强制下线" => LogoutReason::Administrator,
        "user.logout_by_relogin"
        | "logout_privatekick"
        | "other_login"
        | "账号已在其他设备登录" => LogoutReason::OtherLogin,
        "user.logout_by_time_plan" | "logout_notin_timeplan" => LogoutReason::OutsideHours,
        "user.logout" | "session expired" | "会话已失效" => LogoutReason::Ended,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_specific_logout_reasons_are_classified() {
        for (tag, expected) in [
            ("user.logout_by_admin", LogoutReason::Administrator),
            ("user.logout_by_relogin", LogoutReason::OtherLogin),
            ("user.timeout_offline", LogoutReason::Timeout),
            ("user.logout_by_no_operation_timeout", LogoutReason::Timeout),
            (
                "user.logout_by_reach_online_duration",
                LogoutReason::Timeout,
            ),
            ("user.logout_by_time_plan", LogoutReason::OutsideHours),
            ("session expired", LogoutReason::Ended),
        ] {
            assert_eq!(reason(&json!({"data":{"subType":tag}})), Some(expected));
        }
        for text in [
            "timeout",
            "gateway timeout",
            "user.logout_by_admin other",
            "connection timed out",
        ] {
            assert_eq!(reason(&json!({"message":text})), None);
        }
    }
}
