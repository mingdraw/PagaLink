//! Only the gateway can acknowledge the request. A successful HTTP exchange
//! alone says nothing about dispatch, let alone delivery to the handset.
use super::{AuthChallenge, check_terminal, rejection, service_code};
use crate::error::{AtrError, AtrResult, HttpFailure, SmsIssue};
use reqwest::{StatusCode, blocking::Response, header::RETRY_AFTER};
use serde_json::Value;

#[derive(Debug, PartialEq)]
pub(super) struct Receipt {
    status: u16,
    previous: bool,
}

impl Receipt {
    pub(super) fn challenge(self, auth_id: String, custom: bool) -> AuthChallenge {
        AuthChallenge::NeedSmsCode {
            auth_id,
            custom,
            previous: self.previous,
            status: self.status,
        }
    }
}

pub(super) fn dispatch_reply(response: Response) -> AtrResult<Receipt> {
    let status = response.status();
    let retry = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|n| (1..=86_400).contains(n));
    classify(status, retry, &rejection(response))
}

fn flag(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        Value::String(s) if s == "1" || s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s == "0" || s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

fn classify(status: StatusCode, retry: Option<u32>, body: &Value) -> AtrResult<Receipt> {
    check_terminal(body)?;
    let code = service_code(body);
    let data = &body["data"];
    // Never return, print, or persist tips: even success text can contain a
    // phone number. Look for explicit failures in both supported envelopes.
    let hints: Vec<_> = [body, data]
        .into_iter()
        .flat_map(|v| ["message", "msg", "tips"].map(|k| &v[k]))
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect();
    let mentions = |words: &[&str]| hints.iter().any(|s| words.iter().any(|w| s.contains(w)));
    let fail = |issue| {
        Err(AtrError::Http(HttpFailure::SmsRequest {
            issue,
            status: status.as_u16(),
            code,
            retry_after: retry,
        }))
    };
    let previous = flag(&data["isPrevEffect"]) == Some(true)
        || mentions(&[
            "上次验证码仍有效",
            "上次验证码仍然有效",
            "上一次验证码仍有效",
            "上一次验证码仍然有效",
            "上次验证码尚未过期",
            "上条验证码仍有效",
            "previous code is still valid",
        ]);
    if mentions(&[
        "发送次数已达上限",
        "发送次数已达到上限",
        "发送次数已超限",
        "发送次数达到上限",
        "发送次数已用完",
        "验证码次数已达上限",
        "发送次数超过上限",
        "已超过最大发送次数",
        "短信次数已达上限",
        "短信发送已达上限",
        "短信额度已用完",
        "sms_send_over_limit",
        "sms quota exceeded",
        "sms limit exceeded",
        "daily limit exceeded",
    ]) {
        return fail(SmsIssue::Quota);
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || mentions(&[
            "过于频繁",
            "太频繁",
            "发送频繁",
            "请求频繁",
            "频率过高",
            "too many requests",
            "too frequently",
            "rate limit exceeded",
        ])
    {
        return fail(SmsIssue::RateLimited);
    }
    if code == Some(75_000_000)
        || mentions(&[
            "未设置手机号",
            "未绑定手机号",
            "未配置手机号",
            "未配置有效的号码",
            "未配置有效的手机",
            "no phone number",
        ])
    {
        return fail(SmsIssue::NoPhone);
    }
    if flag(&data["graphCheckCodeEnable"]) == Some(true)
        || mentions(&["请先完成图形验证", "请输入图形验证码", "captcha required"])
    {
        return fail(SmsIssue::Captcha);
    }
    if !status.is_success()
        || [body, data].iter().any(|v| {
            flag(&v["success"]) == Some(false) || (!previous && flag(&v["sent"]) == Some(false))
        })
        || mentions(&[
            "发送失败",
            "发送短信失败",
            "获取验证码失败",
            "下发失败",
            "failed to send",
            "sms send failed",
        ])
    {
        return fail(SmsIssue::Rejected);
    }
    // Some gateways explicitly keep the previous challenge alive. Never
    // treat a nonzero service code alone as proof that a new text was sent.
    let result = body["code"]
        .as_i64()
        .or_else(|| body["code"].as_str()?.parse().ok());
    match result {
        Some(0) if data.is_null() || data.is_object() => (),
        Some(0) => return fail(SmsIssue::Unconfirmed),
        Some(75_500_401) if previous => (),
        Some(75_500_401) | None => return fail(SmsIssue::Unconfirmed),
        _ => return fail(SmsIssue::Rejected),
    }
    Ok(Receipt {
        status: status.as_u16(),
        previous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bad_or_partial_replies_never_confirm_dispatch_or_echo_personal_data() {
        for (body, expected) in [
            (Value::Null, SmsIssue::Unconfirmed),
            (json!({"code":0, "data":false}), SmsIssue::Unconfirmed),
            (json!({"code":0, "success":false}), SmsIssue::Rejected),
            (
                json!({"code":"0", "data":{"sent":false}}),
                SmsIssue::Rejected,
            ),
            (
                json!({"code":10000001, "data":{"isPrevEffect":true}}),
                SmsIssue::Rejected,
            ),
            (
                json!({"code":0, "data":{"msg":"SMS quota exceeded"}}),
                SmsIssue::Quota,
            ),
            (json!({"code":"75000000","data":null}), SmsIssue::NoPhone),
            (
                json!({"code":0, "data":{"graphCheckCodeEnable":"1"}}),
                SmsIssue::Captcha,
            ),
            (
                json!({"code":123456, "message":"too many requests fixture-recipient"}),
                SmsIssue::RateLimited,
            ),
        ] {
            let err = classify(StatusCode::OK, None, &body).unwrap_err();
            assert!(!err.to_string().contains("fixture-recipient"));
            assert!(!err.to_string().contains("123456"));
            assert!(
                matches!(err,AtrError::Http(HttpFailure::SmsRequest{issue,..}) if issue == expected)
            );
        }
    }

    #[test]
    fn successful_dispatch_is_distinct_from_reuse_and_terminal_approval() {
        let success = json!({"code":"0","message":"发送成功，请勿重复发送","data":{"interval":60}});
        assert!(!classify(StatusCode::OK, None, &success).unwrap().previous);
        let previous = json!({"code":75500401,"data":{"tips":"上次验证码仍然有效"}});
        assert!(classify(StatusCode::OK, None, &previous).unwrap().previous);
        assert!(matches!(
            classify(StatusCode::TOO_MANY_REQUESTS, Some(35), &previous),
            Err(AtrError::Http(HttpFailure::SmsRequest {
                issue: SmsIssue::RateLimited,
                retry_after: Some(35),
                ..
            }))
        ));
        let pending = json!({"code":75500501, "data":null});
        assert!(matches!(
            classify(StatusCode::UNPROCESSABLE_ENTITY, None, &pending),
            Err(AtrError::Http(HttpFailure::Terminal(75_500_501)))
        ));
    }
}
