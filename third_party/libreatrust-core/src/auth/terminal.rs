//! aTrust terminal enrollment. Link selection and signing parameters are scoped to
//! this login, never part of a saved session or a resource refresh.
use super::*;
use crate::types::TrustedDevice;
use hmac::{Hmac, Mac};
use hyper_util::client::legacy::connect::HttpInfo;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

#[cfg(test)]
mod tests;

#[derive(Debug, Deserialize)]
pub(super) struct ReportParameters {
    #[serde(default, rename = "devicePubKeyMod")]
    modulus: String,
    #[serde(default, rename = "devicePubKeyExp")]
    exponent: String,
    #[serde(default)]
    challenge: String,
}

#[derive(Default)]
pub(super) struct Enrollment {
    report_key: Option<[u8; 32]>,
    local: Option<IpAddr>,
    offered: bool,
    link_reported: bool,
    // Some checks already contain a complete quota receipt. Keep it here
    // until the user asks to bind, without replaying a gateway operation.
    selection: Option<Box<(Replacement, AuthChallenge)>>,
}

impl std::fmt::Debug for Enrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrollment").finish_non_exhaustive()
    }
}

impl Enrollment {
    pub(super) fn set_parameters(&mut self, parameters: Option<ReportParameters>) {
        // Public protocol salt. This request signature is independent of
        // both gateway TLS verification and the key for managed TCP.
        const SALT: &[u8] = b"3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq";
        self.report_key = parameters.map(|p| {
            let first = Sha256::new()
                .chain_update(p.modulus)
                .chain_update(p.exponent)
                .chain_update(SALT)
                .finalize();
            let second = Sha256::new()
                .chain_update(hex::encode_upper(first))
                .chain_update(p.challenge)
                .finalize();
            std::array::from_fn(|i| first[i] ^ second[i])
        });
    }

    pub(super) fn signature(&self, url: &Url, body: &[u8]) -> Option<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.report_key.as_ref()?).ok()?;
        mac.update(url[url::Position::BeforePath..].as_bytes());
        mac.update(body);
        Some(hex::encode_upper(mac.finalize().into_bytes()))
    }

    pub(super) fn record_link(&mut self, response: &Response) {
        self.local = response
            .extensions()
            .get::<HttpInfo>()
            .map(|info| info.local_addr().ip());
    }

    fn take_link(&mut self, lookup: impl FnOnce(IpAddr) -> Option<[u8; 6]>) -> AtrResult<[u8; 6]> {
        self.local
            .take()
            .and_then(lookup)
            .ok_or(AtrError::Http(HttpFailure::LinkUnavailable))
    }
}

pub(super) const BIND: &str = "auth/bindAuthDevice";

pub(super) fn binding_step(report_link: bool) -> AuthStep {
    AuthStep {
        service: BIND.into(),
        auth_id: String::new(),
        sms_mode: None,
        report_link,
    }
}

pub(super) enum Source {
    Report { with_link: bool },
    Check,
}

// Some gateways report an unrecognized client *and* advance the login to
// bindAuthDevice. Follow only this explicit local service, never an error
// message, a URL, or an unrelated entry in a list of alternative factors.
impl Enrollment {
    pub(super) fn binding_reply(
        &mut self,
        http: StatusCode,
        body: &Value,
        source: Source,
    ) -> Option<AuthStep> {
        if !http.is_success() && http != StatusCode::UNPROCESSABLE_ENTITY {
            return None;
        }
        self.link_reported |= matches!(source, Source::Report { with_link: true });
        let code = service_code(body);
        let data = &body["data"];
        let next = data.get("nextService");
        let list = data.get("nextServiceList");
        let explicit = match next {
            Some(s) if s != "" => s == BIND,
            _ => matches!(list.and_then(Value::as_array).map(Vec::as_slice),
                Some([only]) if only.get("authType").is_some_and(|t| t == BIND)),
        };
        if (code == Some(75_500_311) || explicit)
            && let Some(selection) = Replacement::receipt(http, body)
        {
            self.selection = Some(Box::new(selection));
            return Some(binding_step(false));
        }
        match code {
            Some(75_500_500) => Some(binding_step(false)),
            Some(75_500_503) => {
                let current = data.get("currentService");
                let correct_stage = current.is_none_or(|s| {
                    s == "auth/authCheck"
                        || matches!(source, Source::Report { .. }) && s == "public/reportEnv"
                });
                if !correct_stage || data.get("type").is_some_and(|t| t != "trustDevice") {
                    return None;
                }
                if explicit {
                    return Some(binding_step(false));
                }
                // A bare 503 can ask for the active link once. Conflicting
                // factors are a refusal, not permission to disclose it.
                (!self.link_reported
                    && !self.offered
                    && next.is_none_or(|s| s == "")
                    && list.is_none_or(|items| items.as_array().is_some_and(Vec::is_empty)))
                .then(|| binding_step(true))
            }
            _ if matches!(source, Source::Report { .. })
                && explicit
                && http.is_success()
                && body.get("code").is_some_and(|c| c == 0 || c == "0")
                && body.get("success").is_none_or(|ok| ok == true) =>
            {
                Some(binding_step(false))
            }
            _ => None,
        }
    }
}

/// Only the outstanding challenge knows how to translate a row into a binding.
#[derive(Clone)]
pub(super) struct Replacement {
    ids: Vec<String>,
    required: u8,
}

impl std::fmt::Debug for Replacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replacement").finish_non_exhaustive()
    }
}

impl Replacement {
    fn receipt(http: StatusCode, body: &Value) -> Option<(Self, AuthChallenge)> {
        let quota = service_code(body) == Some(75_500_311)
            && (http.is_success() || http == StatusCode::UNPROCESSABLE_ENTITY);
        let needs_selection = http.is_success()
            && body.get("code").is_some_and(|c| c == 0 || c == "0")
            && body.get("success").is_none_or(|ok| ok == true)
            && body
                .pointer("/data/bindStatus")
                .is_some_and(|s| s == 1 || s == "1");
        if quota || needs_selection {
            Self::from_quota(body.get("data")?)
        } else {
            None
        }
    }

    fn from_quota(data: &Value) -> Option<(Self, AuthChallenge)> {
        fn count(value: &Value) -> Option<u32> {
            match value.as_str() {
                Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
                _ => value.as_u64()?.try_into().ok(),
            }
        }
        let list = data.get("trustedDeviceList")?.as_array()?;
        if !(1..=32).contains(&list.len()) {
            return None;
        }
        let limit = count(data.get("bindNumLimit")?)?;
        let current = match data.get("curBindNum") {
            Some(n) => count(n)?,
            None => list.len() as u32,
        };
        if limit == 0 || current < limit || current < list.len() as u32 {
            return None;
        }
        let required = current - limit + 1;
        if required > list.len() as u32 {
            return None;
        }
        let required = required as u8;
        let mut ids = Vec::with_capacity(list.len());
        let mut devices = Vec::with_capacity(list.len());
        for row in list {
            let id = row.get("id")?.as_str()?;
            if id.is_empty()
                || id.len() > 512
                || id.trim() != id
                || id.chars().any(char::is_control)
                || ids.iter().any(|stored| stored == id)
            {
                return None;
            }
            let label = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or("").trim();
            let name = label("deviceName");
            let platform = match label("os") {
                "" => label("deviceType"),
                os => os,
            };
            let bound_at = label("bindTime");
            if (name.is_empty() && platform.is_empty()) || [name, platform, bound_at].contains(&id)
            {
                return None;
            }
            ids.push(id.to_owned());
            devices.push(TrustedDevice {
                name: name.to_owned(),
                platform: platform.to_owned(),
                bound_at: bound_at.to_owned(),
            });
        }
        Some((
            Self { ids, required },
            AuthChallenge::SelectTrustedDevices {
                limit,
                required,
                devices,
            },
        ))
    }

    fn selected(&self, indices: &[usize]) -> Option<Vec<String>> {
        if indices.len() != self.required as usize
            || indices.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        indices.iter().map(|&i| self.ids.get(i).cloned()).collect()
    }
}

/// An explicit service can request binding. A grant, SMS, or arbitrary error
/// message cannot. The initial terminal report and authCheck can also
/// explicitly request binding by service code after issuance of a ticket.
pub(super) fn checked_step(
    response: Response,
    check: Option<&mut Enrollment>,
) -> AtrResult<AuthStep> {
    let status = response.status();
    let body = rejection(response);
    let auth_check = check.is_some();
    if let Some(enrollment) = check
        && let Some(step) = enrollment.binding_reply(status, &body, Source::Check)
    {
        return Ok(step);
    }
    if !status.is_success() && status != StatusCode::UNPROCESSABLE_ENTITY {
        if status.is_client_error() && !matches!(service_code(&body), Some(75_500_500 | 75_500_503))
        {
            check_terminal(&body)?;
        }
        return Err(AtrError::Http(HttpFailure::Status(status.as_u16())));
    }
    check_terminal(&body)?;
    if !status.is_success() {
        return Err(AtrError::Http(HttpFailure::CheckRejected(service_code(
            &body,
        ))));
    }
    step_data(body, auth_check)
}

fn step_data(mut body: Value, auth_check: bool) -> AtrResult<AuthStep> {
    // Older authCheck replies omit either the empty service list or the
    // success code. Never treat an empty object or a failed response as a grant.
    let ok = match body.get("code") {
        Some(code) => code == 0 || code == "0",
        None => auth_check && body.get("data").is_some_and(Value::is_object),
    };
    if !ok || body.get("success").is_some_and(|v| v != true) {
        return Err(AtrError::Http(HttpFailure::CheckRejected(service_code(
            &body,
        ))));
    }
    let data = match body.get_mut("data") {
        None if auth_check => AuthStepData::default(),
        Some(data) if data.is_object() => serde_json::from_value(data.take())
            .map_err(|_| AtrError::Http(HttpFailure::PasswordResponse))?,
        _ => return Err(AtrError::Http(HttpFailure::PasswordResponse)),
    };
    Ok(auth_step_from_data(data))
}

impl AuthSession {
    /// Resolve only the link used by the completed password exchange. Ordinary
    /// login can continue without a unique physical link. A legacy explicit
    /// request or a required follow-up report still fails if it is unavailable.
    pub(super) fn password_report_link(
        &mut self,
        required: bool,
        lookup: impl FnOnce(IpAddr) -> Option<[u8; 6]>,
    ) -> AtrResult<Option<[u8; 6]>> {
        if self.ticket.is_empty() || !self.config.request_terminal_trust {
            return Ok(None);
        }
        if required {
            return self.enrollment.take_link(lookup).map(Some);
        }
        Ok(if self.config.report_terminal_mac {
            self.enrollment.local.take().and_then(lookup)
        } else {
            None
        })
    }

    pub(super) fn offer_binding(&mut self, report_link: bool) -> AtrResult<AuthChallenge> {
        if !self.config.request_terminal_trust || self.ticket.is_empty() || self.enrollment.offered
        {
            return Err(AtrError::Http(
                if self.enrollment.selection.take().is_some() {
                    HttpFailure::BindingLimit
                } else if report_link {
                    HttpFailure::Terminal(75_500_503)
                } else {
                    HttpFailure::BindingRequired
                },
            ));
        }
        self.enrollment.offered = true;
        self.pending = Some(PendingFlow::Bind { report_link });
        Ok(AuthChallenge::ConfirmDeviceBinding { report_link })
    }

    /// Consume one confirmation before any I/O. Never replay a password,
    /// verification answer or binding request after a refusal or lost reply.
    pub fn confirm_device_binding(&mut self) -> AtrResult<AuthChallenge> {
        self.confirm_binding_with(pagalink_underlay::physical_mac)
    }

    fn confirm_binding_with(
        &mut self,
        lookup: impl FnOnce(IpAddr) -> Option<[u8; 6]>,
    ) -> AtrResult<AuthChallenge> {
        let Some(PendingFlow::Bind { report_link }) = self.pending else {
            return Err(AtrError::InvalidState("no pending terminal binding".into()));
        };
        self.pending = None;
        if report_link {
            let link = self.enrollment.take_link(lookup)?;
            let step = match self.report_env(Some(link))? {
                Some(step) => step,
                None => self.auth_check()?,
            };
            if step.service != BIND || step.report_link {
                return self.continue_auth(step);
            }
        }
        if let Some(selection) = self.enrollment.selection.take() {
            let (offered, prompt) = *selection;
            self.pending = Some(PendingFlow::Replace(offered));
            return Ok(prompt);
        }
        self.bind_terminal(&[])
    }

    /// Submit one explicitly chosen set from the current quota response. A
    /// second limit or an indeterminate result must never replay this request.
    pub fn replace_trusted_devices(&mut self, indices: &[usize]) -> AtrResult<AuthChallenge> {
        let Some(PendingFlow::Replace(offered)) = self.pending.as_ref() else {
            return Err(AtrError::InvalidState(
                "no pending terminal selection".into(),
            ));
        };
        let ids = offered
            .selected(indices)
            .ok_or_else(|| AtrError::InvalidArgument("invalid terminal selection".into()))?;
        self.pending = None;
        self.bind_terminal(&ids)
    }

    fn bind_terminal(&mut self, ids: &[String]) -> AtrResult<AuthChallenge> {
        let url = url_with_params(
            self.base_url.join("/passport/v1/auth/bindAuthDevice")?,
            &self.shared_params(),
        )?;
        let response = self
            .client
            .post(url)
            .header("User-Agent", &self.config.user_agent)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .body(json!({"reason": "", "unbindList": json!(ids).to_string()}).to_string())
            .send()?;
        self.record_response_cookies(&response, self.config.retain_login_cookies);
        let http = response.status();
        let body = rejection(response);
        if ids.is_empty()
            && let Some((offered, prompt)) = Replacement::receipt(http, &body)
        {
            self.pending = Some(PendingFlow::Replace(offered));
            return Ok(prompt);
        }
        check_terminal(&body)?;
        if !http.is_success() && http != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(AtrError::Http(HttpFailure::Status(http.as_u16())));
        }
        let rejected = if ids.is_empty() {
            HttpFailure::BindingRejected(service_code(&body))
        } else {
            HttpFailure::ReplacementRejected(service_code(&body))
        };
        if !http.is_success() {
            return Err(AtrError::Http(rejected));
        }
        if let Some(status) = body.pointer("/data/bindStatus") {
            if status == 1 || status == "1" {
                return Err(AtrError::Http(HttpFailure::BindingLimit));
            }
            if status != 0 && status != "0" {
                return Err(AtrError::Http(rejected));
            }
        }
        let mut step = step_data(body, false).map_err(|_| AtrError::Http(rejected))?;
        // A binding receipt is not evidence of a completed sign-in.
        if step.service.is_empty() {
            step = self.auth_check()?;
        }
        self.continue_auth(step)
    }

    pub(super) fn enhanced_step(&mut self, step: &AuthStep) -> AtrResult<AuthStep> {
        let path = match step.service.as_str() {
            "auth/preEnhancedAuth" => "/passport/v1/auth/preEnhancedAuth",
            "auth/enhancedConfirm" => "/passport/v1/auth/enhancedConfirm",
            "auth/enhancedDone" => "/passport/v1/auth/enhancedDone",
            _ => return Err(AtrError::Unsupported("unsupported terminal step".into())),
        };
        let mut url = url_with_params(self.base_url.join(path)?, &self.shared_params())?;
        if !step.auth_id.is_empty() {
            url.query_pairs_mut().append_pair("authId", &step.auth_id);
        }
        let response = self
            .client
            .get(url)
            .header("User-Agent", &self.config.user_agent)
            .header("x-csrf-token", &self.csrf_token)
            .header("x-sdp-traceid", self.trace_id())
            .send()?;
        self.capture_cookies(&response)?;
        checked_step(response, None)
    }
}
