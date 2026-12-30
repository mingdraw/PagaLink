//! Authentication choices are attached to a concrete inspection or challenge.
//! The caller cannot supply a certificate object or an arbitrary realm suffix.
use super::*;
use pagalink_app_core::backend::{CertificateDecision, LoginInput};
use pagalink_contracts::{
    GatewayCertificate, Secret,
    wire::{Challenge, ChallengeKind, GatewayInfo, LoginRealm, SessionId, now},
};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(uniffi::Record, Clone, Debug)]
pub struct CertificateInfo {
    pub endpoint: String,
    pub sha256: Vec<u8>,
    pub not_after: u64,
    pub name_matches: bool,
}
impl From<&GatewayCertificate> for CertificateInfo {
    fn from(c: &GatewayCertificate) -> Self {
        Self {
            endpoint: c.target.to_string(),
            sha256: c.sha256.to_vec(),
            not_after: c.not_after,
            name_matches: c.name_matches,
        }
    }
}
#[derive(uniffi::Enum, Clone, Copy, Debug)]
pub enum TrustDecision {
    Cancel,
    Once,
    Remember,
}
impl From<TrustDecision> for CertificateDecision {
    fn from(d: TrustDecision) -> Self {
        match d {
            TrustDecision::Cancel => Self::Cancel,
            TrustDecision::Once => Self::Once,
            TrustDecision::Remember => Self::Remember,
        }
    }
}
#[derive(uniffi::Record, Clone, Debug)]
pub struct Realm {
    pub name: String,
    pub domain: String,
}
impl From<&LoginRealm> for Realm {
    fn from(r: &LoginRealm) -> Self {
        Self {
            name: r.name.clone(),
            domain: r.domain.clone(),
        }
    }
}
#[derive(uniffi::Record, Debug)]
pub struct GatewayReview {
    pub profile: String,
    pub version: u64,
    pub ticket: String,
    pub certificate: Option<CertificateInfo>,
    pub realms: Vec<Realm>,
    pub other_methods: Vec<String>,
    pub captcha: bool,
}
pub(super) struct Probe {
    version: u64,
    ticket: Uuid,
    created: Instant,
    info: GatewayInfo,
    approval: Option<(GatewayCertificate, bool)>,
}

// At most one gateway request can publish a ticket for a given profile.
// Release the reservation even when a native caller cancels its future.
struct Inspecting<'a>(&'a Mutex<HashSet<Uuid>>, Uuid);
impl<'a> Inspecting<'a> {
    fn acquire(set: &'a Mutex<HashSet<Uuid>>, profile: Uuid) -> Result<Self> {
        if !set.lock().unwrap().insert(profile) {
            return Err(CoreError::Busy);
        }
        Ok(Self(set, profile))
    }
}
impl Drop for Inspecting<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}
impl Probe {
    fn review(&self, key: Uuid) -> GatewayReview {
        let mut review = GatewayReview {
            profile: key.to_string(),
            version: self.version,
            ticket: self.ticket.to_string(),
            certificate: None,
            realms: vec![],
            other_methods: vec![],
            captcha: false,
        };
        match &self.info {
            GatewayInfo::Untrusted(c) => review.certificate = Some(c.into()),
            GatewayInfo::LoginMethods(m) => {
                review.realms = m.passwords.iter().map(Into::into).collect();
                review.other_methods = m.other.clone();
            }
            GatewayInfo::PasswordSetup { captcha } => review.captcha = *captcha,
            GatewayInfo::Tls => (),
        }
        review
    }
    fn realm(&self, index: Option<u32>) -> Result<Option<String>> {
        match &self.info {
            GatewayInfo::Untrusted(_) => Err(Fault::Certificate.into()),
            GatewayInfo::LoginMethods(m) => {
                let row = match (index, m.passwords.len()) {
                    (_, 0) => return Err(Fault::Unsupported.into()),
                    (None, 1) => 0,
                    (Some(i), _) => i as usize,
                    _ => return Err(CoreError::Invalid),
                };
                Ok(Some(
                    m.passwords
                        .get(row)
                        .ok_or(CoreError::Invalid)?
                        .domain
                        .clone(),
                ))
            }
            _ if index.is_some() => Err(CoreError::Invalid),
            _ => Ok(None),
        }
    }
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct QuestionKey {
    pub profile: String,
    pub generation: u64,
    pub boot: String,
    pub question: String,
    pub version: u64,
}
impl QuestionKey {
    fn new(s: SessionId, q: Uuid, version: u64) -> Self {
        Self {
            profile: s.profile.to_string(),
            generation: s.generation,
            boot: s.boot.to_string(),
            question: q.to_string(),
            version,
        }
    }
    fn session(&self) -> Result<SessionId> {
        Ok(SessionId {
            profile: id(&self.profile)?,
            generation: self.generation,
            boot: id(&self.boot)?,
        })
    }
    fn current<'a>(&self, v: &'a View) -> Result<(SessionId, &'a Challenge)> {
        let session = self.session()?;
        let question = id(&self.question)?;
        let q = v
            .sessions
            .get(&session.profile)
            .filter(|s| s.id == session)
            .and_then(|s| s.challenge.as_ref())
            .filter(|q| q.id == question && q.expires_at > now())
            .ok_or(CoreError::Stale)?;
        Ok((session, q))
    }
}
#[derive(uniffi::Record, Clone, Debug)]
pub struct Terminal {
    pub name: String,
    pub platform: String,
    pub bound_at: String,
}
#[derive(uniffi::Enum, Debug)]
pub enum Prompt {
    Sms,
    Otp,
    Radius,
    Captcha {
        image: Vec<u8>,
        width: u32,
        height: u32,
        can_report_link: bool,
    },
    Realm {
        choices: Vec<Realm>,
    },
    Certificate {
        certificate: CertificateInfo,
    },
    SmsReceipt {
        custom: bool,
        previous: bool,
        status: u16,
    },
    ConfirmSms,
    ConfirmBinding {
        report_link: bool,
    },
    ReplaceTerminals {
        limit: u32,
        required: u8,
        devices: Vec<Terminal>,
    },
}
#[derive(uniffi::Record, Debug)]
pub struct LoginChallenge {
    pub key: QuestionKey,
    pub expires_at: u64,
    pub prompt: Prompt,
}
#[derive(uniffi::Record, Debug)]
pub struct NodeReview {
    pub key: QuestionKey,
    pub gateway: String,
    pub certificate: CertificateInfo,
    pub chain_sha256: Vec<u8>,
    pub expires_at: u64,
}
#[derive(uniffi::Record, Copy, Clone)]
pub struct Pixel {
    pub x: u32,
    pub y: u32,
}

fn dimensions(c: &Challenge) -> Result<(u32, u32)> {
    if c.image.len() > 512 * 1024 {
        return Err(CoreError::Invalid);
    }
    let size = imagesize::blob_size(&c.image).map_err(|_| CoreError::Invalid)?;
    if !(1..=2048).contains(&size.width) || !(1..=2048).contains(&size.height) {
        return Err(CoreError::Invalid);
    }
    Ok((size.width as u32, size.height as u32))
}
fn clicks(q: &Challenge, points: Vec<Pixel>) -> Result<Secret> {
    if !matches!(
        q.kind,
        ChallengeKind::Captcha | ChallengeKind::ATrustCaptcha
    ) || !(1..=64).contains(&points.len())
    {
        return Err(CoreError::Invalid);
    }
    let (width, height) = dimensions(q)?;
    if points.iter().any(|p| p.x >= width || p.y >= height) {
        return Err(CoreError::Invalid);
    }
    let coordinates = Zeroizing::new(points.into_iter().map(|p| [p.x, p.y]).collect::<Vec<_>>());
    #[derive(serde::Serialize)]
    struct Clicks<'a> {
        coordinates: &'a [[u32; 2]],
        width: u32,
        height: u32,
    }
    let result = Secret::new(
        serde_json::to_string(&Clicks {
            coordinates: &coordinates,
            width,
            height,
        })
        .map_err(|_| CoreError::Invalid)?,
    );
    if result.expose().len() > 512 {
        return Err(CoreError::Invalid);
    }
    Ok(result)
}
fn answer(session: SessionId, q: &Challenge, value: Secret, report_link: bool) -> Result<Action> {
    if report_link {
        if q.kind != ChallengeKind::ATrustCaptcha {
            return Err(CoreError::Invalid);
        }
        return Ok(Action::ATrustCaptchaWithLink(session, q.id, value));
    }
    Ok(Action::Answer(session, q.id, value))
}
impl MobileCore {
    fn take_probe(&self, key: Uuid, ticket: &str) -> Result<Probe> {
        let ticket = id(ticket)?;
        let mut probes = self.probes.lock().unwrap();
        if !probes.get(&key).is_some_and(|p| p.ticket == ticket) {
            return Err(CoreError::Stale);
        }
        let probe = probes.remove(&key).ok_or(CoreError::Stale)?;
        if probe.created.elapsed() > Duration::from_secs(180) {
            return Err(CoreError::Stale);
        }
        self.edit(probe.version)?;
        Ok(probe)
    }
    async fn inspect(
        &self,
        key: Uuid,
        version: u64,
        approval: Option<(GatewayCertificate, bool)>,
    ) -> Result<GatewayReview> {
        let view = self.edit(version)?;
        view.profile(key).ok_or(CoreError::Stale)?;
        let _reservation = Inspecting::acquire(&self.inspecting, key)?;
        self.probes.lock().unwrap().remove(&key);
        let (reply, rx) = async_channel::bounded(1);
        self.client.send(Action::CheckGateway {
            profile: key,
            version,
            approved: approval.as_ref().map(|(c, _)| c.clone()),
            reply,
        })?;
        let info = rx.recv().await.map_err(|_| CoreError::Stale)??;
        self.edit(version)?;
        let probe = Probe {
            version,
            ticket: Uuid::new_v4(),
            created: Instant::now(),
            info,
            approval,
        };
        let review = probe.review(key);
        let mut probes = self.probes.lock().unwrap();
        probes.retain(|_, item| {
            item.version == version && item.created.elapsed() < Duration::from_secs(180)
        });
        if probes.len() >= 32 && !probes.contains_key(&key) {
            return Err(CoreError::Busy);
        }
        probes.insert(key, probe);
        Ok(review)
    }
}
#[uniffi::export]
impl MobileCore {
    /// No username or password is accepted until the current endpoint and
    /// any certificate exception have been inspected.
    pub async fn inspect_gateway(&self, profile: String, version: u64) -> Result<GatewayReview> {
        let key = id(&profile)?;
        self.inspect(key, version, None).await
    }
    pub async fn review_gateway(
        &self,
        profile: String,
        ticket: String,
        sha256: Vec<u8>,
        decision: TrustDecision,
    ) -> Result<Option<GatewayReview>> {
        let key = id(&profile)?;
        let probe = self.take_probe(key, &ticket)?;
        let GatewayInfo::Untrusted(c) = probe.info else {
            return Err(CoreError::Stale);
        };
        if matches!(decision, TrustDecision::Cancel) {
            return Ok(None);
        }
        if c.sha256.as_slice() != sha256 || c.not_after <= now() {
            return Err(CoreError::Stale);
        }
        let approval = Some((c, matches!(decision, TrustDecision::Remember)));
        Ok(Some(self.inspect(key, probe.version, approval).await?))
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn login(
        &self,
        profile: String,
        ticket: String,
        realm: Option<u32>,
        username: String,
        password: String,
        remember: bool,
        auto_connect: bool,
    ) -> Result<()> {
        let password = Secret::new(password);
        let key = id(&profile)?;
        let probe = self.take_probe(key, &ticket)?;
        let input = LoginInput {
            version: probe.version,
            username,
            password,
            auto_connect,
            realm: probe.realm(realm)?,
            approval: probe.approval,
        };
        self.dispatch(Action::Start {
            profile: key,
            password: Some(Box::new(input)),
            remember,
        })
        .await
    }
    pub async fn connect_saved(&self, profile: String) -> Result<()> {
        self.dispatch(Action::Start {
            profile: id(&profile)?,
            password: None,
            remember: false,
        })
        .await
    }
    pub fn challenge(&self, profile: String) -> Result<Option<LoginChallenge>> {
        let v = self.view()?;
        let Some(s) = v.sessions.get(&id(&profile)?) else {
            return Ok(None);
        };
        let Some(q) = s.challenge.as_ref().filter(|q| q.expires_at > now()) else {
            return Ok(None);
        };
        let prompt = match &q.kind {
            ChallengeKind::Sms => Prompt::Sms,
            ChallengeKind::Otp | ChallengeKind::Demo => Prompt::Otp,
            ChallengeKind::Radius => Prompt::Radius,
            ChallengeKind::Captcha | ChallengeKind::ATrustCaptcha => {
                let (width, height) = dimensions(q)?;
                Prompt::Captcha {
                    image: q.image.clone(),
                    width,
                    height,
                    can_report_link: q.kind == ChallengeKind::ATrustCaptcha,
                }
            }
            ChallengeKind::LoginRealm(choices) => Prompt::Realm {
                choices: choices.iter().map(Into::into).collect(),
            },
            ChallengeKind::Certificate(cert) => Prompt::Certificate {
                certificate: cert.into(),
            },
            ChallengeKind::ATrustSms {
                custom,
                previous,
                status,
            } => Prompt::SmsReceipt {
                custom: *custom,
                previous: *previous,
                status: *status,
            },
            ChallengeKind::ATrustSmsDispatch => Prompt::ConfirmSms,
            ChallengeKind::ATrustBind { report_link } => Prompt::ConfirmBinding {
                report_link: *report_link,
            },
            ChallengeKind::ATrustReplace(options) => Prompt::ReplaceTerminals {
                limit: options.limit,
                required: options.required,
                devices: options
                    .devices
                    .iter()
                    .map(|d| Terminal {
                        name: d.name.clone(),
                        platform: d.platform.clone(),
                        bound_at: d.bound_at.clone(),
                    })
                    .collect(),
            },
        };
        Ok(Some(LoginChallenge {
            key: QuestionKey::new(s.id, q.id, v.version),
            expires_at: q.expires_at,
            prompt,
        }))
    }
    pub async fn submit_text(
        &self,
        key: QuestionKey,
        value: String,
        report_link: bool,
    ) -> Result<()> {
        let value = Secret::new(value);
        let view = self.view()?;
        let (session, q) = key.current(&view)?;
        if !matches!(
            q.kind,
            ChallengeKind::Sms
                | ChallengeKind::Otp
                | ChallengeKind::ATrustSms { .. }
                | ChallengeKind::Radius
                | ChallengeKind::Demo
                | ChallengeKind::Captcha
                | ChallengeKind::ATrustCaptcha
        ) {
            return Err(CoreError::Invalid);
        }
        self.dispatch(answer(session, q, value, report_link)?).await
    }
    pub async fn submit_pixels(
        &self,
        key: QuestionKey,
        points: Vec<Pixel>,
        report_link: bool,
    ) -> Result<()> {
        let view = self.view()?;
        let (session, q) = key.current(&view)?;
        self.dispatch(answer(session, q, clicks(q, points)?, report_link)?)
            .await
    }
    pub async fn choose_realm(&self, key: QuestionKey, index: u32) -> Result<()> {
        let view = self.view()?;
        let (session, q) = key.current(&view)?;
        if !matches!(&q.kind,ChallengeKind::LoginRealm(choices) if (index as usize)<choices.len()) {
            return Err(CoreError::Invalid);
        }
        self.dispatch(Action::Answer(
            session,
            q.id,
            Secret::new(index.to_string()),
        ))
        .await
    }
    /// Only a user-confirmed SMS dispatch or terminal binding uses this method.
    pub async fn confirm_challenge(&self, key: QuestionKey) -> Result<()> {
        let view = self.view()?;
        let (session, q) = key.current(&view)?;
        let text = q.kind.confirmation().ok_or(CoreError::Invalid)?;
        self.dispatch(Action::Answer(session, q.id, Secret::new(text)))
            .await
    }
    pub async fn replace_terminals(&self, key: QuestionKey, rows: Vec<u32>) -> Result<()> {
        let view = self.view()?;
        let (session, q) = key.current(&view)?;
        let ChallengeKind::ATrustReplace(options) = &q.kind else {
            return Err(CoreError::Invalid);
        };
        if rows.len() > 32 {
            return Err(CoreError::Invalid);
        }
        let mut rows: Vec<_> = rows.into_iter().map(|n| n as usize).collect();
        rows.sort_unstable();
        let value = options.answer(&rows).ok_or(CoreError::Invalid)?;
        self.dispatch(Action::Answer(session, q.id, value)).await
    }
    pub async fn cancel_challenge(&self, key: QuestionKey) -> Result<()> {
        self.dispatch(Action::CancelChallenge(key.session()?, id(&key.question)?))
            .await
    }
    pub fn node_review(&self) -> Result<Option<NodeReview>> {
        let v = self.view()?;
        Ok(v.node_question
            .as_ref()
            .filter(|q| q.expires_at > now())
            .map(|q| NodeReview {
                key: QuestionKey::new(q.session, q.id, v.version),
                expires_at: q.expires_at,
                gateway: q.cert.gateway.to_string(),
                certificate: CertificateInfo {
                    endpoint: q.cert.endpoint.clone(),
                    sha256: q.cert.sha256.to_vec(),
                    not_after: q.cert.expired_at,
                    name_matches: q.cert.name_matches,
                },
                chain_sha256: q.cert.chain_sha256.to_vec(),
            }))
    }
    pub async fn decide_certificate(
        &self,
        key: QuestionKey,
        sha256: Vec<u8>,
        decision: TrustDecision,
    ) -> Result<()> {
        let session = key.session()?;
        let question = id(&key.question)?;
        let sha256 = sha256.try_into().map_err(|_| CoreError::Invalid)?;
        let version = key.version;
        let decision = decision.into();
        let view = self.view()?;
        let command =
            if view.node_question.as_ref().is_some_and(|q| {
                q.id == question && q.session == session && q.cert.sha256 == sha256
            }) {
                Action::NodeCertificate {
                    session,
                    question,
                    sha256,
                    version,
                    decision,
                }
            } else {
                let (_, q) = key.current(&view)?;
                if !matches!(&q.kind,ChallengeKind::Certificate(c) if c.sha256==sha256) {
                    return Err(CoreError::Stale);
                }
                Action::Certificate {
                    session,
                    question,
                    sha256,
                    version,
                    decision,
                }
            };
        self.dispatch(command).await
    }
    pub async fn clear_trust(&self, version: u64, profile: String) -> Result<()> {
        let mut cfg = self.edit(version)?.copy_config();
        let key = id(&profile)?;
        let p = cfg
            .profiles
            .iter_mut()
            .find(|p| p.id == key)
            .ok_or(CoreError::Stale)?;
        p.certificate = None;
        p.node_certificates.clear();
        p.skip_node_certificate_check = false;
        self.dispatch(Action::Save(version, cfg)).await
    }
}

#[test]
fn concurrent_inspections_are_scoped_to_one_profile_and_cancel_cleanly() {
    let pending = Mutex::default();
    let id = Uuid::new_v4();
    let first = Inspecting::acquire(&pending, id).unwrap();
    assert!(matches!(
        Inspecting::acquire(&pending, id),
        Err(CoreError::Busy)
    ));
    let other = Inspecting::acquire(&pending, Uuid::new_v4()).unwrap();
    drop(first);
    assert!(Inspecting::acquire(&pending, id).is_ok());
    drop(other);
    assert!(pending.lock().unwrap().is_empty());
}

#[test]
fn click_challenges_use_original_pixels_and_reject_unbounded_images() {
    let mut q = Challenge {
        id: Uuid::new_v4(),
        kind: ChallengeKind::ATrustCaptcha,
        expires_at: now() + 60,
        // GIF logical screen size, little-endian 320 x 240.
        image: b"GIF89a\x40\x01\xf0\x00\x00\x00\x00".to_vec(),
    };
    let value = clicks(&q, vec![Pixel { x: 319, y: 239 }, Pixel { x: 0, y: 0 }]).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(value.expose()).unwrap(),
        serde_json::json!({"width":320,"height":240,"coordinates":[[319,239],[0,0]]})
    );
    assert!(clicks(&q, vec![Pixel { x: 320, y: 239 }]).is_err());
    assert!(clicks(&q, vec![Pixel { x: 319, y: 240 }]).is_err());
    assert!(clicks(&q, Vec::new()).is_err());
    q.kind = ChallengeKind::Sms;
    assert!(clicks(&q, vec![Pixel { x: 1, y: 1 }]).is_err());
    q.image[7] = 0xff;
    assert!(dimensions(&q).is_err());
    q.image.resize(512 * 1024 + 1, 0);
    assert!(dimensions(&q).is_err());
}
