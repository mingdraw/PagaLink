//! Encrypted by the platform vault. Only the adapter interprets these records.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Identity {
    profile: Uuid,
    origin: String,
    account: String,
    realm: String,
    // As in Profile::same_identity, only an explicitly chosen empty
    // domain differs from a legacy unspecified one.
    selected: bool,
    device: Uuid,
}

#[derive(Serialize, Deserialize)]
enum State {
    Session(atr::SessionMaterial),
    // Deliberately no sid, ticket, connection key or client-generated trust bit.
    Terminal {
        online_account: String,
        cookies: Vec<atr::CookieRecord>,
    },
}

pub(super) struct Returning {
    identity: Identity,
    // A successful interactive choice from within the adapter, e.g. when
    // the profile predates desktop-side domain selection.
    pub choice: Option<String>,
}

pub(super) enum Prepared {
    Online(LoginPath),
    Password(Vec<atr::AuthMethodInfo>),
}

impl Returning {
    pub fn new(cfg: &Profile) -> Result<Self> {
        Ok(Self {
            identity: Identity {
                profile: cfg.id,
                origin: cfg.https_endpoint()?.to_string(),
                account: cfg.username.clone(),
                realm: cfg.realm.clone(),
                selected: cfg.realm_selected && cfg.realm.is_empty(),
                device: cfg.terminal_id(),
            },
            choice: None,
        })
    }

    fn encode(&self, state: State) -> Option<Secret> {
        serde_json::to_string(&(&self.identity, &self.choice, state))
            .ok()
            .filter(|s| s.len() <= 65536)
            .map(Secret::new)
    }

    fn decode(&mut self, raw: &Secret) -> Result<State> {
        if let Ok((identity, choice, state)) =
            serde_json::from_str::<(Identity, Option<String>, State)>(raw.expose())
        {
            if identity != self.identity {
                return Err(Fault::Reauthenticate);
            }
            self.choice = choice;
            return Ok(state);
        }
        // Pre-existing saves are already bound to a profile by the vault.
        let (origin, user, realm, material) = decode_session(raw, &self.identity.realm)?;
        if origin != self.identity.origin
            || user != self.identity.account
            || realm != self.identity.realm
        {
            return Err(Fault::Reauthenticate);
        }
        Ok(State::Session(material))
    }

    pub fn active(&self, mut material: atr::SessionMaterial) -> Option<Secret> {
        if material.username.is_empty() || (material.sid.is_empty() && material.cookies.is_empty())
        {
            return None;
        }
        material.connection_id.clear();
        material.sign_key_hex.clear();
        material
            .cookies
            .sort_by(|a, b| (&a.name, &a.path).cmp(&(&b.name, &b.path)));
        self.encode(State::Session(material))
    }

    pub fn terminal(&self, auth: &AuthSession, online_account: &str) -> Option<Secret> {
        let cookies = auth.terminal_cookies();
        if online_account.is_empty() || (cookies.is_empty() && self.choice.is_none()) {
            return None;
        }
        self.encode(State::Terminal {
            online_account: online_account.into(),
            cookies,
        })
    }

    /// A password flow is allowed only on an explicit signed-out result.
    /// A certificate failure, account mismatch, 403, or ambiguous response
    /// never falls through to a new password or MFA submission.
    pub fn prepare(
        &mut self,
        auth: &mut AuthSession,
        prompts: &Prompts,
        has_password: bool,
    ) -> Result<Prepared> {
        let device = self.identity.device.simple().to_string();
        let Some(raw) = &prompts.resume else {
            return auth
                .prepare_password_login(device)
                .map(Prepared::Password)
                .map_err(classify);
        };
        let expected = match self.decode(raw)? {
            State::Session(material) => {
                if material.device_id != device || material.username.is_empty() {
                    return Err(Fault::Reauthenticate);
                }
                let expected = material.username.clone();
                match auth.resume_session(material) {
                    Ok(current) if current.username == expected && !current.sid.is_empty() => {
                        return Ok(Prepared::Online(LoginPath::Restored));
                    }
                    Ok(_) => return Err(Fault::Reauthenticate),
                    Err(
                        atr::AtrError::Unauthorized(_)
                        | atr::AtrError::Http(atr::HttpFailure::Status(401)),
                    ) => {
                        prompts.session_expired_blocking(self.terminal(auth, &expected))?;
                        *auth = auth.password_retry().map_err(classify)?;
                    }
                    Err(e) => return Err(classify(e)),
                }
                expected
            }
            State::Terminal {
                online_account,
                cookies,
            } => {
                if online_account.is_empty() {
                    return Err(Fault::Reauthenticate);
                }
                auth.install_terminal_cookies(cookies);
                online_account
            }
        };
        if !has_password && auth.terminal_cookies().is_empty() {
            return Err(Fault::PasswordRequired);
        }
        // A new configuration response may itself revoke recognition. Persist
        // that change even if the user cancels a following challenge.
        let before = self.terminal(auth, &expected);
        let next = auth.prepare_returning_login(device, &expected, has_password);
        let after = self.terminal(auth, &expected);
        if before.as_ref().map(Secret::expose) != after.as_ref().map(Secret::expose) {
            prompts.session_expired_blocking(after)?;
        }
        match next.map_err(classify)? {
            Some(methods) if has_password => Ok(Prepared::Password(methods)),
            Some(_) => Err(Fault::PasswordRequired),
            None => Ok(Prepared::Online(LoginPath::GatewaySession)),
        }
    }
}
