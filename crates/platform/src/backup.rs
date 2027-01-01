//! Portable configuration. The file password is independent of the local
//! vault. The version fixes the KDF and cost, never read them from the file.
use crate::envelope;
use pagalink_contracts::{
    EgressConfig, Entry, IdleTarget, Profile, Rule, Secret, Uuid, wire::ClashDefaults,
};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use std::{collections::HashMap, num::NonZeroU32};
use zeroize::Zeroizing;

const MAGIC: &str = "PagaLink/config/v1\n";
const SALT: usize = 16;
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
const INVALID: &str = "配置文件无效或版本不受支持";
const CRYPTO: &str = "无法加密配置文件";
pub const PASSWORD_HINT: &str = "请设置至少 8 个字符的文件密码";

pub fn validate_credential(p: &Profile, value: &Secret) -> pagalink_contracts::Result<()> {
    use pagalink_contracts::{Fault, Protocol, subscription_origin};
    match p.protocol {
        Protocol::Mihomo if p.address()? == subscription_origin(value.expose())? => Ok(()),
        Protocol::ATrust | Protocol::EasyConnect | Protocol::FortiClient | Protocol::AnyConnect
            if (1..=4096).contains(&value.expose().len()) =>
        {
            p.validate_login()
        }
        _ => Err(Fault::InvalidProfile),
    }
}

// Keep machine preferences, vault references and runtime caches out of the format.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
    pub mappings: Vec<Entry>,
    pub idle_targets: HashMap<Uuid, IdleTarget>,
    pub egress: EgressConfig,
    pub defaults: HashMap<Uuid, ClashDefaults>,
    pub links: HashMap<Uuid, Secret>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub passwords: HashMap<Uuid, Secret>,
}

fn cipher(password: &Secret, salt: &[u8]) -> Result<aead::LessSafeKey, &'static str> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.expose().as_bytes(),
        key.as_mut(),
    );
    envelope::cipher(key.as_ref()).map_err(|_| CRYPTO)
}

impl Archive {
    pub fn seal(&self, password: &Secret) -> Result<Vec<u8>, &'static str> {
        if password.expose().trim().chars().count() < 8 {
            return Err(PASSWORD_HINT);
        }
        let mut salt = [0; SALT];
        SystemRandom::new().fill(&mut salt).map_err(|_| CRYPTO)?;
        let json = Zeroizing::new(serde_json::to_vec(self).map_err(|_| INVALID)?);
        let sealed = envelope::seal(
            &cipher(password, &salt)?,
            aead::Aad::from(MAGIC.to_owned()),
            &json,
        )
        .map_err(|_| CRYPTO)?;
        if MAGIC.len() + SALT + sealed.len() > MAX_BYTES {
            return Err("配置文件超过 16 MiB，请分别导出 VPN 和流量出口");
        }
        Ok([MAGIC.as_bytes(), &salt, &sealed].concat())
    }

    pub fn open(bytes: &[u8], password: &Secret) -> Result<Self, &'static str> {
        if bytes.len() > MAX_BYTES {
            return Err(INVALID);
        }
        let (salt, sealed) = bytes
            .strip_prefix(MAGIC.as_bytes())
            .and_then(|v| v.split_at_checked(SALT))
            .ok_or(INVALID)?;
        let json = envelope::open(
            &cipher(password, salt)?,
            aead::Aad::from(MAGIC.to_owned()),
            sealed,
        )
        .map_err(|_| "文件密码错误或配置文件已损坏")?;
        serde_json::from_slice(&json).map_err(|_| INVALID)
    }
}
