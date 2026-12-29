//! AEAD framing shared by the macOS credential store and subscription editor.
use pagalink_contracts::{Fault, Result};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

pub(crate) fn cipher(key: &[u8]) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| Fault::Vault)?,
    ))
}

pub(crate) fn seal(
    key: &aead::LessSafeKey,
    aad: aead::Aad<String>,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; aead::NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Fault::Vault)?;
    let mut data = Zeroizing::new(Vec::with_capacity(
        plain.len() + aead::AES_256_GCM.tag_len(),
    ));
    data.extend_from_slice(plain);
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aad, &mut *data)
        .map_err(|_| Fault::Vault)?;
    Ok([nonce.as_slice(), data.as_slice()].concat())
}

pub(crate) fn open(
    key: &aead::LessSafeKey,
    aad: aead::Aad<String>,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, bytes) = payload
        .split_at_checked(aead::NONCE_LEN)
        .ok_or(Fault::Vault)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| Fault::Vault)?;
    let mut plain = Zeroizing::new(bytes.to_vec());
    let n = key
        .open_in_place(nonce, aad, &mut plain)
        .map_err(|_| Fault::Vault)?
        .len();
    plain.truncate(n);
    Ok(plain)
}
