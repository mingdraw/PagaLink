//! Offline authorization of a desktop and its privileged helper as one release.
//! Only the proof is shipped. Reconstruct the signed subject from the real files,
//! never from caller-supplied hashes. The tag must match both the signed subject
//! and the certificate's workflow identity, even when the helper is reused.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigstore_verify::{
    IdentityMatcher, VerificationPolicy,
    crypto::FulcioCiClaims,
    trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot},
    types::Bundle,
    verify,
};
use std::{
    fs::File,
    io::{self, ErrorKind, Read},
    path::Path,
};

pub const PROOF: &str = "Resources/packaging/assets/network-release.json";
const MAX_PROOF: u64 = 128 * 1024;
const REPO: &str = "https://github.com/mingdraw/PagaLink";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const COMPONENT: &str = include_str!("../../../packaging/network-version.txt");
const DENIED: ErrorKind = ErrorKind::PermissionDenied;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    tag: String,
    bundle: String,
}

fn version(tag: &str) -> io::Result<[u32; 3]> {
    let mut parts = tag.strip_prefix('v').ok_or(DENIED)?.split('.');
    let mut numbers = [0; 3];
    for value in &mut numbers {
        let text = parts.next().ok_or(DENIED)?;
        *value = text.parse().map_err(|_| DENIED)?;
        if text != value.to_string() {
            return Err(DENIED.into());
        }
    }
    if parts.next().is_some() {
        return Err(DENIED.into());
    }
    Ok(numbers)
}

pub fn installed_tag(proof: &str) -> io::Result<String> {
    let envelope: Envelope = serde_json::from_str(proof).map_err(|_| DENIED)?;
    version(&envelope.tag)?;
    Ok(envelope.tag)
}

/// No privileged file reads from a portable application directory during IPC.
/// This is evidence only. The service measures the actual peer and itself.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    version: u32,
    pub start: bool,
    pub proof: Option<String>,
}

impl Hello {
    pub async fn send(
        stream: &mut (impl tokio::io::AsyncWrite + Unpin),
        start: bool,
    ) -> io::Result<()> {
        let proof = tokio::task::spawn_blocking(|| -> io::Result<String> {
            let exe = std::env::current_exe()?;
            let file = File::open(proof_path(exe.parent().ok_or(DENIED)?)?)?;
            read_proof(file)
        })
        .await?
        .ok();
        crate::write(
            stream,
            &Self {
                version: crate::VERSION,
                start,
                proof,
            },
        )
        .await
    }

    pub async fn receive(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Self> {
        let hello: Self = crate::read(stream).await?;
        if hello.version != crate::VERSION
            || hello
                .proof
                .as_ref()
                .is_some_and(|p| p.len() as u64 > MAX_PROOF)
        {
            return Err(DENIED.into());
        }
        Ok(hello)
    }
}

fn read_proof(file: File) -> io::Result<String> {
    let meta = file.metadata()?;
    if !meta.is_file() || !(1..=MAX_PROOF).contains(&meta.len()) {
        return Err(DENIED.into());
    }
    let mut proof = String::new();
    file.take(MAX_PROOF + 1).read_to_string(&mut proof)?;
    if proof.len() as u64 != meta.len() {
        return Err(DENIED.into());
    }
    Ok(proof)
}

pub struct Pair {
    pub client: String,
    pub service: String,
}

impl Pair {
    pub fn from_files(client: File, service: File) -> io::Result<Self> {
        Ok(Self {
            client: crate::digest_file(client)?,
            service: crate::digest_file(service)?,
        })
    }

    // Keep byte-for-byte in sync with scripts/network_release.py, including LF on Windows.
    fn subject(&self, tag: &str, os: &str, arch: &str) -> String {
        format!(
            "PagaLink network release 2\n{REPO}\n{tag}\n{}\n{os}_{arch}\n{}\n{}\n",
            COMPONENT.trim(),
            self.client,
            self.service
        )
    }

    pub fn verify(&self, proof: &str) -> io::Result<String> {
        if proof.len() as u64 > MAX_PROOF {
            return Err(DENIED.into());
        }
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => return Err(DENIED.into()),
        };
        let envelope: Envelope = serde_json::from_str(proof).map_err(|_| DENIED)?;
        version(&envelope.tag)?;
        let reference = format!("refs/tags/{}", envelope.tag);
        let subject = self.subject(&envelope.tag, std::env::consts::OS, arch);
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).map_err(|_| DENIED)?;
        let bundle = Bundle::from_json(&envelope.bundle).map_err(|_| DENIED)?;
        let policy = VerificationPolicy::new(
            IdentityMatcher::Uri(format!("{REPO}/.github/workflows/verify.yml@{reference}")),
            ISSUER,
        );
        let result = verify(subject.as_bytes(), &bundle, &policy, &root).map_err(|_| DENIED)?;
        let certificate = result.certificate().ok_or(DENIED)?;
        if !result.certificate_verified()
            || !result.sct_verified()
            || !result.tlog_verified()
            || !result.identity_policy_checked()
            || !official_build(&certificate.ci_claims, &reference)
        {
            return Err(DENIED.into());
        }
        Ok(envelope.tag)
    }

    pub fn verify_upgrade(&self, installed: &str, proof: Option<&str>) -> io::Result<()> {
        let tag = self.verify(proof.ok_or(DENIED)?)?;
        if version(&tag)? <= version(installed)? {
            return Err(DENIED.into());
        }
        Ok(())
    }

    /// Return the digest and tag of the exact proof authenticated here.
    pub fn verify_file(&self, file: File) -> io::Result<(String, String)> {
        let proof = read_proof(file)?;
        let tag = self.verify(&proof)?;
        Ok((format!("{:x}", Sha256::digest(proof.as_bytes())), tag))
    }
}

// A reusable workflow may have other callers. Check the signed caller, source,
// immutable repository ID, event and tag as well as the job workflow SAN.
fn official_build(claims: &FulcioCiClaims, reference: &str) -> bool {
    claims.source_repository_uri.as_deref() == Some(REPO)
        && claims.source_repository_identifier.as_deref() == Some("1511599059")
        && claims.source_repository_owner_identifier.as_deref() == Some("18735261")
        && claims.source_repository_ref.as_deref() == Some(reference)
        && claims.build_config_uri.as_deref()
            == Some(format!("{REPO}/.github/workflows/release.yml@{reference}").as_str())
        && claims.build_trigger.as_deref() == Some("push")
        && claims.runner_environment.as_deref() == Some("github-hosted")
}

/// The package may move, but its proof must be an ordinary file inside it.
pub fn proof_path(root: &Path) -> io::Result<std::path::PathBuf> {
    let path = root.join(PROOF);
    if !path.symlink_metadata()?.is_file()
        || path.canonicalize()? != root.canonicalize()?.join(PROOF)
    {
        return Err(DENIED.into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    const REF: &str = "refs/tags/v0.1.8";

    #[tokio::test]
    async fn hello_checks_protocol_and_proof_bounds_before_authorization() {
        for (version, size, allowed) in [
            (crate::VERSION, 0, true),
            (crate::VERSION, MAX_PROOF, true),
            (crate::VERSION, MAX_PROOF + 1, false),
            (crate::VERSION - 1, 0, false),
        ] {
            let hello = Hello {
                version,
                start: false,
                proof: (size != 0).then(|| "x".repeat(size as usize)),
            };
            let mut frame = Vec::new();
            crate::write(&mut frame, &hello).await.unwrap();
            let received = Hello::receive(&mut &frame[..]).await;
            assert_eq!(received.is_ok(), allowed);
            if let Ok(received) = received {
                assert!(!received.start);
                assert_eq!(received.proof, hello.proof);
            }
        }
    }

    #[test]
    fn only_canonical_release_tags_can_select_the_verification_policy() {
        assert!(version("v0.1.10").unwrap() > version("v0.1.9").unwrap());
        for tag in [
            "v1.2",
            "v1.2.0-beta",
            "v1.2.03",
            "v1.2.3/other",
            "v1.2.3.4",
            "v+1.2.3",
        ] {
            assert!(version(tag).is_err());
        }
    }

    #[test]
    fn proof_binds_the_ordered_pair_version_and_native_target() {
        let pair = Pair {
            client: "a".repeat(64),
            service: "b".repeat(64),
        };
        let subject = pair.subject("v0.1.8", "windows", "arm64");
        assert_eq!(
            subject,
            format!(
                "PagaLink network release 2\nhttps://github.com/mingdraw/PagaLink\nv0.1.8\n{}\nwindows_arm64\n{}\n{}\n",
                COMPONENT.trim(),
                "a".repeat(64),
                "b".repeat(64)
            )
        );
        assert_ne!(subject, pair.subject("v0.1.9", "windows", "arm64"));
        assert_ne!(subject, pair.subject("v0.1.8", "linux", "arm64"));
        assert_ne!(subject, pair.subject("v0.1.8", "windows", "amd64"));
        assert!(pair.verify("{}").is_err());
        assert!(pair.verify(&subject).is_err());
        assert!(pair.verify(&" ".repeat(MAX_PROOF as usize + 1)).is_err());
        let unsigned = r#"{"tag":"v0.1.9","bundle":"{}"}"#;
        assert_eq!(installed_tag(unsigned).unwrap(), "v0.1.9");
        assert!(pair.verify_upgrade("v0.1.8", None).is_err());
        assert!(pair.verify_upgrade("v0.1.8", Some(unsigned)).is_err());
    }

    #[test]
    fn only_official_tag_pushes_can_authorize_the_reusable_workflow() {
        let mut claims = FulcioCiClaims::default();
        assert!(!official_build(&claims, REF));
        claims.source_repository_uri = Some(REPO.into());
        claims.source_repository_identifier = Some("1511599059".into());
        claims.source_repository_owner_identifier = Some("18735261".into());
        claims.source_repository_ref = Some(REF.into());
        claims.build_config_uri = Some(format!("{REPO}/.github/workflows/release.yml@{REF}"));
        claims.build_trigger = Some("push".into());
        claims.runner_environment = Some("github-hosted".into());
        assert!(official_build(&claims, REF));
        assert!(!official_build(&claims, "refs/tags/v0.1.9"));
        for field in [
            |c: &mut FulcioCiClaims| {
                c.source_repository_uri = Some("https://github.com/fork/PagaLink".into())
            },
            |c: &mut FulcioCiClaims| c.source_repository_identifier = None,
            |c: &mut FulcioCiClaims| c.source_repository_owner_identifier = None,
            |c: &mut FulcioCiClaims| c.source_repository_ref = Some("refs/heads/main".into()),
            |c: &mut FulcioCiClaims| c.build_config_uri = None,
            |c: &mut FulcioCiClaims| c.build_trigger = Some("workflow_dispatch".into()),
            |c: &mut FulcioCiClaims| c.runner_environment = Some("self-hosted".into()),
        ] {
            let mut changed = claims.clone();
            field(&mut changed);
            assert!(!official_build(&changed, REF));
        }
    }
}
