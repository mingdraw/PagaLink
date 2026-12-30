//! Offline authorization of a desktop and its privileged helper as one release.
//! Only the proof is shipped. Reconstruct the signed subject from the real files,
//! never from a manifest, key, repository name or version supplied by the caller.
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
const TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const REF: &str = concat!("refs/tags/v", env!("CARGO_PKG_VERSION"));
const DENIED: ErrorKind = ErrorKind::PermissionDenied;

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
    fn subject(&self, os: &str, arch: &str) -> String {
        format!(
            "PagaLink network release 1\n{REPO}\n{TAG}\n{os}_{arch}\n{}\n{}\n",
            self.client, self.service
        )
    }

    pub fn verify(&self, proof: &str) -> io::Result<()> {
        if proof.len() as u64 > MAX_PROOF {
            return Err(DENIED.into());
        }
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => return Err(DENIED.into()),
        };
        let subject = self.subject(std::env::consts::OS, arch);
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).map_err(|_| DENIED)?;
        let bundle = Bundle::from_json(proof).map_err(|_| DENIED)?;
        let policy = VerificationPolicy::new(
            IdentityMatcher::Uri(format!("{REPO}/.github/workflows/verify.yml@{REF}")),
            ISSUER,
        );
        let result = verify(subject.as_bytes(), &bundle, &policy, &root).map_err(|_| DENIED)?;
        let certificate = result.certificate().ok_or(DENIED)?;
        if !result.certificate_verified()
            || !result.sct_verified()
            || !result.tlog_verified()
            || !result.identity_policy_checked()
            || !official_build(&certificate.ci_claims)
        {
            return Err(DENIED.into());
        }
        Ok(())
    }

    /// Returns the digest of the exact proof authenticated here, for staging.
    pub fn verify_file(&self, file: File) -> io::Result<String> {
        let meta = file.metadata()?;
        if !meta.is_file() || !(1..=MAX_PROOF).contains(&meta.len()) {
            return Err(DENIED.into());
        }
        let mut proof = String::new();
        file.take(MAX_PROOF + 1).read_to_string(&mut proof)?;
        self.verify(&proof)?;
        Ok(format!("{:x}", Sha256::digest(proof.as_bytes())))
    }
}

// A reusable workflow may have other callers. Check the signed caller, source,
// immutable repository ID, event and tag as well as the job workflow SAN.
fn official_build(claims: &FulcioCiClaims) -> bool {
    claims.source_repository_uri.as_deref() == Some(REPO)
        && claims.source_repository_identifier.as_deref() == Some("1511599059")
        && claims.source_repository_owner_identifier.as_deref() == Some("18735261")
        && claims.source_repository_ref.as_deref() == Some(REF)
        && claims.build_config_uri.as_deref()
            == Some(format!("{REPO}/.github/workflows/release.yml@{REF}").as_str())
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

    #[test]
    fn proof_binds_the_ordered_pair_version_and_native_target() {
        let pair = Pair {
            client: "a".repeat(64),
            service: "b".repeat(64),
        };
        let subject = pair.subject("windows", "arm64");
        assert_eq!(
            subject,
            format!(
                "PagaLink network release 1\nhttps://github.com/mingdraw/PagaLink\nv{}\nwindows_arm64\n{}\n{}\n",
                env!("CARGO_PKG_VERSION"),
                "a".repeat(64),
                "b".repeat(64)
            )
        );
        assert_ne!(subject, pair.subject("linux", "arm64"));
        assert_ne!(subject, pair.subject("windows", "amd64"));
        assert!(pair.verify("{}").is_err());
        assert!(pair.verify(&subject).is_err());
        assert!(pair.verify(&" ".repeat(MAX_PROOF as usize + 1)).is_err());
    }

    #[test]
    fn only_official_tag_pushes_can_authorize_the_reusable_workflow() {
        let mut claims = FulcioCiClaims::default();
        assert!(!official_build(&claims));
        claims.source_repository_uri = Some(REPO.into());
        claims.source_repository_identifier = Some("1511599059".into());
        claims.source_repository_owner_identifier = Some("18735261".into());
        claims.source_repository_ref = Some(REF.into());
        claims.build_config_uri = Some(format!("{REPO}/.github/workflows/release.yml@{REF}"));
        claims.build_trigger = Some("push".into());
        claims.runner_environment = Some("github-hosted".into());
        assert!(official_build(&claims));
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
            assert!(!official_build(&changed));
        }
    }
}
