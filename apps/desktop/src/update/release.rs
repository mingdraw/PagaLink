//! Public releases only. A gateway, login challenge or release body cannot choose the update URL.
use super::Result;
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs::File, time::Duration};
use tokio::{io::AsyncWriteExt, sync::watch};

pub const RELEASES: &str = "https://github.com/mingdraw/PagaLink/releases";
const LATEST: &str = "https://api.github.com/repos/mingdraw/PagaLink/releases/latest";
const MAX_JSON: usize = 1024 * 1024;
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const INVALID: &str = "GitHub 发布信息不完整，请查看发布页。";
const NETWORK: &str = "无法连接 GitHub，请检查网络后重试。";
const TRANSFER: &str = "下载中断或安装包大小不符，请重新下载。";
const IO: &str = "无法保存更新，请检查可用空间和目录权限。";

#[derive(Debug)]
pub struct Release {
    pub tag: String,
    pub notes: String,
    pub size: u64,
    digest: String,
    url: String,
}

#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    body: Option<String>,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Debug)]
pub enum Check {
    Available(Release),
    Current,
    Unpublished,
}

pub const HOST: (&str, &str) = (std::env::consts::OS, std::env::consts::ARCH);

pub fn asset_name(tag: &str, (os, cpu): (&str, &str)) -> Result<String> {
    let arch = match cpu {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err("该架构暂无自动安装包，请查看发布页。"),
    };
    let ext = match os {
        "macos" => "dmg",
        "windows" => "zip",
        "linux" => "tar.gz",
        _ => return Err("该平台暂无自动安装包，请查看发布页。"),
    };
    Ok(format!("pagalink_{tag}_{os}_{arch}.{ext}"))
}

fn parse(bytes: &[u8], installed: &str, host: (&str, &str)) -> Result<Check> {
    let meta: Metadata = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let tag = meta.tag_name;
    let version = Version::parse(tag.strip_prefix('v').ok_or(INVALID)?).map_err(|_| INVALID)?;
    if meta.draft || meta.prerelease || !version.pre.is_empty() || !version.build.is_empty() {
        return Err(INVALID);
    }
    if version <= Version::parse(installed).map_err(|_| INVALID)? {
        return Ok(Check::Current);
    }
    let name = asset_name(&tag, host)?;
    let mut matching = meta.assets.into_iter().filter(|a| a.name == name);
    let asset = matching
        .next()
        .ok_or("此版本缺少当前平台的安装包，请查看发布页。")?;
    let url = format!("{RELEASES}/download/{tag}/{name}");
    if matching.next().is_some()
        || asset.state != "uploaded"
        || asset.browser_download_url != url
        || !(1..=MAX_ARCHIVE).contains(&asset.size)
    {
        return Err(INVALID);
    }
    let digest = asset
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("安装包缺少有效的 SHA-256，已停止更新。")?
        .to_ascii_lowercase();
    Ok(Check::Available(Release {
        tag,
        notes: notes(meta.body.as_deref().unwrap_or_default()),
        size: asset.size,
        digest,
        url,
    }))
}

// Treat notes as bounded plain text. Do not resolve remote images or clickable URLs.
fn notes(body: &str) -> String {
    let mut result = Vec::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line == "<!-- pagalink:details -->" {
            break;
        }
        if result.len() == 20 {
            result.push("更多内容请查看发布页。".into());
            break;
        }
        let line = line.trim_start_matches('#').trim_start();
        let line = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .map_or_else(|| line.to_owned(), |s| format!("•  {s}"));
        let clean: String = line
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .take(180)
            .collect();
        if !clean.is_empty() {
            result.push(clean);
        }
    }
    if result.is_empty() {
        return "本版本未提供更新说明。".into();
    }
    result.join("\n")
}

fn trusted_redirect(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && matches!(
            url.host_str(),
            Some(
                "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        )
}

fn client(download: bool) -> Result<Client> {
    let redirect = if download {
        Policy::custom(|attempt| {
            if attempt.previous().len() <= 3 && trusted_redirect(attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    } else {
        Policy::none()
    };
    Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .redirect(redirect)
        .user_agent(concat!("PagaLink/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .read_timeout(Duration::from_secs(25))
        .timeout(Duration::from_secs(if download { 900 } else { 15 }))
        .build()
        .map_err(|_| NETWORK)
}

pub async fn check() -> Result<Check> {
    let mut response = client(false)?
        .get(LATEST)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2026-03-10")
        .send()
        .await
        .map_err(|_| NETWORK)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Ok(Check::Unpublished),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
            return Err("GitHub 暂时限制了请求，请稍后再试。");
        }
        _ => return Err(NETWORK),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| NETWORK)? {
        if chunk.len() > MAX_JSON - bytes.len() {
            return Err(INVALID);
        }
        bytes.extend_from_slice(&chunk);
    }
    parse(&bytes, env!("CARGO_PKG_VERSION"), HOST)
}

pub async fn download(release: &Release, progress: watch::Sender<u8>) -> Result<File> {
    let mut response = client(true)?
        .get(&release.url)
        .send()
        .await
        .map_err(|_| NETWORK)?;
    if response.status() != StatusCode::OK
        || response.content_length().is_some_and(|n| n != release.size)
    {
        return Err(TRANSFER);
    }
    // Anonymous scratch file. Cancelling or quitting drops the last handle.
    let mut file = tokio::fs::File::from_std(tempfile::tempfile().map_err(|_| IO)?);
    let mut hash = Sha256::new();
    let mut received = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(|_| TRANSFER)? {
        received += chunk.len() as u64;
        if received > release.size {
            return Err(TRANSFER);
        }
        file.write_all(&chunk).await.map_err(|_| IO)?;
        hash.update(&chunk);
        let percent = (received * 100 / release.size) as u8;
        progress.send_if_modified(|previous| {
            if *previous == percent {
                return false;
            }
            *previous = percent;
            true
        });
    }
    file.flush().await.map_err(|_| IO)?;
    verify(release, received, hash)?;
    Ok(file.into_std().await)
}

fn verify(release: &Release, received: u64, hash: Sha256) -> Result<()> {
    if received != release.size {
        return Err(TRANSFER);
    }
    if format!("{:x}", hash.finalize()) != release.digest {
        return Err("安装包 SHA-256 校验失败，已丢弃本次下载。");
    }
    Ok(())
}

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub fn preview() -> Release {
    Release {
        tag: "v0.1.1".into(),
        size: 44 * 1024 * 1024,
        url: String::new(),
        digest: String::new(),
        notes: notes(
            "## 体验优化\n- 在连接概览拖动 VPN，侧栏和托盘会同步更新排序。\n- 优化 aTrust 收发缓冲复用和资源匹配。",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    #[tokio::test]
    #[ignore = "explicit opt-in: checks only public GitHub metadata without credentials"]
    async fn public_release_endpoint() {
        match check().await.unwrap() {
            Check::Unpublished => println!("No published GitHub stable release"),
            Check::Current => println!("Installed version is current"),
            Check::Available(release) => println!("Available {}", release.tag),
        }
    }

    #[tokio::test]
    async fn both_clients_enforce_https_before_connecting() {
        for download in [false, true] {
            let err = client(download)
                .unwrap()
                .get("http://127.0.0.1:1/")
                .send()
                .await
                .unwrap_err();
            assert!(err.is_builder());
        }
    }
    const ASSET: &str = "pagalink_v0.10.0_macos_arm64.dmg";
    const MAC_ARM: (&str, &str) = ("macos", "aarch64");
    fn fixture() -> Value {
        json!({"tag_name":"v0.10.0","draft":false,"prerelease":false,"body":"## 优化\n- 提高稳定性\n<!-- pagalink:details -->\nignore",
            "assets":[{"name":ASSET,"state":"uploaded","size":3,
            "digest":format!("sha256:{:x}", Sha256::digest(b"abc")),
            "browser_download_url":format!("{RELEASES}/download/v0.10.0/{ASSET}")}]})
    }
    fn read(value: &Value) -> Result<Check> {
        parse(value.to_string().as_bytes(), "0.9.99", MAC_ARM)
    }
    #[test]
    fn selects_only_the_exact_tag_and_native_package() {
        let mut data = fixture();
        let mut assets = vec![];
        let mut cases = vec![];
        for (os, ext) in [("macos", "dmg"), ("windows", "zip"), ("linux", "tar.gz")] {
            for (cpu, arch) in [("aarch64", "arm64"), ("x86_64", "amd64")] {
                let name = format!("pagalink_v0.10.0_{os}_{arch}.{ext}");
                let url = format!("{RELEASES}/download/v0.10.0/{name}");
                let mut asset = data["assets"][0].clone();
                asset["name"] = json!(name);
                asset["browser_download_url"] = json!(url);
                assets.push(asset);
                cases.push(((os, cpu), url));
            }
        }
        data["assets"] = Value::Array(assets);
        let bytes = serde_json::to_vec(&data).unwrap();
        for (host, url) in cases {
            let Check::Available(release) = parse(&bytes, "0.1.0", host).unwrap() else {
                panic!()
            };
            assert_eq!(release.url, url);
        }
        assert!(parse(&bytes, "0.1.0", ("linux", "x86")).is_err());
        data["tag_name"] = json!("v0.10.1");
        assert!(read(&data).is_err());
    }
    #[test]
    fn stable_versions_and_integrity() {
        let data = fixture();
        let Check::Available(r) = read(&data).unwrap() else {
            panic!()
        };
        assert_eq!(r.notes, "优化\n•  提高稳定性");
        assert!(verify(&r, 3, Sha256::new_with_prefix(b"abc")).is_ok());
        assert!(verify(&r, 2, Sha256::new_with_prefix(b"abc")).is_err());
        assert!(verify(&r, 3, Sha256::new_with_prefix(b"bad")).is_err());
        for installed in ["0.10.0", "1.0.0"] {
            assert!(matches!(
                parse(data.to_string().as_bytes(), installed, MAC_ARM),
                Ok(Check::Current)
            ));
        }
        for tag in [
            "v1.1.0-beta.1",
            "1.1.0",
            "v01.1.0",
            "v1.1.0+b",
            "plugin-atrust-v1.0.0",
        ] {
            let mut meta = fixture();
            meta["tag_name"] = json!(tag);
            meta["assets"][0]["browser_download_url"] =
                json!(format!("{RELEASES}/download/{tag}/{ASSET}"));
            assert!(read(&meta).is_err());
        }
        for flag in ["draft", "prerelease"] {
            let mut meta = fixture();
            meta[flag] = json!(true);
            assert!(read(&meta).is_err());
        }
    }
    #[test]
    fn reject_ambiguous_wrong_or_untrusted_assets() {
        let mut meta = fixture();
        let duplicate = meta["assets"][0].clone();
        meta["assets"].as_array_mut().unwrap().push(duplicate);
        assert!(read(&meta).is_err());
        for (key, value) in [
            ("digest", Value::Null),
            ("digest", json!("sha256:xyz")),
            ("size", json!(0)),
            ("size", json!(MAX_ARCHIVE + 1)),
            ("state", json!("open")),
            ("name", json!("pagalink_v0.10.0_windows_amd64.zip")),
            (
                "browser_download_url",
                json!("https://github.com/other/PagaLink/releases"),
            ),
        ] {
            let mut meta = fixture();
            meta["assets"][0][key] = value;
            assert!(read(&meta).is_err());
        }
        for url in [
            "http://release-assets.githubusercontent.com/a",
            "https://github.com/a",
            "https://objects.githubusercontent.com.evil.test/a",
            "https://x@objects.githubusercontent.com/a",
            "https://objects.githubusercontent.com:1234/a",
        ] {
            assert!(!trusted_redirect(&Url::parse(url).unwrap()));
        }
        assert!(trusted_redirect(
            &Url::parse("https://release-assets.githubusercontent.com/abc?token=example").unwrap()
        ));
    }
    #[test]
    fn notes_are_bounded_plain_text() {
        assert_eq!(notes("## 更\u{202e}新\r\n* a"), "更新\n•  a");
        assert_eq!(notes(&"a".repeat(512)).chars().count(), 180);
        assert_eq!(notes(&"- a\n".repeat(1000)).lines().count(), 21);
    }
}
