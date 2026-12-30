//! Public releases only. A gateway, login challenge or release body cannot choose the update URL.
use super::{
    Result,
    package::{Archive, incremental::Plan},
};
use pagalink_app_core::update as api;
use reqwest::{Client, StatusCode, Url, redirect::Policy};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, sync::watch};

pub const RELEASES: &str = "https://github.com/mingdraw/PagaLink/releases";
const LATEST: &str = "https://api.github.com/repos/mingdraw/PagaLink/releases/latest";
const MAX_JSON: usize = 1024 * 1024;
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_NOTE_LINES: usize = 80;
const MAX_NOTE_LINE_CHARS: usize = 360;
const INVALID: &str = "GitHub 发布信息不完整，请查看发布页。";
const NETWORK_DIRECT: &str = "无法直连 GitHub，请检查网络，或开启「跟随系统代理」后重试。";
const NETWORK_PROXY: &str = "无法经系统代理连接 GitHub，请检查系统代理设置后重试。";
const TRANSFER: &str = "下载中断或安装包大小不符，请重新下载。";
const IO: &str = "无法保存更新，请检查可用空间和目录权限。";

fn network_error(use_system_proxy: bool) -> &'static str {
    if use_system_proxy {
        NETWORK_PROXY
    } else {
        NETWORK_DIRECT
    }
}

#[derive(Clone, Debug)]
pub struct Release {
    pub tag: String,
    pub notes: String,
    pub size: u64,
    pub published_at: Option<String>,
    pub truncated: bool,
    digest: String,
    url: String,
    pub(super) incremental: Option<Box<Incremental>>,
}

#[derive(Clone, Debug)]
pub(super) struct Incremental {
    name: String,
    index: Asset,
    parts: Asset,
}

#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    body: Option<String>,
    assets: Vec<Asset>,
}

#[derive(Clone, Debug, Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

fn supplement(meta: &[Asset], tag: &str, name: &str) -> Option<Box<Incremental>> {
    let asset = |suffix: &str, max: u64| {
        let wanted = format!("{name}.{suffix}");
        let mut candidates = meta.iter().filter(|a| a.name == wanted);
        let mut item = candidates.next()?.clone();
        let hash = item.digest.as_deref()?.strip_prefix("sha256:")?;
        if candidates.next().is_some()
            || item.state != "uploaded"
            || item.browser_download_url != format!("{RELEASES}/download/{tag}/{wanted}")
            || !(1..=max).contains(&item.size)
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        item.digest = Some(hash.to_ascii_lowercase());
        Some(item)
    };
    Some(Box::new(Incremental {
        name: name.into(),
        index: asset("json", MAX_JSON as u64)?,
        parts: asset("parts", MAX_ARCHIVE)?,
    }))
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

fn parse_date(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    let date = s.get(..10)?;
    let bytes = date.as_bytes();
    if bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        Some(date.to_owned())
    } else {
        None
    }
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
    let incremental = supplement(&meta.assets, &tag, &name);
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
    let (notes, truncated) = notes(meta.body.as_deref().unwrap_or_default());
    Ok(Check::Available(Release {
        tag,
        notes,
        size: asset.size,
        published_at: parse_date(meta.published_at.as_deref()),
        truncated,
        digest,
        url,
        incremental,
    }))
}

// Preserve bounded, sanitized Markdown. Remote images and untrusted clickable URLs
// are stripped at render time and never fetched or launched automatically.
fn notes(body: &str) -> (String, bool) {
    let mut result = Vec::new();
    let mut content_lines = 0usize;
    let mut truncated = false;
    let mut in_comment = false;
    let mut last_blank = true;

    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed == "<!-- pagalink:details -->" {
            break;
        }
        if in_comment {
            if trimmed.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("<!--") {
            if !trimmed.contains("-->") {
                in_comment = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            if !last_blank {
                result.push(String::new());
                last_blank = true;
            }
            continue;
        }
        if content_lines == MAX_NOTE_LINES {
            truncated = true;
            break;
        }
        let mut lead = 0usize;
        let mut rest = raw;
        while lead < 8 {
            if let Some(after) = rest.strip_prefix(' ') {
                lead += 1;
                rest = after;
            } else if let Some(after) = rest.strip_prefix('\t') {
                lead = (lead + 2).min(8);
                rest = after;
            } else {
                break;
            }
        }
        let rest = rest.trim_end();
        let mut clean = String::with_capacity(lead + rest.len().min(MAX_NOTE_LINE_CHARS));
        for _ in 0..lead {
            clean.push(' ');
        }
        let mut count = 0usize;
        for ch in rest.chars() {
            if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                continue;
            }
            if count == MAX_NOTE_LINE_CHARS {
                truncated = true;
                break;
            }
            clean.push(ch);
            count += 1;
        }
        if clean.trim().is_empty() {
            continue;
        }
        result.push(clean);
        content_lines += 1;
        last_blank = false;
    }

    while result.last().is_some_and(String::is_empty) {
        result.pop();
    }
    if result.is_empty() {
        return ("本版本未提供更新说明。".into(), false);
    }
    (result.join("\n"), truncated)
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

fn client(download: bool, use_system_proxy: bool) -> Result<Client> {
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
    let mut builder = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .referer(false)
        .redirect(redirect)
        .user_agent(concat!("PagaLink/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .read_timeout(Duration::from_secs(25))
        .timeout(Duration::from_secs(if download { 900 } else { 15 }));
    if !use_system_proxy {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|_| network_error(use_system_proxy))
}

pub async fn check(use_system_proxy: bool) -> Result<Check> {
    let net_err = network_error(use_system_proxy);
    let mut response = client(false, use_system_proxy)?
        .get(LATEST)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2026-03-10")
        .send()
        .await
        .map_err(|_| net_err)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Ok(Check::Unpublished),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
            return Err("GitHub 暂时限制了请求，请稍后再试。");
        }
        _ => return Err(net_err),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| net_err)? {
        if chunk.len() > MAX_JSON - bytes.len() {
            return Err(INVALID);
        }
        bytes.extend_from_slice(&chunk);
    }
    parse(&bytes, env!("CARGO_PKG_VERSION"), HOST)
}

pub async fn download(
    release: &Release,
    root: std::path::PathBuf,
    use_system_proxy: bool,
    progress: watch::Sender<api::Progress>,
) -> Result<Archive> {
    let http = client(true, use_system_proxy)?;
    download_with(release, root, use_system_proxy, progress, http).await
}

async fn download_with(
    release: &Release,
    root: std::path::PathBuf,
    use_system_proxy: bool,
    progress: watch::Sender<api::Progress>,
    http: Client,
) -> Result<Archive> {
    if let Some(extra) = &release.incremental
        && let Ok(Ok(archive)) = tokio::time::timeout(
            Duration::from_secs(900),
            extra.download(release, &http, root, &progress),
        )
        .await
    {
        return Ok(archive);
    }
    full(release, &http, use_system_proxy, &progress)
        .await
        .map(Into::into)
}

impl Incremental {
    async fn download(
        &self,
        release: &Release,
        http: &Client,
        root: std::path::PathBuf,
        progress: &watch::Sender<api::Progress>,
    ) -> Result<Archive> {
        let mut response = http
            .get(&self.index.browser_download_url)
            .send()
            .await
            .map_err(|_| TRANSFER)?;
        if response.status() != StatusCode::OK {
            return Err(TRANSFER);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| TRANSFER)? {
            if (bytes.len() + chunk.len()) as u64 > self.index.size {
                return Err(TRANSFER);
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64 != self.index.size
            || format!("{:x}", Sha256::digest(&bytes))
                != *self.index.digest.as_ref().ok_or(INVALID)?
        {
            return Err(INVALID);
        }
        let length = self.parts.size;
        let (name, digest, blob_hash) = (
            self.name.clone(),
            release.digest.clone(),
            self.parts.digest.clone().ok_or(INVALID)?,
        );
        let plan = tokio::task::spawn_blocking(move || {
            Plan::new(&root, &bytes, &name, &digest, &blob_hash, length)
        })
        .await
        .map_err(|_| INVALID)??;
        let total = self.index.size + plan.ranges.iter().map(|r| r.end - r.start).sum::<u64>();
        if total >= release.size {
            return Err(TRANSFER);
        }
        let mut file = tokio::fs::File::from_std(tempfile::tempfile().map_err(|_| IO)?);
        let mut meter = Meter::new(total, progress);
        meter.record(self.index.size, progress)?;
        for range in &plan.ranges {
            let interval = format!("{}-{}", range.start, range.end - 1);
            let mut response = http
                .get(&self.parts.browser_download_url)
                .header("Accept-Encoding", "identity")
                .header("Range", format!("bytes={interval}"))
                .send()
                .await
                .map_err(|_| TRANSFER)?;
            if response.status() != StatusCode::PARTIAL_CONTENT
                || response
                    .headers()
                    .get("Content-Range")
                    .and_then(|s| s.to_str().ok())
                    != Some(format!("bytes {interval}/{length}").as_str())
            {
                return Err(TRANSFER);
            }
            let mut left = range.end - range.start;
            while let Some(chunk) = response.chunk().await.map_err(|_| TRANSFER)? {
                left = left.checked_sub(chunk.len() as u64).ok_or(TRANSFER)?;
                file.write_all(&chunk).await.map_err(|_| IO)?;
                meter.record(chunk.len() as u64, progress)?;
            }
            if left != 0 {
                return Err(TRANSFER);
            }
        }
        file.flush().await.map_err(|_| IO)?;
        let changed = file.into_std().await;
        tokio::task::spawn_blocking(move || plan.assemble(changed, total))
            .await
            .map_err(|_| INVALID)?
    }
}

async fn full(
    release: &Release,
    http: &Client,
    use_system_proxy: bool,
    progress: &watch::Sender<api::Progress>,
) -> Result<File> {
    let net_err = network_error(use_system_proxy);
    let mut response = http.get(&release.url).send().await.map_err(|_| net_err)?;
    if response.status() != StatusCode::OK
        || response.content_length().is_some_and(|n| n != release.size)
    {
        return Err(TRANSFER);
    }
    // Anonymous scratch file. Cancelling or quitting drops the last handle.
    let mut file = tokio::fs::File::from_std(tempfile::tempfile().map_err(|_| IO)?);
    let mut hash = Sha256::new();
    let mut meter = Meter::new(release.size, progress);
    while let Some(chunk) = response.chunk().await.map_err(|_| TRANSFER)? {
        meter.record(chunk.len() as u64, progress)?;
        file.write_all(&chunk).await.map_err(|_| IO)?;
        hash.update(&chunk);
    }
    file.flush().await.map_err(|_| IO)?;
    verify(release, meter.received, hash)?;
    Ok(file.into_std().await)
}

struct Meter {
    received: u64,
    total: u64,
    started: Instant,
    last_emit: Instant,
}

impl Meter {
    fn new(total: u64, progress: &watch::Sender<api::Progress>) -> Self {
        let started = Instant::now();
        progress.send_replace(api::Progress {
            percent: 0,
            downloaded: 0,
            total,
            bytes_per_sec: 0,
        });
        Self {
            received: 0,
            total,
            started,
            last_emit: started,
        }
    }
    fn record(&mut self, amount: u64, progress: &watch::Sender<api::Progress>) -> Result<()> {
        self.received += amount;
        let received = self.received;
        if received > self.total {
            return Err(TRANSFER);
        }
        let percent = (received * 100 / self.total) as u8;
        let elapsed = self.started.elapsed().as_secs_f64();
        let bytes_per_sec = if elapsed >= 0.05 {
            (received as f64 / elapsed) as u64
        } else {
            0
        };
        let now = Instant::now();
        let should_emit = received == self.total
            || now.duration_since(self.last_emit) >= Duration::from_millis(120);
        let emitted = progress.send_if_modified(|previous| {
            if !should_emit && previous.percent == percent {
                return false;
            }
            *previous = api::Progress {
                percent,
                downloaded: received,
                total: self.total,
                bytes_per_sec,
            };
            true
        });
        if emitted {
            self.last_emit = now;
        }
        Ok(())
    }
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
    let (notes, truncated) = notes(concat!(
        "**重要提示**：应用内更新仍会核对 `SHA-256`、签名及插件握手。\n\n",
        "> [!NOTE]\n",
        "> 支持在更新弹窗中直接查看 Markdown 说明并切换「跟随系统代理」。\n\n",
        "### 体验优化\n",
        "- 在连接概览拖动整张 VPN 卡片即可排序，支持 **实时让位预览** 与 `Esc` 取消。\n",
        "- 优化 `aTrust` 收发缓冲复用和资源匹配。\n",
        "  - 减少高并发吞吐下的重复内存分配。",
    ));
    Release {
        tag: "v0.1.1".into(),
        size: 44 * 1024 * 1024,
        published_at: Some("2026-12-30".into()),
        truncated,
        url: String::new(),
        digest: String::new(),
        incremental: None,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    #[tokio::test]
    #[ignore = "explicit opt-in: checks only public GitHub metadata without credentials"]
    async fn public_release_endpoint() {
        match check(false).await.unwrap() {
            Check::Unpublished => println!("No published GitHub stable release"),
            Check::Current => println!("Installed version is current"),
            Check::Available(release) => println!("Available {}", release.tag),
        }
    }

    #[tokio::test]
    async fn both_clients_enforce_https_before_connecting() {
        for download in [false, true] {
            for use_proxy in [false, true] {
                let err = client(download, use_proxy)
                    .unwrap()
                    .get("http://127.0.0.1:1/")
                    .send()
                    .await
                    .unwrap_err();
                assert!(err.is_builder());
            }
        }
    }
    const ASSET: &str = "pagalink_v0.10.0_macos_arm64.dmg";
    const MAC_ARM: (&str, &str) = ("macos", "aarch64");
    fn fixture() -> Value {
        json!({"tag_name":"v0.10.0","draft":false,"prerelease":false,"published_at":"2026-12-30T08:15:30Z","body":"## 优化\n- **提高** `稳定性`\n<!-- pagalink:details -->\nignore",
            "assets":[{"name":ASSET,"state":"uploaded","size":3,
            "digest":format!("sha256:{:x}", Sha256::digest(b"abc")),
            "browser_download_url":format!("{RELEASES}/download/v0.10.0/{ASSET}")}]})
    }
    fn read(value: &Value) -> Result<Check> {
        parse(value.to_string().as_bytes(), "0.9.99", MAC_ARM)
    }

    #[tokio::test]
    async fn invalid_index_retries_the_full_package_and_still_checks_its_hash() {
        use tokio::{io::AsyncReadExt, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            for path in ["/index", "/archive", "/index", "/archive"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    assert!(headers.len() < 4096);
                    headers.push(stream.read_u8().await.unwrap());
                }
                assert!(headers.starts_with(format!("GET {path} ").as_bytes()));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nabc",
                    )
                    .await
                    .unwrap();
            }
        });
        let Check::Available(mut release) = read(&fixture()).unwrap() else {
            panic!()
        };
        let mut index: Asset = serde_json::from_value(fixture()["assets"][0].clone()).unwrap();
        index.browser_download_url = format!("{base}/index");
        index.digest = Some("0".repeat(64));
        release.incremental = Some(Box::new(Incremental {
            name: ASSET.into(),
            parts: index.clone(),
            index,
        }));
        release.url = format!("{base}/archive");
        for valid in [true, false] {
            if !valid {
                release.digest = "0".repeat(64);
            }
            let client = Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let result = download_with(
                &release,
                "unused".into(),
                false,
                watch::channel(api::Progress::default()).0,
                client,
            )
            .await;
            assert_eq!(result.is_ok(), valid);
            if let Ok(archive) = result {
                assert!(archive.files.is_none());
            }
        }
        peer.await.unwrap();
    }
    #[test]
    fn incremental_requires_both_unique_assets_and_falls_back_to_the_verified_package() {
        let mut data = fixture();
        let eligible = |v: &Value| {
            let Check::Available(r) = read(v).unwrap() else {
                panic!()
            };
            assert_eq!(r.size, 3);
            r.incremental.is_some()
        };
        assert!(!eligible(&data));
        for suffix in ["json", "parts"] {
            let mut asset = data["assets"][0].clone();
            asset["name"] = json!(format!("{ASSET}.{suffix}"));
            asset["browser_download_url"] =
                json!(format!("{RELEASES}/download/v0.10.0/{ASSET}.{suffix}"));
            data["assets"].as_array_mut().unwrap().push(asset);
            assert_eq!(eligible(&data), suffix == "parts");
        }
        for (key, value) in [
            ("size", json!(0)),
            ("digest", json!("sha256:wrong")),
            (
                "browser_download_url",
                json!("https://example.invalid/data"),
            ),
        ] {
            let mut invalid = data.clone();
            invalid["assets"][1][key] = value;
            assert!(!eligible(&invalid));
        }
        let duplicate = data["assets"][2].clone();
        data["assets"].as_array_mut().unwrap().push(duplicate);
        assert!(!eligible(&data));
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
        assert_eq!(r.notes, "## 优化\n- **提高** `稳定性`");
        assert_eq!(r.published_at.as_deref(), Some("2026-12-30"));
        assert!(!r.truncated);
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
    fn notes_are_bounded_markdown() {
        let (parsed, truncated) = notes(
            "## 更\u{202e}新\r\n<!-- hidden\ncomment -->\n\n\n  - **加粗** 与 `code`\n<!-- pagalink:details -->\nignored",
        );
        assert_eq!(parsed, "## 更新\n\n  - **加粗** 与 `code`");
        assert!(!truncated);

        let (long_line, line_truncated) = notes(&"a".repeat(512));
        assert_eq!(long_line.chars().count(), MAX_NOTE_LINE_CHARS);
        assert!(line_truncated);

        let (many_lines, count_truncated) = notes(&"- a\n".repeat(200));
        assert_eq!(many_lines.lines().count(), MAX_NOTE_LINES);
        assert!(count_truncated);

        assert_eq!(
            notes("<!-- only comment -->\n   "),
            ("本版本未提供更新说明。".into(), false)
        );
        assert_eq!(
            parse_date(Some("2026-12-30T12:00:00Z")).as_deref(),
            Some("2026-12-30")
        );
        assert_eq!(parse_date(Some("invalid")), None);
    }
}
