//! Local smart HTTP fixture. Run the system Git against a fresh directory
//! each time, without inheriting proxies, credentials or Git config.
use super::*;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional, duplex};

fn git(home: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .current_dir(home)
        .kill_on_drop(true)
        .args(["-c", "pack.compression=0", "-c", "pack.threads=1"]);
    cmd
}

async fn invoke(cmd: &mut Command, input: &[u8]) -> Vec<u8> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (result, ()) = tokio::join!(child.wait_with_output(), async move {
        stdin.write_all(input).await.unwrap();
        drop(stdin);
    });
    let output = result.unwrap();
    assert!(
        output.status.success(),
        "Git failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

async fn fixture(home: &Path) -> Vec<u8> {
    invoke(
        git(home).args(["init", "--bare", "--initial-branch=main", "fixture.git"]),
        &[],
    )
    .await;
    let mut data = b"commit refs/heads/main\ncommitter Test <test@example.invalid> 1700000000 +0000\ndata 4\ntest\n".to_vec();
    let mut seed = 1u32;
    for i in 0..128 {
        data.extend_from_slice(format!("M 100644 inline blob-{i}\ndata 262144\n").as_bytes());
        for _ in 0..65536 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            data.extend_from_slice(&seed.to_le_bytes());
        }
        data.push(b'\n');
    }
    data.extend_from_slice(b"\ndone\n");
    invoke(
        git(home).args(["-C", "fixture.git", "fast-import", "--quiet"]),
        &data,
    )
    .await;
    invoke(
        git(home).args(["-C", "fixture.git", "rev-parse", "HEAD"]),
        &[],
    )
    .await
}

// One v0 discovery and one upload-pack POST. Pass only these fixed CGI
// variables to Git, never a client-selected path or command.
async fn respond(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    server: &Gateway,
    home: &Path,
    post: bool,
) -> (usize, Instant, Duration) {
    let mut tls = BufReader::new(server.tls.accept(stream).await.unwrap());
    let mut first = String::new();
    tls.read_line(&mut first).await.unwrap();
    let (method, path, query) = if post {
        ("POST", "/fixture.git/git-upload-pack", "")
    } else {
        ("GET", "/fixture.git/info/refs", "service=git-upload-pack")
    };
    assert_eq!(
        first,
        format!(
            "{method} {path}{} HTTP/1.1\r\n",
            if post { "" } else { "?service=git-upload-pack" }
        )
    );
    let mut length = 0usize;
    loop {
        let mut line = String::new();
        assert!(tls.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
    }
    assert!(length < 16384 && (length > 0) == post);
    let mut body = vec![0; length];
    tls.read_exact(&mut body).await.unwrap();
    let start = Instant::now();
    let cgi = invoke(
        git(home)
            .arg("http-backend")
            .env("GIT_PROJECT_ROOT", home)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("REQUEST_METHOD", method)
            .env("PATH_INFO", path)
            .env("QUERY_STRING", query)
            .env("CONTENT_LENGTH", length.to_string())
            .env("CONTENT_TYPE", "application/x-git-upload-pack-request"),
        &body,
    )
    .await;
    let generated = start.elapsed();
    let headers = cgi.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
    let len = cgi.len() - headers;
    let start = Instant::now();
    let mut tls = tls.into_inner();
    tls.write_all(
        format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n").as_bytes(),
    )
    .await
    .unwrap();
    tls.write_all(&cgi).await.unwrap();
    tls.shutdown().await.unwrap();
    (len, start, generated)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Git with HTTPS and git-http-backend; use --release"]
async fn git_https_atrust_download() {
    run(compare_paths).await;
}

// A bounded competing transfer on the same simulated adapter. Keep the
// offered load fixed and count only complete exchanges during the response.
async fn sibling_download(
    app: Client,
    mut done: tokio::sync::oneshot::Receiver<()>,
) -> Vec<(Instant, Instant)> {
    let (mut read, mut write) = tokio::io::split(app);
    let mut block = vec![0; 64 * 1024];
    let mut got = vec![0; block.len()];
    let mut tick = clock(4);
    let mut spans = Vec::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut done => return spans,
            _ = tick.tick() => (),
        }
        block.fill(spans.len() as u8);
        let start = Instant::now();
        let (upload, download) = tokio::join!(write.write_all(&block), read.read_exact(&mut got));
        upload.unwrap();
        assert_eq!(download.unwrap(), block.len());
        assert!(got == block);
        spans.push((start, Instant::now()));
    }
}

async fn compare_paths(lab: &Lab) {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let expected = fixture(home).await;
    let server = Gateway::new().await;
    invoke(
        git(home).args(["-C", "fixture.git", "fsck", "--strict"]),
        &[],
    )
    .await;
    let mut order = ["direct", "tcp", "tun", "multi", "busy"];
    if std::env::var_os("PAGALINK_BENCH_REVERSE").is_some() {
        order.reverse();
    }
    for (i, label) in order.into_iter().enumerate() {
        let multi = matches!(label, "multi" | "busy");
        if multi {
            lab.connect_demo(lab.other).await;
        }
        let url = format!(
            "https://{}/fixture.git",
            server.socket.local_addr().unwrap()
        );
        let trace = home.join(format!("{label}.json"));
        let mut cmd = git(home);
        cmd.env("GIT_SSL_CAINFO", &server.certificate)
            .env("GIT_TRACE2_EVENT", &trace)
            .args([
                "-c",
                "protocol.version=0",
                "-c",
                "http.version=HTTP/1.1",
                "clone",
                "--no-checkout",
                "--progress",
                &url,
                label,
            ]);
        let (done, stop) = tokio::sync::oneshot::channel();
        let transfer = if label == "busy" {
            Some(tokio::spawn(sibling_download(lab.demo(true).await, stop)))
        } else {
            None
        };
        let start = Instant::now();
        let serve = async {
            let mut jobs = tokio::task::JoinSet::new();
            let mut pack = None;
            for post in [false, true] {
                let (mut local, peer) = server.socket.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                local.set_nodelay(true).unwrap();
                let response = if label == "direct" {
                    respond(local, &server, home, post).await
                } else {
                    let node = if label == "tcp" {
                        let (flow, node) = tokio::join!(
                            lab.engine.open(Some(lab.id.profile), target()),
                            lab.node()
                        );
                        let flow = flow.unwrap();
                        jobs.spawn(async move {
                            let _ = flow.relay_tcp(local).await;
                        });
                        node
                    } else {
                        let mut app = lab.app(30000 + (i as u16) * 2 + u16::from(post)).await;
                        jobs.spawn(async move {
                            let _ = copy_bidirectional(&mut app, &mut local).await;
                        });
                        lab.node().await
                    };
                    let (service, upstream) = duplex(128 * 1024);
                    jobs.spawn(async move { forward_node(node, upstream).await.unwrap() });
                    respond(service, &server, home, post).await
                };
                if post {
                    pack = Some(response);
                }
            }
            (pack.unwrap(), jobs)
        };
        let (_, ((bytes, sent, generated), mut jobs)) = tokio::join!(invoke(&mut cmd, &[]), serve);
        let exit = Instant::now();
        let elapsed = exit - start;
        let response_to_exit = exit - sent;
        if let Some(transfer) = transfer {
            done.send(()).unwrap();
            let count = transfer
                .await
                .unwrap()
                .into_iter()
                .filter(|&(begin, end)| begin >= sent && end <= exit)
                .count();
            assert!(count > 0, "no sibling traffic during Git transfer");
            println!(
                "git sibling each_direction_MiB/s={:.2}",
                count as f64 / 16. / response_to_exit.as_secs_f64()
            );
        }
        jobs.abort_all();
        while let Some(result) = jobs.join_next().await {
            if let Err(e) = result {
                assert!(e.is_cancelled(), "unexpected Git relay failure: {e}");
            }
        }
        let events = std::fs::read_to_string(trace).unwrap();
        let receive = events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|v| v["event"] == "region_leave" && v["label"] == "Receiving objects")
            .and_then(|v| v["t_rel"].as_f64())
            .expect("Git did not report Receiving objects");
        assert!(bytes > 32 * 1024 * 1024 && receive > 0.);
        assert_eq!(
            invoke(git(home).args(["-C", label, "rev-parse", "HEAD"]), &[]).await,
            expected
        );
        invoke(git(home).args(["-C", label, "fsck", "--strict"]), &[]).await;
        let pack_bytes: u64 = std::fs::read_dir(home.join(label).join(".git/objects/pack"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "pack"))
            .map(|path| path.metadata().unwrap().len())
            .sum();
        assert!((32 * 1024 * 1024..=bytes as u64).contains(&pack_bytes));
        println!(
            "git {label} upload_pack_bytes={bytes} pack_bytes={pack_bytes} response_start_ms={:.2} generate_ms={:.2} receive_ms={:.2} pack_MiB/s={:.2} response_to_exit_ms={:.2} total_ms={:.2}",
            (sent - start).as_secs_f64() * 1000.,
            generated.as_secs_f64() * 1000.,
            receive * 1000.,
            pack_bytes as f64 / 1048576. / receive,
            response_to_exit.as_secs_f64() * 1000.,
            elapsed.as_secs_f64() * 1000.
        );
        if multi {
            lab.engine.disconnect(lab.other).await;
        }
    }
}
