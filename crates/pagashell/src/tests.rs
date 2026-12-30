use super::*;
use pagalink_contracts::{Pattern, Profile, Rule, RuleKind, Settings};
use tokio::io::duplex;

fn header(host: &str, pin: Uuid) -> Vec<u8> {
    let mut frame = MAGIC.to_vec();
    frame.extend(22u16.to_be_bytes());
    frame.extend((host.len() as u16).to_be_bytes());
    frame.extend(pin.as_bytes());
    frame.extend(host.as_bytes());
    frame
}

#[tokio::test]
async fn frame_has_strict_bounds_and_never_eats_ssh_bytes() {
    let pin = Uuid::new_v4();
    let mut frame = header("Files.Corp.TEST", pin);
    frame.extend(b"SSH-");
    let mut reader = frame.as_slice();
    let (target, bound) = request(&mut reader).await.unwrap();
    assert_eq!(target, Target::new("files.corp.test", 22).unwrap());
    assert_eq!(bound, Some(pin));
    assert_eq!(reader, b"SSH-");
    for host in [
        "",
        "localhost",
        "x.localhost",
        "127.4.5.6",
        "::1",
        "198.19.1.2",
        "a/b",
        "a\0b",
        &"x".repeat(255),
    ] {
        assert!(
            request(&mut header(host, pin).as_slice()).await.is_err(),
            "{host}"
        );
    }
    for index in [0, 7, 9, 10] {
        let mut bad = header("files.corp.test", Uuid::nil());
        bad[index] = if index == 10 { 2 } else { 0 };
        assert!(request(&mut bad.as_slice()).await.is_err());
    }
}

#[tokio::test]
async fn offline_explicit_and_confirmed_hosts_never_return_unclaimed() {
    for kind in [RuleKind::Explicit, RuleKind::Confirmed] {
        let profile = Profile::demo(false);
        let rule = Rule {
            id: Uuid::new_v4(),
            profile: profile.id,
            pattern: Pattern::parse("files.corp.test").unwrap(),
            port: Some(22),
            kind,
        };
        let engine = Engine::new(&Settings {
            profiles: vec![profile],
            rules: vec![rule],
            ..Settings::default()
        })
        .unwrap();
        let (stream, mut peer) = duplex(64);
        let exercise = async {
            peer.write_all(&header("files.corp.test", Uuid::nil()))
                .await
                .unwrap();
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply.len(), 25);
            assert_eq!(reply[8], UNAVAILABLE);
            assert_eq!(&reply[9..], &[0; 16]);
        };
        let (result, _) = tokio::join!(transfer(stream, &engine), exercise);
        result.unwrap();
    }
}

#[tokio::test]
async fn ordinary_file_host_and_lost_owner_have_distinct_responses() {
    let engine = Engine::new(&Settings::default()).unwrap();
    for (pin, expected) in [(Uuid::nil(), UNCLAIMED), (Uuid::new_v4(), CHANGED)] {
        let (stream, mut peer) = duplex(64);
        let exercise = async {
            peer.write_all(&header("ordinary.test", pin)).await.unwrap();
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(&reply[..8], MAGIC);
            assert_eq!(reply[8], expected);
            assert_eq!(&reply[9..], &[0; 16]);
        };
        let (result, _) = tokio::join!(transfer(stream, &engine), exercise);
        result.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn private_socket_checks_peer_and_preserves_other_files() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tokio::net::UnixStream;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("private");
    let path = dir.join("v1.sock");
    let mut entry = platform::Listener::at(&dir, Some(std::process::id())).unwrap();
    assert!(platform::Listener::at(&dir, None).is_err());
    let _client = UnixStream::connect(&path).await.unwrap();
    let peer = entry.accept().await.unwrap().unwrap();
    assert!(platform::verify(&peer, None).is_err());
    assert!(platform::verify(&peer, Some(std::process::id() + 1)).is_err());
    drop(entry);
    assert!(!path.exists());
    drop(tokio::net::UnixListener::bind(&path).unwrap());
    let entry = platform::Listener::at(&dir, None).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"keep").unwrap();
    drop(entry);
    assert!(platform::Listener::at(&dir, None).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    fs::remove_file(&path).unwrap();
    let link = tmp.path().join("link");
    symlink(&dir, &link).unwrap();
    assert!(platform::Listener::at(&link, None).is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(platform::Listener::at(&dir, None).is_err());
}
