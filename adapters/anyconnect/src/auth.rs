//! AnyConnect XML POST authentication. Only a same-origin path, a recognized
//! form and its matching login stage may consume credentials.
use pagalink_contracts::{wire::ChallengeKind, *};
use pagalink_transport::Prompts;
use pagalink_vpn_net::http::Portal;
use roxmltree::{Document, ParsingOptions};
use zeroize::Zeroizing;

const HEADERS: &[(&str, &str)] = &[
    ("Content-Type", "text/xml; charset=utf-8"),
    ("X-Transcend-Version", "1"),
    ("X-Aggregate-Auth", "1"),
    ("X-AnyConnect-Platform", PLATFORM),
];
const PLATFORM: &str = if cfg!(target_os = "macos") {
    "mac-intel"
} else if cfg!(windows) {
    "win"
} else {
    "linux-64"
};

fn append(xml: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '<' => xml.push_str("&lt;"),
            '>' => xml.push_str("&gt;"),
            '&' => xml.push_str("&amp;"),
            '\'' => xml.push_str("&apos;"),
            '"' => xml.push_str("&quot;"),
            _ => xml.push(c),
        }
    }
}
fn element(xml: &mut String, name: &str, value: &str) {
    xml.push('<');
    xml.push_str(name);
    xml.push('>');
    append(xml, value);
    xml.push_str("</");
    xml.push_str(name);
    xml.push('>');
}
fn start(kind: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"{kind}\" aggregate-auth-version=\"2\"><version who=\"vpn\">5.1</version><device-id>{PLATFORM}</device-id>"
    ))
}

#[derive(Default)]
struct Progress {
    username: bool,
    password: bool,
    otp: bool,
    group: bool,
}

struct Form {
    action: String,
    username: bool,
    password: bool,
    otp: Option<String>,
    opaque: Zeroizing<String>,
    group: Option<String>,
    hidden: Vec<(String, Zeroizing<String>)>,
}
enum Step {
    Success(Option<Secret>),
    Submit(Form),
}

fn parse(text: &str, profile: &Profile, done: &Progress) -> Result<Step> {
    // An external config-auth.dtd declaration is common. Never fetch it or
    // accept entity declarations in a network response.
    if text.contains("<!ENTITY") || text.contains("<![INCLUDE") {
        return Err(Fault::LoginForm);
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: true,
            nodes_limit: 4096,
            entity_resolver: None,
        },
    )
    .map_err(|_| Fault::LoginForm)?;
    let root = doc.root_element();
    if !root.has_tag_name("config-auth") {
        return Err(Fault::LoginForm);
    }
    let auth = root.children().find(|n| n.has_tag_name("auth"));
    if root.attribute("type") == Some("complete")
        || auth.is_some_and(|n| n.attribute("id") == Some("success"))
    {
        if !done.password {
            return Err(Fault::Authentication);
        }
        return Ok(Step::Success(
            root.children()
                .find(|n| n.has_tag_name("session-token"))
                .and_then(|n| n.text())
                .map(|v| Secret::new(v.trim())),
        ));
    }
    if root
        .descendants()
        .any(|n| n.has_tag_name("error") && n.text().is_some_and(|s| !s.trim().is_empty()))
    {
        return Err(Fault::Authentication);
    }
    let auth = auth.ok_or(Fault::LoginForm)?;
    let form = auth
        .children()
        .find(|n| n.has_tag_name("form"))
        .ok_or(Fault::LoginForm)?;
    if !form
        .attribute("method")
        .unwrap_or("post")
        .eq_ignore_ascii_case("post")
    {
        return Err(Fault::LoginForm);
    }
    let action = form.attribute("action").unwrap_or("/");
    if !action.starts_with('/')
        || action.starts_with("//")
        || action.contains(['\\', '#'])
        || action.chars().any(char::is_control)
    {
        return Err(Fault::LoginForm);
    }
    let opaque = root
        .children()
        .find(|n| n.has_tag_name("opaque"))
        .map_or("", |n| &text[n.range()]);
    let mut reply = Form {
        action: action.into(),
        username: false,
        password: false,
        otp: None,
        group: None,
        opaque: Zeroizing::new(opaque.to_owned()),
        hidden: vec![],
    };
    for field in form.children().filter(|n| n.is_element()) {
        let name = field.attribute("name").unwrap_or("");
        let kind = field.attribute("type").unwrap_or("text");
        if field.has_tag_name("select") && matches!(name, "group_list" | "group-select") {
            let choices: Vec<_> = field
                .children()
                .filter(|n| n.has_tag_name("option"))
                .collect();
            let mut selected = choices.iter().filter(|n| {
                if profile.realm.is_empty() {
                    choices.len() == 1
                        || n.attribute("selected")
                            .is_some_and(|s| matches!(s, "true" | "selected" | "1"))
                } else {
                    n.attribute("value") == Some(&profile.realm)
                        || n.text().is_some_and(|text| text.trim() == profile.realm)
                }
            });
            let item = selected.next().ok_or(Fault::AnyConnectGroup)?;
            if selected.next().is_some() {
                return Err(Fault::AnyConnectGroup);
            }
            let value = item
                .attribute("value")
                .or_else(|| item.text())
                .ok_or(Fault::AnyConnectGroup)?;
            if !wire::LoginRealm::valid_label(value) {
                return Err(Fault::AnyConnectGroup);
            }
            reply.group = Some(value.to_owned());
        } else if field.has_tag_name("input") {
            match (name, kind) {
                (_, "submit" | "reset" | "button") => {}
                ("username", "text" | "email") if !done.username => reply.username = true,
                ("password", "password") if !done.password => reply.password = true,
                ("password", "password")
                    if done.password
                        && !done.otp
                        && (field.attribute("label").is_some_and(|v| {
                            ["otp", "code", "token", "passcode", "验证码", "动态"]
                                .iter()
                                .any(|s| v.to_ascii_lowercase().contains(s))
                        }) || auth.attribute("id").is_some_and(|v| {
                            matches!(v, "challenge" | "secondary_password" | "passwd2")
                        })) =>
                {
                    reply.otp = Some("password".into())
                }
                (
                    "secondary_password" | "password2" | "otp" | "answer" | "passcode",
                    "password" | "text",
                ) if !done.otp => reply.otp = Some(name.into()),
                (_, "hidden")
                    if name.starts_with(|x: char| x.is_ascii_alphabetic())
                        && name.len() <= 64
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                        && !matches!(
                            name,
                            "username" | "password" | "secondary_password" | "otp"
                        ) =>
                {
                    reply.hidden.push((
                        name.into(),
                        Zeroizing::new(field.attribute("value").unwrap_or("").to_owned()),
                    ));
                }
                ("username", "text") | ("password", "password") => {
                    return Err(Fault::Authentication);
                }
                _ => return Err(Fault::LoginForm),
            }
        } else if field.has_tag_name("select") {
            return Err(Fault::LoginForm);
        }
    }
    if !reply.username
        && !reply.password
        && reply.otp.is_none()
        && (reply.group.is_none() || done.group)
    {
        return Err(Fault::LoginForm);
    }
    Ok(Step::Submit(reply))
}

pub(super) async fn login(
    client: &mut Portal,
    profile: &Profile,
    password: &Secret,
    prompts: &Prompts,
) -> Result<()> {
    let mut post = start("init");
    element(&mut post, "group-access", &format!("{}/", client.origin()));
    if !profile.realm.is_empty() {
        element(&mut post, "group-select", &profile.realm);
    }
    post.push_str("</config-auth>");
    let mut path = String::from("/");
    let mut done = Progress::default();
    for _ in 0..6 {
        let response = client.request("POST", &path, HEADERS, &post).await?;
        drop(post);
        response.ok()?;
        let form = match parse(response.text()?, profile, &done)? {
            Step::Success(token) => {
                if let Some(token) = token {
                    client.set_cookie("webvpn", token.expose())?;
                }
                return client
                    .cookie("webvpn")
                    .filter(|v| !v.is_empty())
                    .map(|_| ())
                    .ok_or(Fault::Authentication);
            }
            Step::Submit(form) => form,
        };
        path = form.action;
        post = start("auth-reply");
        post.push_str(&form.opaque);
        post.push_str("<auth>");
        if form.username {
            element(&mut post, "username", &profile.username);
            done.username = true;
        }
        if form.password {
            element(&mut post, "password", password.expose());
            done.password = true;
        }
        if let Some(name) = form.otp {
            let otp = prompts.ask(ChallengeKind::Otp, vec![]).await?;
            if otp.expose().trim().is_empty() {
                return Err(Fault::Authentication);
            }
            element(&mut post, &name, otp.expose());
            done.otp = true;
        }
        for (name, value) in form.hidden {
            element(&mut post, &name, &value);
        }
        post.push_str("</auth>");
        if let Some(group) = form.group {
            element(&mut post, "group-select", &group);
            done.group = true;
        }
        post.push_str("</config-auth>");
    }
    Err(Fault::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_form_before_consuming_secrets_and_never_resubmit_password() {
        let mut p = Profile::demo(false);
        p.realm = "Office".into();
        let text = r#"<!DOCTYPE config-auth SYSTEM "config-auth.dtd"><config-auth type="auth-request"><opaque><t>nonce</t></opaque><auth id="main"><form method="post" action="/auth"><select name="group_list"><option value="v">Office</option></select><input name="username"/><input type="password" name="password"/></form></auth></config-auth>"#;
        let Step::Submit(f) = parse(text, &p, &Progress::default()).unwrap() else {
            panic!()
        };
        assert!(
            f.username
                && f.password
                && f.group.as_deref() == Some("v")
                && f.opaque.contains("<t>nonce</t>")
        );
        assert!(
            parse(
                text,
                &p,
                &Progress {
                    password: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        for url in ["//elsewhere", "https://elsewhere/auth", "/\\elsewhere"] {
            assert!(
                parse(
                    &text.replace("/auth\"", &format!("{url}\"")),
                    &p,
                    &Progress::default()
                )
                .is_err()
            );
        }
        p.realm = "unselected".into();
        assert!(matches!(
            parse(text, &p, &Progress::default()),
            Err(Fault::AnyConnectGroup)
        ));
    }
}
