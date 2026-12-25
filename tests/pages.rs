//! The browser pages for teams, license, status and language, the way a browser without JavaScript
//! uses them: only links and forms.

mod common;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use common::*;
use ed25519_dalek::SigningKey;
use hangar_server::config::{Config, IdentityMode};
use hangar_server::license::LicenseClaims;
use hangar_server::signed::{self, KeySet, LICENSE_CONTEXT};
use hangar_server::util::{b64, now_s};
use http_body_util::BodyExt;
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:8080";
const OWNER: &str = "olga@example.org";
const FORM: &str = "application/x-www-form-urlencoded";

fn license_key() -> SigningKey {
    SigningKey::from_bytes(&[77; 32])
}

fn config() -> Config {
    let mut config = Config::for_tests(IdentityMode::Local, KeySet::default());
    config.license_keys = KeySet::parse(&format!(
        "web-1:{}",
        b64(license_key().verifying_key().as_bytes())
    ))
    .unwrap();
    config
}

fn license(seats: u32, email: &str, exp: i64) -> String {
    let claims = LicenseClaims {
        v: 1,
        kid: "web-1".into(),
        lid: "lic_1".into(),
        sub: "42".into(),
        email: email.into(),
        plan: "team".into(),
        seats,
        features: vec![],
        iat: exp - 90 * 86_400,
        exp,
    };
    signed::sign(
        &serde_json::to_vec(&claims).unwrap(),
        LICENSE_CONTEXT,
        &license_key(),
    )
}

struct Page {
    status: StatusCode,
    location: String,
    cookie: String,
    body: String,
}

/// A browser: keeps its session cookie, reads English.
struct Browser<'a> {
    s: &'a TestServer,
    cookie: String,
}

impl<'a> Browser<'a> {
    fn new(s: &'a TestServer) -> Self {
        Browser {
            s,
            cookie: String::new(),
        }
    }

    async fn signed_in(s: &'a TestServer, email: &str) -> Self {
        let link = hangar_server::identity::auth::admin_login_link(
            &s.server.state.relay.db,
            &s.server.state.config,
            email,
        )
        .await
        .unwrap();
        let mut browser = Browser::new(s);
        let r = browser
            .send("POST", link.trim_start_matches(ORIGIN), FORM, String::new())
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        browser.cookie = r.cookie;
        browser
    }

    async fn send(&self, method: &str, path: &str, kind: &str, body: String) -> Page {
        self.send_from(ORIGIN, method, path, kind, body).await
    }

    async fn send_from(
        &self,
        origin: &str,
        method: &str,
        path: &str,
        kind: &str,
        body: String,
    ) -> Page {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("cookie", &self.cookie)
            .header("accept-language", "en")
            .header("origin", origin)
            .header("content-type", kind)
            .body(Body::from(body))
            .unwrap();
        let r = self.s.server.router.clone().oneshot(request).await.unwrap();
        let head = |name| {
            r.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        let (status, location) = (r.status(), head(header::LOCATION));
        let cookie = head(header::SET_COOKIE)
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        Page {
            status,
            location,
            cookie,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&self, path: &str) -> Page {
        self.send("GET", path, FORM, String::new()).await
    }

    async fn csrf(&self) -> String {
        value(&self.get("/teams").await.body, "csrf")
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Page {
        let csrf = self.csrf().await;
        let mut all = vec![("csrf", csrf.as_str())];
        all.extend_from_slice(fields);
        self.send("POST", path, FORM, encode(&all)).await
    }

    /// Creates a team and returns its page.
    async fn team(&self, name: &str) -> String {
        let r = self.post("/teams", &[("name", name)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        r.location.split('?').next().unwrap().to_owned()
    }

    async fn upload(&self, field: &str, document: &str) -> Page {
        let csrf = self.csrf().await;
        let (kind, body) = multipart(&[("csrf", &csrf), (field, document)]);
        self.send("POST", "/account/license", &kind, body).await
    }
}

fn encode(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| {
            let v: String = v.bytes().map(|b| format!("%{b:02X}")).collect();
            format!("{k}={v}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn multipart(fields: &[(&str, &str)]) -> (String, String) {
    let mut body = String::new();
    for (name, value) in fields {
        let file = if *name == "file" {
            "; filename=\"license.txt\"\r\nContent-Type: text/plain"
        } else {
            ""
        };
        body.push_str(&format!(
            "--XX\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str("--XX--\r\n");
    ("multipart/form-data; boundary=XX".into(), body)
}

/// Value of the first hidden field `name`.
fn value(page: &str, name: &str) -> String {
    between(page, &format!(r#"name="{name}" value=""#), "\"").to_owned()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("{start} in {text}"))
        + start.len();
    let rest = &text[from..];
    &rest[..rest.find(end).unwrap()]
}

/// The list entry of `email`.
fn entry<'a>(page: &'a str, email: &str) -> &'a str {
    page.split("<li>")
        .map(|li| li.split("</li>").next().unwrap())
        .find(|li| li.contains(&format!("<strong>{email}</strong>")))
        .unwrap_or_else(|| panic!("{email} in {page}"))
}

async fn user_id(s: &TestServer, email: &str) -> String {
    sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_one(&s.server.state.relay.db)
        .await
        .unwrap()
}

/// Owner with a license and a team; `admin@` and `member@` have joined with their roles.
async fn team_of_three(s: &TestServer) -> (Browser<'_>, Browser<'_>, Browser<'_>, String) {
    let owner = Browser::signed_in(s, OWNER).await;
    let r = owner
        .upload("text", &license(5, OWNER, now_s() + 86_400))
        .await;
    assert_eq!(r.location, "/account/license?done=saved", "{}", r.body);
    let team = owner.team("Dev").await;
    let mut joined = Vec::new();
    for (email, role) in [
        ("admin@example.org", "admin"),
        ("member@example.org", "member"),
    ] {
        let r = owner
            .post(
                &format!("{team}/invite"),
                &[("emails", email), ("role", role)],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let link = between(&r.body, r#"<p class="address" dir="ltr">"#, "<").to_owned();
        let browser = Browser::signed_in(s, email).await;
        let path = link.trim_start_matches(ORIGIN);
        let csrf = browser.csrf().await;
        let r = browser
            .send("POST", path, FORM, encode(&[("csrf", &csrf)]))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.contains(&format!("{ORIGIN}/api/v1")), "{}", r.body);
        assert!(r.body.contains("https://hangar.feoren.com/download/"));
        joined.push(browser);
    }
    let member = joined.pop().unwrap();
    let admin = joined.pop().unwrap();
    (owner, admin, member, team)
}

#[tokio::test]
async fn pages_ask_for_the_sign_in_first() {
    let s = start(config()).await;
    let nobody = Browser::new(&s);
    for path in [
        "/teams",
        "/teams/t_unknown",
        "/account/license",
        "/account/devices",
        "/account",
        "/status",
    ] {
        let r = nobody.get(path).await;
        assert!(r.body.contains("for a sign-in link"), "{path}: {}", r.body);
        assert!(!r.body.contains("csrf"), "{path}");
        assert!(!r.body.contains("<nav"), "{path}");
    }
    for path in [
        "/teams",
        "/teams/t_unknown/invite",
        "/teams/t_unknown/members",
        "/teams/t_unknown/invitations",
        "/account/license/remove",
    ] {
        let r = nobody
            .send("POST", path, FORM, "csrf=x&name=x&emails=a%40b.org".into())
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    let (kind, body) = multipart(&[("text", "x")]);
    let r = nobody.send("POST", "/account/license", &kind, body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_owner_runs_a_team_in_the_browser() {
    let s = start(config()).await;
    let (owner, admin, _, team) = team_of_three(&s).await;
    let page = owner.get(&team).await.body;
    assert!(page.contains("3 of 5 seats used"), "{page}");
    assert!(
        page.contains(r#"<a href="/teams" aria-current="page">"#),
        "{page}"
    );
    assert!(entry(&page, "member@example.org").contains("Member"));

    // Role: member becomes admin and back.
    let member = user_id(&s, "member@example.org").await;
    let set = |role| {
        [
            ("action", "role"),
            ("user", member.as_str()),
            ("role", role),
        ]
    };
    let members = format!("{team}/members");
    let r = owner.post(&members, &set("admin")).await;
    assert_eq!(r.location, format!("{team}?done=role"), "{}", r.body);
    let page = owner.get(&r.location).await.body;
    assert!(page.contains("The role was changed."), "{page}");
    assert!(entry(&page, "member@example.org").contains(r#"value="admin" selected"#));
    assert_eq!(
        owner.post(&members, &set("owner")).await.status,
        StatusCode::BAD_REQUEST,
        "owner is never granted"
    );
    owner.post(&members, &set("member")).await;

    // Invitation: open, sent again with a new link, withdrawn.
    let invite = format!("{team}/invite");
    let r = owner
        .post(
            &invite,
            &[
                ("emails", "New@example.org, member@example.org"),
                ("role", "member"),
            ],
        )
        .await;
    let first = between(&r.body, r#"<p class="address" dir="ltr">"#, "<").to_owned();
    assert!(entry(&r.body, "member@example.org").contains("already a member"));
    let page = owner.get(&team).await.body;
    let id = value(entry(&page, "new@example.org"), "invitation");
    let invitations = format!("{team}/invitations");
    let r = owner
        .post(&invitations, &[("action", "resend"), ("invitation", &id)])
        .await;
    let second = between(&r.body, r#"<p class="address" dir="ltr">"#, "<").to_owned();
    assert_ne!(first, second);
    assert_eq!(
        owner.get(first.trim_start_matches(ORIGIN)).await.status,
        StatusCode::NOT_FOUND
    );
    let r = owner
        .post(&invitations, &[("action", "withdraw"), ("invitation", &id)])
        .await;
    assert_eq!(r.location, format!("{team}?done=withdrawn"));
    assert_eq!(
        owner.get(second.trim_start_matches(ORIGIN)).await.status,
        StatusCode::NOT_FOUND
    );

    // One bad address: nobody is invited.
    let r = owner
        .post(
            &invite,
            &[("emails", "ok@example.org\nnonsense"), ("role", "member")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Nobody was invited"), "{}", r.body);
    assert!(!owner.get(&team).await.body.contains("ok@example.org"));

    // Removal; the owner cannot leave.
    let r = owner
        .post(&members, &[("action", "remove"), ("user", &member)])
        .await;
    assert_eq!(r.location, format!("{team}?done=removed"));
    let me = user_id(&s, OWNER).await;
    let r = owner
        .post(&members, &[("action", "remove"), ("user", &me)])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // The admin leaves and no longer finds the team.
    let me = user_id(&s, "admin@example.org").await;
    let r = admin
        .post(&members, &[("action", "remove"), ("user", &me)])
        .await;
    assert_eq!(r.location, "/teams?done=left");
    assert_eq!(admin.get(&team).await.status, StatusCode::NOT_FOUND);
}

/// Security: the pages offer and allow nobody more than their role does.
#[tokio::test]
async fn roles_limit_what_the_pages_do() {
    let s = start(config()).await;
    let (owner, admin, member, team) = team_of_three(&s).await;
    let owner_id = user_id(&s, OWNER).await;
    let admin_id = user_id(&s, "admin@example.org").await;
    let member_id = user_id(&s, "member@example.org").await;
    let stranger = Browser::signed_in(&s, "eve@example.org").await;

    let page = member.get(&team).await.body;
    assert!(!page.contains("/invite\""), "{page}");
    assert!(!page.contains("seats used"), "{page}");
    let page = admin.get(&team).await.body;
    assert!(!entry(&page, OWNER).contains("<form"), "{page}");
    assert!(!page.contains(r#"value="admin""#), "{page}");

    let r = stranger.get(&team).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("<h1>Dev"), "{}", r.body);
    let r = owner
        .post(
            &format!("{team}/invite"),
            &[("emails", "second@example.org"), ("role", "admin")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let invitation = value(
        entry(&owner.get(&team).await.body, "second@example.org"),
        "invitation",
    );
    assert!(!entry(&admin.get(&team).await.body, "second@example.org").contains("<form"));

    let role = |user: &str, role: &str| {
        vec![
            ("action", "role".to_owned()),
            ("user", user.to_owned()),
            ("role", role.to_owned()),
        ]
    };
    let remove = |user: &str| vec![("action", "remove".to_owned()), ("user", user.to_owned())];
    let open = |action: &str| {
        vec![
            ("action", action.to_owned()),
            ("invitation", invitation.clone()),
        ]
    };
    let invite = |role: &str| {
        vec![
            ("emails", "x@example.org".to_owned()),
            ("role", role.to_owned()),
        ]
    };
    let (no, unknown) = (StatusCode::FORBIDDEN, StatusCode::NOT_FOUND);
    for (who, browser, path, fields, expected) in [
        ("admin", &admin, "members", role(&member_id, "admin"), no),
        ("admin", &admin, "members", role(&admin_id, "member"), no),
        ("admin", &admin, "members", remove(&owner_id), no),
        ("admin", &admin, "invite", invite("admin"), no),
        ("admin", &admin, "invitations", open("resend"), no),
        ("admin", &admin, "invitations", open("withdraw"), no),
        ("member", &member, "members", role(&member_id, "admin"), no),
        ("member", &member, "members", remove(&admin_id), no),
        ("member", &member, "invite", invite("member"), no),
        ("member", &member, "invitations", open("withdraw"), no),
        (
            "stranger",
            &stranger,
            "members",
            remove(&member_id),
            unknown,
        ),
        ("stranger", &stranger, "invite", invite("member"), unknown),
        (
            "stranger",
            &stranger,
            "invitations",
            open("resend"),
            unknown,
        ),
    ] {
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let r = browser.post(&format!("{team}/{path}"), &fields).await;
        assert_eq!(r.status, expected, "{who} {path} {fields:?}: {}", r.body);
    }
    let page = owner.get(&team).await.body;
    assert!(entry(&page, "member@example.org").contains(r#"value="member" selected"#));
    assert!(!page.contains("x@example.org"));
}

/// Security: a form counts only from our own page and with the token of this very session.
#[tokio::test]
async fn forms_need_our_origin_and_the_token_of_the_session() {
    let s = start(config()).await;
    let owner = Browser::signed_in(&s, OWNER).await;
    let eve = Browser::signed_in(&s, "eve@example.org").await;
    let (own, foreign) = (owner.csrf().await, eve.csrf().await);
    for (origin, csrf) in [
        (ORIGIN, foreign.as_str()),
        (ORIGIN, ""),
        ("https://evil.example", own.as_str()),
    ] {
        let form = encode(&[("csrf", csrf), ("name", "Dev")]);
        let r = owner.send_from(origin, "POST", "/teams", FORM, form).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin} {csrf}");
        let document = license(5, OWNER, now_s() + 86_400);
        let (kind, body) = multipart(&[("csrf", csrf), ("text", &document)]);
        let r = owner
            .send_from(origin, "POST", "/account/license", &kind, body)
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin} {csrf}");
    }
    assert!(owner.get("/teams").await.body.contains("not in a team yet"));
    assert!(owner
        .get("/account/license")
        .await
        .body
        .contains("No license is stored"));
}

#[tokio::test]
async fn the_license_is_stored_from_a_file_or_as_text() {
    let s = start(config()).await;
    let owner = Browser::signed_in(&s, OWNER).await;
    owner.team("Dev").await;
    let exp = now_s() + 86_400;
    for field in ["file", "text"] {
        let r = owner
            .upload(field, &format!("{}\n", license(5, OWNER, exp)))
            .await;
        assert_eq!(r.location, "/account/license?done=saved", "{}", r.body);
        let page = owner.get(&r.location).await.body;
        assert!(page.contains("The license was saved."), "{page}");
        assert!(page.contains("1 of 5 seats used"), "{page}");
        let until = hangar_server::util::utc_date(exp);
        assert!(page.contains(&format!("Valid until {until}")), "{page}");
        let r = owner.post("/account/license/remove", &[]).await;
        assert_eq!(r.location, "/account/license?done=removed", "{}", r.body);
    }
    for (document, expected) in [
        ("nonsense".to_owned(), "not a valid license"),
        ("\u{0}\u{1}<script>".to_owned(), "not a valid license"),
        (
            license(5, "other@example.org", exp),
            "other than olga@example.org",
        ),
        (license(5, OWNER, now_s() - 60), "The license has expired"),
    ] {
        let r = owner.upload("file", &document).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
        assert!(r.body.contains(expected), "{}", r.body);
        assert!(!r.body.contains("<script"), "{}", r.body);
    }
    let r = owner.upload("file", &"x".repeat(70 * 1024)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "over the body limit");
}

#[tokio::test]
async fn names_from_people_are_never_markup() {
    let mut config = config();
    config.server_name = Some("<b>Müller</b>".into());
    let s = start(config).await;
    let owner = Browser::signed_in(&s, OWNER).await;
    let team = owner.team("<img src=x>&\"'").await;
    for path in ["/teams", team.as_str(), "/account"] {
        let page = owner.get(path).await.body;
        assert!(!page.contains("<img"), "{path}: {page}");
        assert!(!page.contains("<b>"), "{path}: {page}");
        assert!(page.contains("&lt;b&gt;Müller&lt;/b&gt;"), "{path}: {page}");
    }
}

#[tokio::test]
async fn the_status_is_for_the_operator_only() {
    let mut config = config();
    config.admin_emails = vec![OWNER.into(), "late@example.org".into()];
    config.update_check = true;
    config.backup_interval_h = 24;
    let s = start(config).await;
    let owner = Browser::signed_in(&s, OWNER).await;
    let page = owner.get("/status").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("Not checked yet"), "{}", page.body);
    assert!(page.body.contains("None yet"), "{}", page.body);
    assert!(page.body.contains("0 of 100"), "{}", page.body);
    s.server.state.ops.set_latest("99.1.2".into());
    s.server.state.ops.set_backup_failed(true);
    let page = owner.get("/status").await.body;
    assert!(page.contains("Version 99.1.2 is available"), "{page}");
    assert!(page.contains("The last attempt failed"), "{page}");

    let other = Browser::signed_in(&s, "eve@example.org").await;
    let r = other.get("/status").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!r.body.contains("99.1.2"));
    assert!(!r.body.contains(r#"href="/status""#), "{}", r.body);

    // An operator's address whose account only came from an invitation link proves nothing: the
    // inviter may have opened the link.
    let late = Browser::signed_in(&s, "late@example.org").await;
    assert_eq!(late.get("/status").await.status, StatusCode::OK);
    sqlx::query("UPDATE users SET unproven = 1 WHERE email = 'late@example.org'")
        .execute(&s.server.state.relay.db)
        .await
        .unwrap();
    assert_eq!(late.get("/status").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_language_is_chosen_with_a_link() {
    let s = start(config()).await;
    let mut browser = Browser::signed_in(&s, OWNER).await;
    let page = browser.get("/device?code=BCDF-GHJK").await.body;
    assert!(page.contains("lang=de\""), "{page}");
    let link = between(&page, "<li><a href=\"", "\"").replace("&amp;", "&");
    assert!(link.contains("code="), "the code stays: {link}");
    let r = browser.get(&format!("/device{link}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location.starts_with("/device?code="), "{}", r.location);
    assert_eq!(r.cookie, "hangar_lang=de");
    browser.cookie = format!("{}; {}", browser.cookie, r.cookie);
    let page = browser.get("/teams").await.body;
    assert!(page.contains("<html lang=\"de\""), "{page}");
    assert!(page.contains("Deine Teams"), "{page}");

    // Unknown languages and other routes are left alone, and the target stays on this server.
    assert_eq!(browser.get("/teams?lang=xx").await.status, StatusCode::OK);
    assert_eq!(browser.get("/health?lang=de").await.status, StatusCode::OK);
    for path in ["//evil.example/?lang=de", "/%5Cevil.example?lang=de"] {
        let r = browser.get(path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.location);
    }
}

/// Every page in every language: no placeholder left, direction set.
#[tokio::test]
async fn every_language_fills_its_placeholders() {
    let mut config = config();
    config.admin_emails = vec![OWNER.into()];
    let s = start(config).await;
    let (mut owner, _, _, team) = team_of_three(&s).await;
    owner
        .post(
            &format!("{team}/invite"),
            &[("emails", "n@example.org"), ("role", "member")],
        )
        .await;
    s.server.state.ops.set_latest("99.1.2".into());
    let session = owner.cookie.clone();
    for lang in hangar_server::mail::i18n::LANGS {
        owner.cookie = format!("{session}; hangar_lang={lang}");
        for path in [
            "/",
            "/device",
            "/teams",
            team.as_str(),
            "/account",
            "/account/devices",
            "/account/license",
            "/status",
        ] {
            let r = owner.get(path).await;
            assert_eq!(r.status, StatusCode::OK, "{lang} {path}");
            assert!(r.body.contains(&format!("<html lang=\"{lang}\"")), "{path}");
            assert!(!r.body.contains('{'), "{lang} {path}: {}", r.body);
        }
    }
}

#[tokio::test]
async fn devices_show_their_age() {
    let s = start(config()).await;
    let owner = Browser::signed_in(&s, OWNER).await;
    let id = user_id(&s, OWNER).await;
    let now = now_s();
    for (n, (platform, days)) in [("windows", 0), ("macos", 20)].into_iter().enumerate() {
        sqlx::query("INSERT INTO auth_sessions (id, user_id, kind, label, platform, created_at, last_used_at, expires_at) VALUES (?, ?, 'app', ?, ?, ?, ?, ?)")
            .bind(format!("s_{n}"))
            .bind(&id)
            .bind(platform)
            .bind(platform)
            .bind(now - 40 * 86_400)
            .bind(now - days * 86_400)
            .bind(now + 86_400)
            .execute(&s.server.state.relay.db)
            .await
            .unwrap();
    }
    let page = owner.get("/account/devices").await.body;
    assert!(!entry(&page, "windows (windows)").contains("Not used for a while"));
    let old = entry(&page, "macos (macos)");
    assert!(old.contains("Not used for a while"), "{old}");
    assert!(old.contains("20 days ago"), "{old}");
    assert!(old.contains(&hangar_server::util::utc_date(now - 40 * 86_400)));
}
