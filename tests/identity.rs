//! Self-hosting: magic link, device flow with token rotation, teams, invitations with seat
//! limit (also concurrent), license check, tickets through to the live connection.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use common::*;
use ed25519_dalek::SigningKey;
use hangar_server::config::{Config, IdentityMode};
use hangar_server::license::LicenseClaims;
use hangar_server::signed::{self, KeySet, LICENSE_CONTEXT};
use hangar_server::util::{b64, now_s};
use hangar_server::wire::{ClientMessage, Epoch, ErrorCode, KeyRotate, ServerMessage, WrappedKey};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:8080";

fn license_key() -> SigningKey {
    SigningKey::from_bytes(&[77; 32])
}

fn local_config() -> Config {
    let mut config = Config::for_tests(IdentityMode::Local, KeySet::default());
    config.license_keys = KeySet::parse(&format!(
        "web-1:{}",
        b64(license_key().verifying_key().as_bytes())
    ))
    .unwrap();
    config
}

struct Resp {
    status: StatusCode,
    cookie: Option<String>,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<(&str, String)>,
) -> Resp {
    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let request = match body {
        Some((kind, text)) => builder
            .header("content-type", kind)
            .body(Body::from(text))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        cookie,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn form(pairs: &[(&str, &str)]) -> (&'static str, String) {
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(k, v)| {
            let enc: String = v
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            format!("{k}={enc}")
        })
        .collect();
    ("application/x-www-form-urlencoded", encoded.join("&"))
}

fn json_body(value: Value) -> Option<(&'static str, String)> {
    Some(("application/json", value.to_string()))
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).expect(start) + start.len();
    let rest = &text[from..];
    &rest[..rest.find(end).unwrap()]
}

/// Full sign-in path: admin link, browser session, device flow. Returns the access token
/// together with the refresh token.
async fn login(s: &TestServer, email: &str) -> (String, String) {
    let app = &s.server.router;
    let config = &s.server.state.config;
    let device = call(
        app,
        "POST",
        "/oauth/device_authorization",
        &[],
        Some(form(&[("client_id", "hangar"), ("device_name", "Test")])),
    )
    .await
    .json();
    let device_code = device["device_code"].as_str().unwrap().to_owned();
    let user_code = device["user_code"].as_str().unwrap().to_owned();
    let pending = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
        ])),
    )
    .await;
    assert_eq!(pending.json()["error"], "authorization_pending");

    let link =
        hangar_server::identity::auth::admin_login_link(&s.server.state.relay.db, config, email)
            .await
            .unwrap();
    let path = link.trim_start_matches(ORIGIN);
    assert_eq!(
        call(app, "GET", path, &[], None).await.status,
        StatusCode::OK
    );
    // Without Origin: no sign-in (login CSRF protection), the link stays valid.
    assert_eq!(
        call(app, "POST", path, &[], None).await.status,
        StatusCode::FORBIDDEN
    );
    let signed_in = call(app, "POST", path, &[("origin", ORIGIN)], None).await;
    assert_eq!(signed_in.status, StatusCode::SEE_OTHER);
    let cookie = signed_in.cookie.expect("session cookie");
    // The link does not work a second time.
    assert_eq!(
        call(app, "POST", path, &[("origin", ORIGIN)], None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let page = call(
        app,
        "GET",
        &format!("/device?code={user_code}"),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert!(page.body.contains("Test"), "device name shown on the page");
    let unknown = call(
        app,
        "GET",
        "/device?code=BCDF-BCDF",
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(
        !unknown.body.contains("csrf"),
        "no approval for unknown codes"
    );
    let csrf = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
    let wrong = call(
        app,
        "POST",
        "/device",
        &[("cookie", &cookie), ("origin", ORIGIN)],
        Some(form(&[
            ("csrf", "wrong"),
            ("user_code", &user_code),
            ("decision", "approve"),
        ])),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    let approved = call(
        app,
        "POST",
        "/device",
        &[("cookie", &cookie), ("origin", ORIGIN)],
        Some(form(&[
            ("csrf", &csrf),
            ("user_code", &user_code),
            ("decision", "approve"),
        ])),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let tokens = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
        ])),
    )
    .await
    .json();
    let access = tokens["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    // The device code is valid only once.
    let again = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
        ])),
    )
    .await;
    assert_eq!(again.json()["error"], "invalid_grant");
    (access, refresh)
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn sign_in_rotation_and_revocation() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (access, refresh) = login(&s, "owner@example.org").await;
    let me = call(
        app,
        "GET",
        "/v1/me",
        &[("authorization", &bearer(&access))],
        None,
    )
    .await;
    assert_eq!(me.json()["email"], "owner@example.org");

    // Polling too fast: slow_down.
    let device = call(
        app,
        "POST",
        "/oauth/device_authorization",
        &[],
        Some(form(&[("client_id", "hangar")])),
    )
    .await
    .json();
    let code = device["device_code"].as_str().unwrap();
    let grant = [
        ("client_id", "hangar"),
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", code),
    ];
    call(app, "POST", "/oauth/token", &[], Some(form(&grant))).await;
    assert_eq!(
        call(app, "POST", "/oauth/token", &[], Some(form(&grant)))
            .await
            .json()["error"],
        "slow_down"
    );
    assert_eq!(
        call(
            app,
            "POST",
            "/oauth/device_authorization",
            &[],
            Some(form(&[("client_id", "foreign")]))
        )
        .await
        .json()["error"],
        "invalid_client"
    );

    // Rotation: new pair, the old access token ends.
    let rotated = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
        ])),
    )
    .await
    .json();
    let access2 = rotated["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        call(
            app,
            "GET",
            "/v1/me",
            &[("authorization", &bearer(&access))],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            app,
            "GET",
            "/v1/me",
            &[("authorization", &bearer(&access2))],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // Reusing the old refresh token ends the whole session.
    let reuse = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
        ])),
    )
    .await;
    assert_eq!(reuse.json()["error"], "invalid_grant");
    assert_eq!(
        call(
            app,
            "GET",
            "/v1/me",
            &[("authorization", &bearer(&access2))],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // List and revoke sessions.
    let (access3, _) = login(&s, "owner@example.org").await;
    let list = call(
        app,
        "GET",
        "/v1/sessions",
        &[("authorization", &bearer(&access3))],
        None,
    )
    .await
    .json();
    let current = list["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        call(
            app,
            "DELETE",
            &format!("/v1/sessions/{current}"),
            &[("authorization", &bearer(&access3))],
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            app,
            "GET",
            "/v1/me",
            &[("authorization", &bearer(&access3))],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
}

async fn create_team(app: &Router, token: &str, name: &str) -> String {
    let r = call(
        app,
        "POST",
        "/v1/teams",
        &[("authorization", &bearer(token))],
        json_body(json!({ "name": name })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    r.json()["id"].as_str().unwrap().to_owned()
}

async fn invite_links(
    app: &Router,
    token: &str,
    team: &str,
    emails: &[&str],
    role: &str,
) -> Vec<String> {
    let r = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[("authorization", &bearer(token))],
        json_body(json!({ "emails": emails, "role": role })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            i["link"]
                .as_str()
                .expect("link for the admin")
                .trim_start_matches(ORIGIN)
                .trim_start_matches("/invite/")
                .to_owned()
        })
        .collect()
}

async fn accept(app: &Router, token: &str, invitation: &str) -> Resp {
    call(
        app,
        "POST",
        "/v1/invitations/accept",
        &[("authorization", &bearer(token))],
        json_body(json!({ "token": invitation })),
    )
    .await
}

fn license(seats: u32, email: &str, exp: i64, key: &SigningKey) -> String {
    let claims = LicenseClaims {
        v: 1,
        kid: "web-1".into(),
        lid: format!("lic_{seats}_{exp}"),
        sub: "42".into(),
        email: email.into(),
        plan: "team".into(),
        seats,
        features: vec![],
        iat: now_s() - 10,
        exp,
    };
    signed::sign(&serde_json::to_vec(&claims).unwrap(), LICENSE_CONTEXT, key)
}

/// Stores a valid license with `seats` seats for the signed-in account: without one, Free is the
/// owner alone and nobody else can join.
async fn grant_license(app: &Router, token: &str, email: &str, seats: u32) {
    let r = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(token))],
        json_body(json!({ "document": license(seats, email, now_s() + 86_400, &license_key()) })),
    )
    .await;
    assert_eq!(r.json()["effectiveSeats"], seats, "{}", r.body);
}

/// The statuses of an invitation request, one per address.
async fn invite_statuses(app: &Router, token: &str, team: &str, emails: &[&str]) -> Vec<Value> {
    let r = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[("authorization", &bearer(token))],
        json_body(json!({ "emails": emails, "role": "member" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["status"].clone())
        .collect()
}

#[tokio::test]
async fn invitations_seats_and_license() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    let team = create_team(app, &owner, "Core").await;
    // Free is the owner alone: without a license no invitation is created.
    assert_eq!(
        invite_statuses(app, &owner, &team, &["a@example.org"]).await,
        vec![json!("license_required")]
    );
    grant_license(app, &owner, "owner@example.org", 3).await;
    let links = invite_links(
        app,
        &owner,
        &team,
        &[
            "a@example.org",
            "b@example.org",
            "c@example.org",
            "d@example.org",
        ],
        "member",
    )
    .await;
    let (a, _) = login(&s, "a@example.org").await;
    let (b, _) = login(&s, "b@example.org").await;
    let (c, _) = login(&s, "c@example.org").await;

    // Wrong account: d's invitation is not valid for a.
    assert_eq!(
        accept(app, &a, &links[3]).await.json()["error"],
        "wrong_account"
    );
    assert_eq!(accept(app, &a, &links[0]).await.status, StatusCode::OK);
    assert_eq!(accept(app, &b, &links[1]).await.status, StatusCode::OK);
    // Owner + 2 = all three licensed seats taken.
    let full = accept(app, &c, &links[2]).await;
    assert_eq!(full.status, StatusCode::CONFLICT);
    assert_eq!(full.json()["error"], "seats_full");
    // An invitation is valid only once.
    assert_eq!(
        accept(app, &a, &links[0]).await.status,
        StatusCode::NOT_FOUND
    );

    // Roles: a member may not invite.
    let member_invite = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[("authorization", &bearer(&a))],
        json_body(json!({ "emails": ["x@example.org"], "role": "member" })),
    )
    .await;
    assert_eq!(member_invite.status, StatusCode::FORBIDDEN);

    // License: foreign signature, expired, other address, then valid with 5 seats.
    let put = |doc: String| json_body(json!({ "document": doc }));
    let foreign = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(&owner))],
        put(license(
            5,
            "owner@example.org",
            now_s() + 86_400,
            &SigningKey::from_bytes(&[1; 32]),
        )),
    )
    .await;
    assert_eq!(foreign.json()["error"], "invalid_license");
    let expired = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(&owner))],
        put(license(5, "owner@example.org", now_s() - 1, &license_key())),
    )
    .await;
    assert_eq!(expired.json()["error"], "license_expired");
    let other = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(&owner))],
        put(license(
            5,
            "x@example.org",
            now_s() + 86_400,
            &license_key(),
        )),
    )
    .await;
    assert_eq!(other.json()["error"], "license_email_mismatch");
    let ok = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(&owner))],
        put(license(
            5,
            "owner@example.org",
            now_s() + 86_400,
            &license_key(),
        )),
    )
    .await;
    assert_eq!(ok.json()["effectiveSeats"], 5, "{}", ok.body);

    // Now there is a seat: c joins. Inviting again renews the link.
    let fresh = invite_links(app, &owner, &team, &["c@example.org"], "member").await;
    assert_eq!(accept(app, &c, &fresh[0]).await.status, StatusCode::OK);
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    assert_eq!(detail["seats"]["used"], 4);
    assert_eq!(detail["seats"]["limit"], 5);
    assert_eq!(detail["seats"]["plan"], "team");

    // Other teams are not visible.
    let (stranger, _) = login(&s, "x@example.org").await;
    assert_eq!(
        call(
            app,
            "GET",
            &format!("/v1/teams/{team}"),
            &[("authorization", &bearer(&stranger))],
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn last_seat_is_taken_exactly_once() {
    let s = start(local_config()).await;
    let app = s.server.router.clone();
    let (owner, _) = login(&s, "boss@example.org").await;
    grant_license(&app, &owner, "boss@example.org", 3).await;
    let team = create_team(&app, &owner, "Race").await;
    let emails: Vec<String> = (0..6).map(|i| format!("p{i}@example.org")).collect();
    let refs: Vec<&str> = emails.iter().map(String::as_str).collect();
    let links = invite_links(&app, &owner, &team, &refs, "member").await;
    let mut tokens = Vec::new();
    for email in &emails {
        tokens.push(login(&s, email).await.0);
    }
    let mut tasks = Vec::new();
    for (token, link) in tokens.into_iter().zip(links) {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            accept(&app, &token, &link).await.status
        }));
    }
    let mut joined = 0;
    let mut full = 0;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::OK => joined += 1,
            StatusCode::CONFLICT => full += 1,
            other => panic!("{other}"),
        }
    }
    assert_eq!(
        (joined, full),
        (2, 4),
        "3 seats: owner and exactly two more"
    );
}

#[tokio::test]
async fn browser_invitation_and_ticket_through_to_live_connection() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Live <b>").await;
    let link = invite_links(app, &owner, &team, &["new@example.org"], "member")
        .await
        .remove(0);
    let page = call(app, "GET", &format!("/invite/{link}"), &[], None).await;
    assert!(page.body.contains("Live &lt;b&gt;"), "team name escaped");
    assert!(page.body.contains("new@example.org"));
    // Without Origin nothing; with Origin: the link proves the mailbox, account created, joined.
    assert_eq!(
        call(
            app,
            "POST",
            &format!("/invite/{link}"),
            &[],
            Some(form(&[]))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let joined = call(
        app,
        "POST",
        &format!("/invite/{link}"),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert_eq!(joined.status, StatusCode::OK, "{}", joined.body);
    assert!(joined.cookie.is_some());

    // A self-hosting ticket opens the live connection (same relay path as official).
    let ticket = call(
        app,
        "POST",
        "/v1/tickets",
        &[("authorization", &bearer(&owner))],
        json_body(json!({ "team": team })),
    )
    .await
    .json();
    let ticket = ticket["ticket"].as_str().unwrap().to_owned();
    let mut ws = Client::connect(s.addr).await;
    let welcome = ws.hello(&team, ticket.clone(), "owner-laptop", None).await;
    assert!(
        matches!(welcome.message, ServerMessage::Welcome(_)),
        "{welcome:?}"
    );
    // The same ticket a second time: rejected.
    let mut ws2 = Client::connect(s.addr).await;
    assert!(matches!(
        ws2.hello(&team, ticket, "owner-laptop", None).await.message,
        ServerMessage::Err(_)
    ));
    // No ticket for other teams.
    let (stranger, _) = login(&s, "stranger@example.org").await;
    assert_eq!(
        call(
            app,
            "POST",
            "/v1/tickets",
            &[("authorization", &bearer(&stranger))],
            json_body(json!({ "team": team }))
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn magic_link_cannot_be_requested_without_mail_and_reveals_nothing() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let r = call(
        app,
        "POST",
        "/auth/email",
        &[("origin", ORIGIN)],
        Some(form(&[("email", "someone@example.org")])),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("sends no mail"));
    let cross = call(
        app,
        "POST",
        "/auth/email",
        &[("origin", "https://evil.example")],
        Some(form(&[("email", "someone@example.org")])),
    )
    .await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn invitation_mail_via_log_transport() {
    let mut config = local_config();
    config.mail_transport = hangar_server::config::MailTransport::Log;
    let dir = config.data_dir.join("mail");
    let s = start(config).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Mailroom").await;
    let r = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[
            ("authorization", &bearer(&owner)),
            ("accept-language", "de-DE"),
        ],
        json_body(json!({ "emails": ["guest@example.org"], "role": "member" })),
    )
    .await;
    assert!(
        r.json()["invitations"][0].get("link").is_none(),
        "with mail delivery no link for the admin"
    );
    let mut mail = None;
    for _ in 0..50 {
        if let Some(entry) = std::fs::read_dir(&dir).ok().and_then(|mut d| d.next()) {
            mail = Some(std::fs::read_to_string(entry.unwrap().path()).unwrap());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mail = mail.expect("mail written");
    assert!(mail.contains("multipart/alternative"));
    assert!(mail.contains("text/plain") && mail.contains("text/html"));
    assert!(mail.contains("To: guest@example.org"));
}

/// Waits for the next new mail in the log folder and returns its text (quoted-printable soft
/// line breaks joined).
async fn next_mail(dir: &std::path::Path, seen: usize) -> String {
    for _ in 0..100 {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map(|d| d.filter_map(Result::ok).map(|e| e.path()).collect())
            .unwrap_or_default();
        entries.sort();
        if entries.len() > seen {
            let text = std::fs::read_to_string(&entries[entries.len() - 1]).unwrap();
            return text.replace("=\r\n", "").replace("=3D", "=");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no mail written");
}

#[tokio::test]
async fn device_code_in_magic_link_only_applies_in_requesting_browser() {
    let mut config = local_config();
    config.mail_transport = hangar_server::config::MailTransport::Log;
    let dir = config.data_dir.join("mail");
    let s = start(config).await;
    let app = &s.server.router;
    login(&s, "victim@example.org").await;
    let request = |cookie_jar: bool| {
        let app = app.clone();
        async move {
            let r = call(
                &app,
                "POST",
                "/auth/email",
                &[("origin", ORIGIN), ("accept-language", "en")],
                Some(form(&[
                    ("email", "victim@example.org"),
                    ("return_to", "/device?code=BCDF-GHJK"),
                ])),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK);
            let cookie = r.cookie.expect("browser cookie set");
            assert!(cookie.starts_with("hangar_login="));
            cookie_jar.then_some(cookie)
        }
    };
    let token_of = |mail: &str| {
        let from = mail.find("/auth/magic/").expect("link in the mail") + "/auth/magic/".len();
        mail[from..from + 43].to_owned()
    };

    // A different browser (or someone opening a mail requested by somebody else): the code is
    // dropped, the person lands on /device and would have to enter it themselves.
    request(false).await;
    let token = token_of(&next_mail(&dir, 0).await);
    let post = |token: String, cookie: Option<String>| {
        let app = app.clone();
        async move {
            let mut builder = Request::builder()
                .method("POST")
                .uri(format!("/auth/magic/{token}"))
                .header("origin", ORIGIN);
            if let Some(cookie) = cookie {
                builder = builder.header("cookie", cookie);
            }
            app.oneshot(builder.body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    };
    let foreign = post(token.clone(), None).await;
    assert_eq!(foreign.status(), StatusCode::SEE_OTHER);
    assert_eq!(foreign.headers()["location"].to_str().unwrap(), "/device");
    // Single use.
    assert_eq!(post(token, None).await.status(), StatusCode::NOT_FOUND);

    // Same browser: the return path keeps the code.
    let cookie = request(true).await.unwrap();
    let token = token_of(&next_mail(&dir, 1).await);
    let same = post(token, Some(cookie)).await;
    assert_eq!(same.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        same.headers()["location"].to_str().unwrap(),
        "/device?code=BCDF-GHJK"
    );

    // Foreign browser with a fresh link: only /device.
    request(false).await;
    let token = token_of(&next_mail(&dir, 2).await);
    let other = post(token, Some("hangar_login=foreign".into())).await;
    assert_eq!(other.headers()["location"].to_str().unwrap(), "/device");
}

async fn ticket_for(app: &Router, token: &str, team: &str) -> String {
    let r = call(
        app,
        "POST",
        "/v1/tickets",
        &[("authorization", &bearer(token))],
        json_body(json!({ "team": team })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["ticket"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn role_change_and_removal_take_effect_in_relay_immediately() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Instant").await;
    let links = invite_links(app, &owner, &team, &["admin@example.org"], "admin").await;
    let (admin, _) = login(&s, "admin@example.org").await;
    assert_eq!(accept(app, &admin, &links[0]).await.status, StatusCode::OK);
    let links = invite_links(app, &owner, &team, &["new@example.org"], "member").await;
    let (member, _) = login(&s, "new@example.org").await;
    assert_eq!(accept(app, &member, &links[0]).await.status, StatusCode::OK);
    let id_of = |token: String| {
        let app = app.clone();
        async move {
            call(
                &app,
                "GET",
                "/v1/me",
                &[("authorization", &bearer(&token))],
                None,
            )
            .await
            .json()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let admin_id = id_of(admin.clone()).await;
    let member_id = id_of(member.clone()).await;

    // Demotion: applied silently on the open connection, no disconnect; the next admin
    // intent (key.rotate) is rejected.
    let mut ws = Client::connect(s.addr).await;
    let welcome = ws
        .hello(
            &team,
            ticket_for(app, &admin, &team).await,
            "admin-pc",
            None,
        )
        .await;
    assert!(matches!(welcome.message, ServerMessage::Welcome(_)));
    let r = call(
        app,
        "PATCH",
        &format!("/v1/teams/{team}/members/{admin_id}"),
        &[("authorization", &bearer(&owner))],
        json_body(json!({ "role": "member" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    ws.until(|f| matches!(f.message, ServerMessage::MemberRoleChanged(_)))
        .await;
    let rotate = ClientMessage::KeyRotate(KeyRotate {
        log: dummy_log(),
        epoch: Epoch(1),
        wrapped: vec![WrappedKey {
            holder: holder(&admin_id, "admin-pc"),
            data: cipher("YQ"),
        }],
    });
    let refused = ws.request(&team, rotate).await;
    assert!(
        matches!(&refused.message, ServerMessage::Err(e) if e.code == ErrorCode::Forbidden),
        "{refused:?}"
    );
    ws.send_raw(&format!(
        r#"{{"v":1,"id":"still-there","team":"{team}","type":"ping"}}"#
    ))
    .await;
    assert!(matches!(
        ws.answer("still-there").await.message,
        ServerMessage::Ack(_)
    ));

    // Removal before the member ever connected: a ticket issued earlier no longer helps.
    let early = ticket_for(app, &member, &team).await;
    let r = call(
        app,
        "DELETE",
        &format!("/v1/teams/{team}/members/{member_id}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let mut late = Client::connect(s.addr).await;
    assert!(matches!(
        late.hello(&team, early, "new-pc", None).await.message,
        ServerMessage::Err(_)
    ));
}

#[tokio::test]
async fn invitations_count_per_address_for_rate_limit() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    let team = create_team(app, &owner, "Many").await;
    let batch = |n: usize| {
        (0..20)
            .map(|i| format!("guest{n}-{i}@example.org"))
            .collect::<Vec<_>>()
    };
    let send = |emails: Vec<String>| {
        let (app, owner, team) = (app.clone(), owner.clone(), team.clone());
        async move {
            call(
                &app,
                "POST",
                &format!("/v1/teams/{team}/invitations"),
                &[("authorization", &bearer(&owner))],
                json_body(json!({ "emails": emails, "role": "member" })),
            )
            .await
            .status
        }
    };
    assert_eq!(send(batch(1)).await, StatusCode::OK);
    assert_eq!(send(batch(2)).await, StatusCode::OK);
    // 40 addresses used; 20 more exceed the 50 per hour.
    assert_eq!(send(batch(3)).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn host_commands_create_team_invite_and_teams() {
    use hangar_server::identity::teams::{
        cli_create_team, cli_install_license, cli_invite, cli_teams, LICENSE_REQUIRED_HINT,
    };
    let s = start(local_config()).await;
    let app = &s.server.router;
    let db = &s.server.state.relay.db;
    let config = &s.server.state.config;
    let public = &config.public_url;

    assert!(cli_teams(db).await.unwrap().is_empty());
    // Owner without an account: the account is created with the team.
    let team = cli_create_team(db, "de", " Chef@Example.org ", "Engineering")
        .await
        .unwrap();
    assert!(team.starts_with("t_"));
    assert!(cli_create_team(db, "de", "not-an-address", "X")
        .await
        .is_err());
    assert!(cli_create_team(db, "de", "chef@example.org", "  ")
        .await
        .is_err());
    assert!(
        cli_create_team(db, "de", "chef@example.org", &"x".repeat(81))
            .await
            .is_err()
    );

    // Role owner and nonsense rejected, unknown team with a hint.
    for role in ["owner", "root", ""] {
        assert!(
            cli_invite(db, config, &team, "new@example.org", role)
                .await
                .is_err(),
            "{role}"
        );
    }
    let unknown = cli_invite(db, config, "DoesNotExist", "new@example.org", "member")
        .await
        .unwrap_err();
    assert!(unknown.contains("teams"), "{unknown}");

    // Without a license the owner is alone: no invitation link, a hint at the license instead.
    let refused = cli_invite(db, config, &team, "new@example.org", "member")
        .await
        .unwrap_err();
    assert_eq!(refused, LICENSE_REQUIRED_HINT);
    assert_eq!(cli_teams(db).await.unwrap()[0].open_invitations, 0);
    let doc = license(3, "chef@example.org", now_s() + 86_400, &license_key());
    cli_install_license(db, config, &doc).await.unwrap();

    // Team by name; a second call renews the invitation, the old link is no longer valid.
    let first = cli_invite(db, config, "Engineering", "new@example.org", "member")
        .await
        .unwrap();
    let link = cli_invite(db, config, &team, "New@example.org", "admin")
        .await
        .unwrap();
    assert!(link.starts_with(&format!("{public}/invite/")), "{link}");
    let old_path = first.trim_start_matches(public.as_str()).to_owned();
    assert_eq!(
        call(app, "GET", &old_path, &[], None).await.status,
        StatusCode::NOT_FOUND
    );
    let lines = cli_teams(db).await.unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].owner, "chef@example.org");
    assert_eq!((lines[0].members, lines[0].open_invitations), (1, 1));

    // The link signs the person in and lets them join, like an invitation from the API.
    let path = link.trim_start_matches(public.as_str()).to_owned();
    let page = call(app, "GET", &path, &[], None).await;
    assert!(page.body.contains("Engineering") && page.body.contains("new@example.org"));
    let joined = call(app, "POST", &path, &[("origin", ORIGIN)], Some(form(&[]))).await;
    assert_eq!(joined.status, StatusCode::OK, "{}", joined.body);
    assert!(joined.cookie.is_some(), "browser session for /device");
    let lines = cli_teams(db).await.unwrap();
    assert_eq!((lines[0].members, lines[0].open_invitations), (2, 0));
    let again = cli_invite(db, config, &team, "new@example.org", "member")
        .await
        .unwrap_err();
    assert!(again.contains("is already a member"), "{again}");

    // The invited person sees the team as admin in the app's account API.
    let (token, _) = login(&s, "new@example.org").await;
    let me = call(
        app,
        "GET",
        "/v1/me",
        &[("authorization", &bearer(&token))],
        None,
    )
    .await
    .json();
    assert_eq!(me["teams"][0]["id"], team.as_str(), "{me}");
    assert_eq!(me["teams"][0]["role"], "admin", "{me}");

    // Two teams with the same name: the name no longer suffices, the ID does.
    let second = cli_create_team(db, "de", "chef@example.org", "Engineering")
        .await
        .unwrap();
    let ambiguous = cli_invite(db, config, "Engineering", "b@example.org", "member")
        .await
        .unwrap_err();
    assert!(
        ambiguous.contains(&team) && ambiguous.contains(&second),
        "{ambiguous}"
    );
    assert!(cli_invite(db, config, &second, "b@example.org", "member")
        .await
        .is_ok());
}

#[tokio::test]
async fn host_command_license_stores_for_the_named_account() {
    use hangar_server::identity::teams::cli_install_license;
    let s = start(local_config()).await;
    let app = &s.server.router;
    let db = &s.server.state.relay.db;
    let config = &s.server.state.config;
    let valid_until = now_s() + 30 * 86_400;

    let foreign = license(
        5,
        "chef@example.org",
        valid_until,
        &SigningKey::from_bytes(&[1; 32]),
    );
    let error = cli_install_license(db, config, &foreign).await.unwrap_err();
    assert!(error.starts_with("invalid license"), "{error}");
    let expired = license(5, "chef@example.org", now_s() - 1, &license_key());
    let error = cli_install_license(db, config, &expired).await.unwrap_err();
    assert!(error.contains("expired"), "{error}");

    // No account yet: the command creates it; surrounding whitespace from the file is ignored.
    let doc = license(5, "chef@example.org", valid_until, &license_key());
    let installed = cli_install_license(db, config, &format!("\n{doc}\r\n"))
        .await
        .unwrap();
    assert_eq!(
        (installed.email.as_str(), installed.seats, installed.exp),
        ("chef@example.org", 5, valid_until)
    );
    // Running it again with the same file is harmless.
    assert!(cli_install_license(db, config, &doc).await.is_ok());

    let (token, _) = login(&s, "chef@example.org").await;
    let stored = call(
        app,
        "GET",
        "/v1/license",
        &[("authorization", &bearer(&token))],
        None,
    )
    .await;
    assert_eq!(stored.json()["effectiveSeats"], 5, "{}", stored.body);

    // The same license ID cannot move to a second account through the API.
    let (other, _) = login(&s, "other@example.org").await;
    let taken = call(
        app,
        "PUT",
        "/v1/license",
        &[("authorization", &bearer(&other))],
        json_body(
            json!({ "document": license(5, "other@example.org", valid_until, &license_key()) }),
        ),
    )
    .await;
    assert_eq!(taken.json()["error"], "license_in_use", "{}", taken.body);
}

/// Security: an invitation link must not sign in an account that already exists. Without mail
/// the inviter receives the link, so it proves nothing about the invited mailbox; otherwise any
/// account could create a team, invite someone else's address and take that account over.
#[tokio::test]
async fn invitation_link_never_signs_in_an_existing_account() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (victim, _) = login(&s, "victim@example.org").await;
    let secret = create_team(app, &victim, "Secret").await;
    let (attacker, _) = login(&s, "attacker@example.org").await;
    grant_license(app, &attacker, "attacker@example.org", 3).await;
    let bait = create_team(app, &attacker, "Bait").await;
    let link = invite_links(app, &attacker, &bait, &["victim@example.org"], "member")
        .await
        .remove(0);

    let response = call(
        app,
        "POST",
        &format!("/invite/{link}"),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert!(
        response.cookie.is_none(),
        "no browser session for the existing account: {}",
        response.body
    );
    assert_ne!(response.status, StatusCode::OK);

    // The victim was not added to the attacker's team, and still owns their own team alone.
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{secret}"),
        &[("authorization", &bearer(&victim))],
        None,
    )
    .await
    .json();
    assert_eq!(detail["seats"]["used"], 1);
}

/// A new address still joins with one click, but the session starts only after joining.
#[tokio::test]
async fn invitation_link_session_only_after_joining() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "full@example.org").await;
    grant_license(app, &owner, "full@example.org", 3).await;
    let team = create_team(app, &owner, "Full").await;
    let emails = ["a1@example.org", "a2@example.org", "a3@example.org"];
    let links = invite_links(app, &owner, &team, &emails, "member").await;
    for link in &links[..2] {
        let joined = call(
            app,
            "POST",
            &format!("/invite/{link}"),
            &[("origin", ORIGIN)],
            Some(form(&[])),
        )
        .await;
        assert_eq!(joined.status, StatusCode::OK, "{}", joined.body);
    }
    // Three seats: the third person cannot join and gets no session either.
    let full = call(
        app,
        "POST",
        &format!("/invite/{}", links[2]),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert_eq!(full.status, StatusCode::CONFLICT, "{}", full.body);
    assert!(full.cookie.is_none(), "no session without joining");
}

/// Free is the owner alone: when the license expires, members who already joined keep their seat
/// and keep working, new people are refused with `license_required` (API and browser page), and
/// a renewed license opens the team again.
#[tokio::test]
async fn expired_license_keeps_members_and_refuses_new_people() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let db = &s.server.state.relay.db;
    let (owner, _) = login(&s, "owner@example.org").await;
    let team = create_team(app, &owner, "Grandfathered").await;
    let other_team = create_team(app, &owner, "Second").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let links = invite_links(
        app,
        &owner,
        &team,
        &[
            "kept@example.org",
            "late@example.org",
            "browser@example.org",
        ],
        "member",
    )
    .await;
    let (kept, _) = login(&s, "kept@example.org").await;
    let (late, _) = login(&s, "late@example.org").await;
    assert_eq!(accept(app, &kept, &links[0]).await.status, StatusCode::OK);

    // The license expires (the stored document is replaced by an expired one).
    sqlx::query("UPDATE licenses SET document = ?")
        .bind(license(3, "owner@example.org", now_s() - 1, &license_key()))
        .execute(db)
        .await
        .unwrap();
    let stored = call(
        app,
        "GET",
        "/v1/license",
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    assert_eq!(
        (&stored["active"], &stored["effectiveSeats"]),
        (&json!(false), &json!(1))
    );

    // New people: refused, in the app API and on the browser page.
    let refused = accept(app, &late, &links[1]).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.json()["error"], "license_required");
    let page = call(
        app,
        "POST",
        &format!("/invite/{}", links[2]),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert_eq!(page.status, StatusCode::CONFLICT, "{}", page.body);
    assert!(page.body.contains("license"), "{}", page.body);
    assert!(page.cookie.is_none());
    assert_eq!(
        invite_statuses(app, &owner, &team, &["new@example.org"]).await,
        vec![json!("license_required")]
    );

    // The member who already joined stays, is counted beyond the limit and keeps working.
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    assert_eq!(
        detail["seats"],
        json!({ "limit": 1, "used": 2, "plan": "free" })
    );
    let mut ws = Client::connect(s.addr).await;
    let welcome = ws
        .hello(&team, ticket_for(app, &kept, &team).await, "kept-pc", None)
        .await;
    assert!(
        matches!(welcome.message, ServerMessage::Welcome(_)),
        "{welcome:?}"
    );
    // Holding a seat already, they can still join another of the owner's teams. The host command
    // follows the same rule: a link for a seat holder, the license hint for a new person.
    use hangar_server::identity::teams::{cli_invite, LICENSE_REQUIRED_HINT};
    let config = &s.server.state.config;
    assert!(
        cli_invite(db, config, &other_team, "kept@example.org", "member")
            .await
            .is_ok()
    );
    assert_eq!(
        cli_invite(db, config, &other_team, "late@example.org", "member").await,
        Err(LICENSE_REQUIRED_HINT.to_owned())
    );
    let again = invite_links(app, &owner, &other_team, &["kept@example.org"], "member").await;
    assert_eq!(accept(app, &kept, &again[0]).await.status, StatusCode::OK);

    // A renewed license opens the team again.
    grant_license(app, &owner, "owner@example.org", 3).await;
    let fresh = invite_links(app, &owner, &team, &["late@example.org"], "member").await;
    assert_eq!(accept(app, &late, &fresh[0]).await.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------------------------
// Hardening: unproven accounts, withdrawn invitations, logout CSRF, lookup limit, link warning,
// invisible characters.

/// Whether the browser session behind `cookie` is signed in as `email`, read from `/device`.
async fn signed_in_as(app: &Router, cookie: &str, email: &str) -> bool {
    let page = call(
        app,
        "GET",
        "/device",
        &[("cookie", cookie), ("accept-language", "en")],
        None,
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body.contains(&format!("Signed in as {email}"))
}

/// Redeems an operator link (`login-link`) and returns the new session cookie.
async fn redeem_operator_link(s: &TestServer, email: &str) -> String {
    let link = hangar_server::identity::auth::admin_login_link(
        &s.server.state.relay.db,
        &s.server.state.config,
        email,
    )
    .await
    .unwrap();
    let r = call(
        &s.server.router,
        "POST",
        link.trim_start_matches(ORIGIN),
        &[("origin", ORIGIN)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    r.cookie.expect("session cookie")
}

/// Approves a fresh device code in the browser session `cookie` and returns the app's access
/// token.
async fn app_token_through_browser(app: &Router, cookie: &str) -> String {
    let device = call(
        app,
        "POST",
        "/oauth/device_authorization",
        &[],
        Some(form(&[("client_id", "hangar"), ("device_name", "Laptop")])),
    )
    .await
    .json();
    let device_code = device["device_code"].as_str().unwrap().to_owned();
    let user_code = device["user_code"].as_str().unwrap().to_owned();
    let page = call(
        app,
        "GET",
        &format!("/device?code={user_code}"),
        &[("cookie", cookie)],
        None,
    )
    .await;
    let csrf = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
    let approved = call(
        app,
        "POST",
        "/device",
        &[("cookie", cookie), ("origin", ORIGIN)],
        Some(form(&[
            ("csrf", &csrf),
            ("user_code", &user_code),
            ("decision", "approve"),
        ])),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let tokens = call(
        app,
        "POST",
        "/oauth/token",
        &[],
        Some(form(&[
            ("client_id", "hangar"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device_code),
        ])),
    )
    .await
    .json();
    tokens["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

/// Security: without mail the inviter receives the invitation link, so an account created
/// through it is unproven. The first proven sign-in (here the operator's `login-link`) ends
/// every session started before it, browser and app; later sign-ins end nothing.
#[tokio::test]
async fn first_proven_sign_in_ends_sessions_of_an_account_from_an_invitation_link() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Proof").await;
    let link = invite_links(app, &owner, &team, &["fresh@example.org"], "member")
        .await
        .remove(0);

    // The inviter opens the link without a cookie of their own and gets a session.
    let joined = call(
        app,
        "POST",
        &format!("/invite/{link}"),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert_eq!(joined.status, StatusCode::OK, "{}", joined.body);
    let invite_cookie = joined.cookie.expect("session after joining");
    assert!(signed_in_as(app, &invite_cookie, "fresh@example.org").await);
    // Through that session an app is connected as well.
    let invite_app = app_token_through_browser(app, &invite_cookie).await;
    let me = |token: String| {
        let app = app.clone();
        async move {
            call(
                &app,
                "GET",
                "/v1/me",
                &[("authorization", &bearer(&token))],
                None,
            )
            .await
            .status
        }
    };
    assert_eq!(me(invite_app.clone()).await, StatusCode::OK);

    // The real person signs in with a proof: everything started before ends.
    let proven = redeem_operator_link(&s, "fresh@example.org").await;
    assert!(
        !signed_in_as(app, &invite_cookie, "fresh@example.org").await,
        "the session from the invitation link must end"
    );
    assert_eq!(
        me(invite_app).await,
        StatusCode::UNAUTHORIZED,
        "the app connected through the invitation session must lose its token"
    );
    assert!(signed_in_as(app, &proven, "fresh@example.org").await);

    // The mark is gone: a further sign-in ends nothing.
    let later = redeem_operator_link(&s, "fresh@example.org").await;
    assert!(
        signed_in_as(app, &proven, "fresh@example.org").await,
        "a second proven sign-in must not end the first one"
    );
    assert!(signed_in_as(app, &later, "fresh@example.org").await);
    // Membership from the invitation stays.
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    assert_eq!(detail["seats"]["used"], 2, "{detail}");
}

/// An account that signed in normally (not through an invitation link) keeps its sessions
/// when it signs in again: only unproven accounts are cleared.
#[tokio::test]
async fn proven_accounts_keep_their_sessions_on_the_next_sign_in() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let first = redeem_operator_link(&s, "steady@example.org").await;
    let second = redeem_operator_link(&s, "steady@example.org").await;
    assert!(signed_in_as(app, &first, "steady@example.org").await);
    assert!(signed_in_as(app, &second, "steady@example.org").await);
}

/// The id of the account behind an access token.
async fn user_id(app: &Router, token: &str) -> String {
    call(
        app,
        "GET",
        "/v1/me",
        &[("authorization", &bearer(token))],
        None,
    )
    .await
    .json()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Owner and admin of a team, with one open invitation sent by each.
struct InviterSetup {
    owner: String,
    team: String,
    admin_id: String,
    by_admin: String,
    by_owner: String,
}

async fn inviter_setup(s: &TestServer) -> InviterSetup {
    let app = &s.server.router;
    let (owner, _) = login(s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 5).await;
    let team = create_team(app, &owner, "Withdraw").await;
    let links = invite_links(app, &owner, &team, &["admin@example.org"], "admin").await;
    let (admin, _) = login(s, "admin@example.org").await;
    assert_eq!(accept(app, &admin, &links[0]).await.status, StatusCode::OK);
    let admin_id = user_id(app, &admin).await;
    let by_admin = invite_links(app, &admin, &team, &["x@example.org"], "member")
        .await
        .remove(0);
    let by_owner = invite_links(app, &owner, &team, &["y@example.org"], "member")
        .await
        .remove(0);
    InviterSetup {
        owner,
        team,
        admin_id,
        by_admin,
        by_owner,
    }
}

/// Security: the open invitations of a removed admin are withdrawn; those of others stay.
#[tokio::test]
async fn invitations_of_a_removed_admin_are_withdrawn() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let setup = inviter_setup(&s).await;
    let r = call(
        app,
        "DELETE",
        &format!("/v1/teams/{}/members/{}", setup.team, setup.admin_id),
        &[("authorization", &bearer(&setup.owner))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);

    let (x, _) = login(&s, "x@example.org").await;
    let refused = accept(app, &x, &setup.by_admin).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    // Not through the browser page either.
    let page = call(
        app,
        "GET",
        &format!("/invite/{}", setup.by_admin),
        &[],
        None,
    )
    .await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    let (y, _) = login(&s, "y@example.org").await;
    let kept = accept(app, &y, &setup.by_owner).await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.body);
}

/// The start page in self-hosting: the server runs, the address for the app in the browser's
/// language, the version; nothing in it comes from the request.
#[tokio::test]
async fn start_page_names_the_address_for_the_app() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let r = call(
        app,
        "GET",
        "/",
        &[("accept-language", "de-DE,de;q=0.9")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<html lang=\"de\""), "{}", r.body);
    assert!(r.body.contains("Hangar Team Server läuft"), "{}", r.body);
    assert!(r.body.contains(&format!("{ORIGIN}/api/v1")), "{}", r.body);
    assert!(
        r.body.contains(hangar_server::version::VERSION),
        "{}",
        r.body
    );
    assert!(r.body.contains("<svg class=\"mark\""), "the logo is inline");
    let ar = call(app, "GET", "/", &[("accept-language", "ar")], None).await;
    assert!(ar.body.contains("dir=\"rtl\""), "{}", ar.body);
    // Every language fills its version placeholder.
    for lang in hangar_server::mail::i18n::LANGS {
        let r = call(app, "GET", "/", &[("accept-language", lang)], None).await;
        assert!(!r.body.contains('{'), "{lang}: {}", r.body);
    }
}

/// Security: an admin neither renews nor revokes the owner's open invitation of another admin.
#[tokio::test]
async fn an_admin_cannot_change_an_invitation_of_their_own_rank() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 5).await;
    let team = create_team(app, &owner, "Ranks").await;
    let links = invite_links(app, &owner, &team, &["admin@example.org"], "admin").await;
    let (admin, _) = login(&s, "admin@example.org").await;
    assert_eq!(accept(app, &admin, &links[0]).await.status, StatusCode::OK);
    let by_owner = invite_links(app, &owner, &team, &["z@example.org"], "admin")
        .await
        .remove(0);

    // Inviting the same address as a member would lower the role and void the owner's link.
    let lowered = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[("authorization", &bearer(&admin))],
        json_body(json!({ "emails": ["z@example.org"], "role": "member" })),
    )
    .await;
    assert_eq!(lowered.status, StatusCode::FORBIDDEN, "{}", lowered.body);

    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    let id = detail["invitations"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/teams/{team}/invitations/{id}");
    let revoked = call(
        app,
        "DELETE",
        &path,
        &[("authorization", &bearer(&admin))],
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::FORBIDDEN, "{}", revoked.body);

    // The owner's link still works and still makes an admin.
    let (z, _) = login(&s, "z@example.org").await;
    assert_eq!(accept(app, &z, &by_owner).await.status, StatusCode::OK);
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    let z_role = detail["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == "z@example.org")
        .map(|m| m["role"].clone());
    assert_eq!(z_role, Some(json!("admin")), "{detail}");

    // An invitation below the admin's rank stays theirs to revoke, the owner's included.
    invite_links(app, &owner, &team, &["m@example.org"], "member").await;
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    let id = detail["invitations"][0]["id"].as_str().unwrap().to_owned();
    let revoked = call(
        app,
        "DELETE",
        &format!("/v1/teams/{team}/invitations/{id}"),
        &[("authorization", &bearer(&admin))],
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
}

/// Security: a demoted admin's open invitations are withdrawn as well.
#[tokio::test]
async fn invitations_of_a_demoted_admin_are_withdrawn() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let setup = inviter_setup(&s).await;
    let r = call(
        app,
        "PATCH",
        &format!("/v1/teams/{}/members/{}", setup.team, setup.admin_id),
        &[("authorization", &bearer(&setup.owner))],
        json_body(json!({ "role": "member" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);

    // The browser path for a new address fails as well (no account, no session).
    let joined = call(
        app,
        "POST",
        &format!("/invite/{}", setup.by_admin),
        &[("origin", ORIGIN)],
        Some(form(&[])),
    )
    .await;
    assert_ne!(joined.status, StatusCode::OK, "{}", joined.body);
    assert!(joined.cookie.is_none());
    let (x, _) = login(&s, "x@example.org").await;
    assert_eq!(
        accept(app, &x, &setup.by_admin).await.status,
        StatusCode::NOT_FOUND
    );
    // The owner's view lists only the owner's own invitation.
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{}", setup.team),
        &[("authorization", &bearer(&setup.owner))],
        None,
    )
    .await
    .json();
    let open: Vec<&str> = detail["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["email"].as_str().unwrap())
        .collect();
    assert_eq!(open, vec!["y@example.org"], "{detail}");
    let (y, _) = login(&s, "y@example.org").await;
    assert_eq!(
        accept(app, &y, &setup.by_owner).await.status,
        StatusCode::OK
    );
}

/// A role change that keeps someone admin withdraws nothing.
#[tokio::test]
async fn invitations_of_an_admin_who_stays_admin_remain_valid() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let setup = inviter_setup(&s).await;
    let r = call(
        app,
        "PATCH",
        &format!("/v1/teams/{}/members/{}", setup.team, setup.admin_id),
        &[("authorization", &bearer(&setup.owner))],
        json_body(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let (x, _) = login(&s, "x@example.org").await;
    assert_eq!(
        accept(app, &x, &setup.by_admin).await.status,
        StatusCode::OK
    );
}

/// Security: a foreign site cannot sign anyone out, not even by dropping the cookie.
#[tokio::test]
async fn logout_from_a_foreign_origin_changes_nothing() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let cookie = redeem_operator_link(&s, "user@example.org").await;
    for headers in [
        vec![
            ("cookie", cookie.as_str()),
            ("origin", "https://evil.example"),
        ],
        vec![("cookie", cookie.as_str())],
    ] {
        let r = call(app, "POST", "/auth/logout", &headers, None).await;
        assert_eq!(r.cookie, None, "no Set-Cookie for {headers:?}");
        assert!(signed_in_as(app, &cookie, "user@example.org").await);
    }
    // From the own origin the logout works.
    let r = call(
        app,
        "POST",
        "/auth/logout",
        &[("cookie", &cookie), ("origin", ORIGIN)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let cleared = r.cookie.expect("cookie cleared");
    assert!(cleared.ends_with('='), "{cleared}");
    assert!(!signed_in_as(app, &cookie, "user@example.org").await);
}

/// Security: looking up device codes is limited per account (30 per 15 minutes).
#[tokio::test]
async fn device_code_lookup_is_limited_per_account() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let cookie = redeem_operator_link(&s, "scanner@example.org").await;
    let other = redeem_operator_link(&s, "other@example.org").await;
    let lookup = |cookie: String| {
        let app = app.clone();
        async move {
            call(
                &app,
                "GET",
                "/device?code=BCDF-BCDF",
                &[("cookie", &cookie)],
                None,
            )
            .await
        }
    };
    for n in 0..30 {
        assert_eq!(
            lookup(cookie.clone()).await.status,
            StatusCode::NOT_FOUND,
            "lookup {n}"
        );
    }
    let limited = lookup(cookie.clone()).await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.body
    );
    assert!(!limited.body.contains("csrf"), "no approval form");
    // The page without a code still works, and other accounts are not affected.
    let plain = call(app, "GET", "/device", &[("cookie", &cookie)], None).await;
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(lookup(other).await.status, StatusCode::NOT_FOUND);
}

/// Security: a mailed sign-in link opened in a browser that did not request it carries a
/// plain warning; in the requesting browser and for operator links it does not.
#[tokio::test]
async fn magic_link_page_warns_in_a_foreign_browser() {
    const WARNING: &str = "Careful: this link was not requested in this browser";
    let mut config = local_config();
    config.mail_transport = hangar_server::config::MailTransport::Log;
    let dir = config.data_dir.join("mail");
    let s = start(config).await;
    let app = &s.server.router;
    login(&s, "victim@example.org").await;
    let r = call(
        app,
        "POST",
        "/auth/email",
        &[("origin", ORIGIN), ("accept-language", "en")],
        Some(form(&[("email", "victim@example.org")])),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let login_cookie = r.cookie.expect("browser cookie");
    // The mail is written after the answer: `next_mail` waits for it.
    let mail = next_mail(&dir, 0).await;
    let from = mail.find("/auth/magic/").expect("link in the mail");
    let path = mail[from..from + "/auth/magic/".len() + 43].to_owned();

    let foreign = call(app, "GET", &path, &[("accept-language", "en")], None).await;
    assert_eq!(foreign.status, StatusCode::OK);
    assert!(foreign.body.contains(WARNING), "{}", foreign.body);
    let wrong = call(
        app,
        "GET",
        &path,
        &[
            ("accept-language", "en"),
            ("cookie", "hangar_login=someone-else"),
        ],
        None,
    )
    .await;
    assert!(wrong.body.contains(WARNING), "{}", wrong.body);
    let own = call(
        app,
        "GET",
        &path,
        &[("accept-language", "en"), ("cookie", &login_cookie)],
        None,
    )
    .await;
    assert_eq!(own.status, StatusCode::OK);
    assert!(own.body.contains("victim@example.org"));
    assert!(!own.body.contains(WARNING), "{}", own.body);

    // Operator links are not bound to a browser and carry no warning.
    let link = hangar_server::identity::auth::admin_login_link(
        &s.server.state.relay.db,
        &s.server.state.config,
        "victim@example.org",
    )
    .await
    .unwrap();
    let operator = call(
        app,
        "GET",
        link.trim_start_matches(ORIGIN),
        &[("accept-language", "en")],
        None,
    )
    .await;
    assert_eq!(operator.status, StatusCode::OK);
    assert!(!operator.body.contains(WARNING), "{}", operator.body);
}

/// Security: invisible formatting characters (bidi overrides, zero-width) are dropped from team
/// names; an address containing one is refused.
#[tokio::test]
async fn invisible_characters_are_removed_from_names_and_refused_in_addresses() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let db = &s.server.state.relay.db;
    let config = &s.server.state.config;
    let (owner, _) = login(&s, "owner@example.org").await;
    let name_of = |team: String| {
        let (app, owner) = (app.clone(), owner.clone());
        async move {
            call(
                &app,
                "GET",
                &format!("/v1/teams/{team}"),
                &[("authorization", &bearer(&owner))],
                None,
            )
            .await
            .json()["name"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let bidi = create_team(app, &owner, "Invoice\u{202E}fdp.exe").await;
    assert_eq!(name_of(bidi).await, "Invoicefdp.exe");
    let zero = create_team(app, &owner, "\u{200B} Zero\u{200B}Width \u{FEFF}").await;
    assert_eq!(name_of(zero).await, "ZeroWidth", "trimmed after removal");
    let visible = create_team(app, &owner, "Größe 日本").await;
    assert_eq!(
        name_of(visible).await,
        "Größe 日本",
        "visible text untouched"
    );
    // A name of invisible characters only is empty.
    let r = call(
        app,
        "POST",
        "/v1/teams",
        &[("authorization", &bearer(&owner))],
        json_body(json!({ "name": "\u{200B}\u{202E}" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // The host command follows the same rule.
    let cli = hangar_server::identity::teams::cli_create_team(
        db,
        "en",
        "owner@example.org",
        "Host\u{202E}Name",
    )
    .await
    .unwrap();
    assert_eq!(name_of(cli).await, "HostName");

    // Addresses with an invisible character: refused, not silently cleaned.
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Addresses").await;
    let r = call(
        app,
        "POST",
        &format!("/v1/teams/{team}/invitations"),
        &[("authorization", &bearer(&owner))],
        json_body(json!({ "emails": ["vic\u{200B}tim@example.org"], "role": "member" })),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        hangar_server::identity::auth::admin_login_link(db, config, "a\u{200B}@example.org")
            .await
            .is_err()
    );
    assert!(hangar_server::identity::teams::cli_invite(
        db,
        config,
        &team,
        "b\u{202E}@example.org",
        "member"
    )
    .await
    .is_err());
}

/// Security: after a downgrade the website issues a newer document of the same license with
/// fewer seats. The older one is still within its validity, but it must not come back.
#[tokio::test]
async fn an_older_document_of_the_same_license_is_refused() {
    use hangar_server::identity::teams::cli_install_license;
    let s = start(local_config()).await;
    let app = &s.server.router;
    let db = &s.server.state.relay.db;
    let config = &s.server.state.config;
    let document = |seats: u32, iat: i64| {
        let claims = LicenseClaims {
            v: 1,
            kid: "web-1".into(),
            lid: "lic_downgraded".into(),
            sub: "42".into(),
            email: "chef@example.org".into(),
            plan: "team".into(),
            seats,
            features: vec![],
            iat,
            exp: now_s() + 30 * 86_400,
        };
        signed::sign(
            &serde_json::to_vec(&claims).unwrap(),
            LICENSE_CONTEXT,
            &license_key(),
        )
    };
    let old = document(50, now_s() - 600);
    let new = document(5, now_s() - 60);
    let (token, _) = login(&s, "chef@example.org").await;
    let put = |doc: String| {
        let token = token.clone();
        async move {
            call(
                app,
                "PUT",
                "/v1/license",
                &[("authorization", &bearer(&token))],
                json_body(json!({ "document": doc })),
            )
            .await
        }
    };
    assert_eq!(put(old.clone()).await.status, StatusCode::OK);
    assert_eq!(put(new.clone()).await.status, StatusCode::OK);
    let back = put(old.clone()).await;
    assert_eq!(back.status, StatusCode::CONFLICT, "{}", back.body);
    assert_eq!(back.json()["error"], "license_outdated", "{}", back.body);
    // The same newest document again is fine, and the host command refuses the old one too.
    assert_eq!(put(new.clone()).await.status, StatusCode::OK);
    let error = cli_install_license(db, config, &old).await.unwrap_err();
    assert!(error.contains("newer document"), "{error}");
    let stored = call(
        app,
        "GET",
        "/v1/license",
        &[("authorization", &bearer(&token))],
        None,
    )
    .await;
    assert_eq!(stored.json()["effectiveSeats"], 5, "{}", stored.body);
}

/// Security: in closed sign-up the limit per address only counts addresses that may sign in.
/// Requests for unknown addresses leave nothing in that table, so they cannot fill it and
/// silence the sign-in mails of real accounts.
#[tokio::test]
async fn magic_email_limit_counts_no_unknown_addresses() {
    let mut config = local_config();
    config.mail_transport = hangar_server::config::MailTransport::Log;
    config.signup = hangar_server::config::Signup::Invite;
    let dir = config.data_dir.join("mail");
    let s = start(config).await;
    let app = &s.server.router;
    login(&s, "member@example.org").await;
    let identity = s.server.state.identity.clone().expect("self-hosting");
    let request = |email: String| async move {
        call(
            app,
            "POST",
            "/auth/email",
            &[("origin", ORIGIN), ("accept-language", "en")],
            Some(form(&[("email", &email)])),
        )
        .await
        .status
    };
    for n in 0..10 {
        let status = request(format!("stranger{n}@example.org")).await;
        assert_eq!(status, StatusCode::OK, "the answer reveals nothing");
    }
    assert_eq!(
        identity.limiter.keys("magic-email"),
        0,
        "unknown addresses are counted per address"
    );

    // A known address is counted and gets its mail.
    assert_eq!(
        request("member@example.org".to_owned()).await,
        StatusCode::OK
    );
    assert_eq!(identity.limiter.keys("magic-email"), 1);
    let mail = next_mail(&dir, 0).await;
    assert!(mail.contains("/auth/magic/"), "sign-in mail for the member");
    let mails = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(mails, 1, "no mail for the unknown addresses");
}

// ---------------------------------------------------------------------------------------------
// Browser page `/account`: data export, deletion of teams and of the account

/// Posts a form of the account page with the session's CSRF token.
async fn account_post(app: &Router, cookie: &str, path: &str, fields: &[(&str, &str)]) -> Resp {
    let page = call(app, "GET", "/account/devices", &[("cookie", cookie)], None).await;
    let csrf = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
    let mut all = vec![("csrf", csrf.as_str())];
    all.extend_from_slice(fields);
    call(
        app,
        "POST",
        path,
        &[
            ("cookie", cookie),
            ("origin", ORIGIN),
            ("accept-language", "en"),
        ],
        Some(form(&all)),
    )
    .await
}

async fn count(s: &TestServer, sql: &'static str, value: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(value)
        .fetch_one(&s.server.state.relay.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn account_export_holds_the_own_data_and_no_secrets() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let anonymous = call(app, "GET", "/account/export", &[], None).await;
    assert!(!anonymous.body.contains("exportedAt"), "{}", anonymous.body);
    assert!(!anonymous.body.contains("csrf"));

    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "Exported").await;
    let links = invite_links(app, &owner, &team, &["anna@example.org"], "member").await;
    let (anna, _) = login(&s, "anna@example.org").await;
    assert_eq!(accept(app, &anna, &links[0]).await.status, StatusCode::OK);
    invite_links(app, &owner, &team, &["third@example.org"], "member").await;
    let mut ws = Client::connect(s.addr).await;
    let welcome = ws
        .hello(&team, ticket_for(app, &anna, &team).await, "anna-pc", None)
        .await;
    assert!(matches!(welcome.message, ServerMessage::Welcome(_)));

    let cookie = redeem_operator_link(&s, "anna@example.org").await;
    let r = call(app, "GET", "/account/export", &[("cookie", &cookie)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let data = r.json();
    assert_eq!(data["account"]["email"], "anna@example.org");
    assert_eq!(data["teams"][0]["name"], "Exported");
    assert_eq!(data["teams"][0]["role"], "member");
    assert_eq!(data["invitationsReceived"][0]["email"], "anna@example.org");
    assert_eq!(data["invitationsSent"], json!([]));
    assert_eq!(data["license"], Value::Null);
    assert_eq!(data["relay"]["devices"][0]["device"], "anna-pc");
    assert_eq!(data["relay"]["teams"][0]["team"], team.as_str());
    let seen = data["relay"]["devices"][0]["lastSeenAt"].as_i64().unwrap();
    assert!((seen - now_s()).abs() < 60, "Unix seconds: {seen}");
    assert!(data["sessions"].as_array().unwrap().len() >= 2);
    for foreign in ["owner@example.org", "third@example.org"] {
        assert!(!r.body.contains(foreign), "{foreign} in {}", r.body);
    }
    let secret = cookie.split_once('=').unwrap().1;
    assert!(!r.body.contains(secret) && !r.body.contains("hash"));

    let cookie = redeem_operator_link(&s, "owner@example.org").await;
    let data = call(app, "GET", "/account/export", &[("cookie", &cookie)], None)
        .await
        .json();
    assert_eq!(data["invitationsSent"].as_array().unwrap().len(), 2);
    assert!(data["license"]["document"].is_string());
}

#[tokio::test]
async fn deleting_an_account_removes_its_data_and_closes_its_connections() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 4).await;
    let team = create_team(app, &owner, "Shared").await;
    let links = invite_links(app, &owner, &team, &["anna@example.org"], "admin").await;
    let (anna, _) = login(&s, "anna@example.org").await;
    assert_eq!(accept(app, &anna, &links[0]).await.status, StatusCode::OK);
    let id = user_id(app, &anna).await;
    let own = create_team(app, &anna, "Alone").await;
    let sent = invite_links(app, &anna, &team, &["friend@example.org"], "member").await;

    let mut ws = Client::connect(s.addr).await;
    let welcome = ws
        .hello(&team, ticket_for(app, &anna, &team).await, "anna-pc", None)
        .await;
    assert!(matches!(welcome.message, ServerMessage::Welcome(_)));
    let mut ws_own = Client::connect(s.addr).await;
    let welcome = ws_own
        .hello(&own, ticket_for(app, &anna, &own).await, "anna-pc", None)
        .await;
    assert!(matches!(welcome.message, ServerMessage::Welcome(_)));
    let hoarded = ticket_for(app, &anna, &team).await;

    let cookie = redeem_operator_link(&s, "anna@example.org").await;
    // A foreign origin, a wrong token and a wrong confirmation change nothing.
    for (origin, csrf) in [("https://evil.example", None), (ORIGIN, Some("wrong"))] {
        let page = call(app, "GET", "/account", &[("cookie", &cookie)], None).await;
        let real = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
        let r = call(
            app,
            "POST",
            "/account/delete",
            &[("cookie", &cookie), ("origin", origin)],
            Some(form(&[
                ("csrf", csrf.unwrap_or(&real)),
                ("confirm", "anna@example.org"),
            ])),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let r = account_post(app, &cookie, "/account/delete", &[("confirm", "yes")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(user_id(app, &anna).await, id);

    let r = account_post(
        app,
        &cookie,
        "/account/delete",
        &[("confirm", " Anna@example.org ")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Your account was deleted."), "{}", r.body);
    assert!(r.cookie.unwrap().ends_with('='), "cookie dropped");

    assert_eq!(ws.close_code().await, Some(4403));
    assert!(ws_own.close_code().await.is_some());
    let me = call(
        app,
        "GET",
        "/v1/me",
        &[("authorization", &bearer(&anna))],
        None,
    )
    .await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert!(matches!(
        Client::connect(s.addr)
            .await
            .hello(&team, hoarded, "anna-pc", None)
            .await
            .message,
        ServerMessage::Err(_)
    ));
    for (sql, value) in [
        ("SELECT COUNT(*) FROM users WHERE id = ?", id.as_str()),
        ("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?", &id),
        ("SELECT COUNT(*) FROM team_members WHERE user_id = ?", &id),
        ("SELECT COUNT(*) FROM relay_devices WHERE member = ?", &id),
        ("SELECT COUNT(*) FROM teams WHERE id = ?", &own),
        ("SELECT COUNT(*) FROM relay_teams WHERE id = ?", &own),
        (
            "SELECT COUNT(*) FROM invitations WHERE email = ?",
            "anna@example.org",
        ),
        (
            "SELECT COUNT(*) FROM magic_links WHERE email = ?",
            "anna@example.org",
        ),
    ] {
        assert_eq!(count(&s, sql, value).await, 0, "{sql}");
    }
    // The invitation it had sent is withdrawn; the team and its owner stay.
    let (friend, _) = login(&s, "friend@example.org").await;
    assert_eq!(
        accept(app, &friend, &sent[0]).await.status,
        StatusCode::NOT_FOUND
    );
    let detail = call(
        app,
        "GET",
        &format!("/v1/teams/{team}"),
        &[("authorization", &bearer(&owner))],
        None,
    )
    .await
    .json();
    assert_eq!(detail["members"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn an_owner_deletes_a_shared_team_before_the_account() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 3).await;
    let team = create_team(app, &owner, "R&D <x>").await;
    let links = invite_links(app, &owner, &team, &["anna@example.org"], "admin").await;
    let (anna, _) = login(&s, "anna@example.org").await;
    assert_eq!(accept(app, &anna, &links[0]).await.status, StatusCode::OK);
    let cookie = redeem_operator_link(&s, "owner@example.org").await;

    let page = call(
        app,
        "GET",
        "/account",
        &[("cookie", &cookie), ("accept-language", "en")],
        None,
    )
    .await;
    assert!(page.body.contains("You own a team with other members."));
    assert!(!page.body.contains(r#"action="/account/delete""#));
    assert!(page.body.contains("R&amp;D &lt;x&gt;") && !page.body.contains("<x>"));

    // Also refused without the page.
    let confirm = ("confirm", "owner@example.org");
    let r = account_post(app, &cookie, "/account/delete", &[confirm]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    user_id(app, &owner).await;

    // An admin is not the owner; a wrong name deletes nothing.
    let anna_cookie = redeem_operator_link(&s, "anna@example.org").await;
    let name = ("confirm", "R&D <x>");
    let path = "/account/teams/delete";
    let r = account_post(app, &anna_cookie, path, &[("team", &team), name]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = account_post(app, &cookie, path, &[("team", &team), ("confirm", "R")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        count(&s, "SELECT COUNT(*) FROM teams WHERE id = ?", &team).await,
        1
    );

    let r = account_post(app, &cookie, path, &[("team", &team), name]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = account_post(app, &cookie, "/account/delete", &[confirm]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        count(
            &s,
            "SELECT COUNT(*) FROM users WHERE email = ?",
            "owner@example.org"
        )
        .await,
        0
    );
    user_id(app, &anna).await;
}

/// The client goes away after the deletion was committed and before the relay has applied it:
/// the rest still happens.
#[tokio::test]
async fn an_account_deletion_is_completed_when_the_client_disconnects() {
    use tokio::io::AsyncWriteExt;
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (owner, _) = login(&s, "owner@example.org").await;
    grant_license(app, &owner, "owner@example.org", 4).await;
    let team = create_team(app, &owner, "Shared").await;
    let links = invite_links(app, &owner, &team, &["anna@example.org"], "admin").await;
    let (anna, _) = login(&s, "anna@example.org").await;
    assert_eq!(accept(app, &anna, &links[0]).await.status, StatusCode::OK);
    let id = user_id(app, &anna).await;
    let hoarded = ticket_for(app, &anna, &team).await;
    let cookie = redeem_operator_link(&s, "anna@example.org").await;
    let page = call(app, "GET", "/account", &[("cookie", &cookie)], None).await;
    let csrf = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
    let body = form(&[("csrf", &csrf), ("confirm", "anna@example.org")]).1;

    let relay = &s.server.state.relay;
    relay.pause_team_loads();
    let mut tcp = tokio::net::TcpStream::connect(s.addr).await.unwrap();
    let request = format!(
        "POST /account/delete HTTP/1.1\r\nHost: localhost:8080\r\nOrigin: {ORIGIN}\r\n\
         Cookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    relay.team_load_paused().await;
    drop(tcp);
    // Time for the server to notice the closed connection and drop the request.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    relay.resume_team_loads();

    let removed = "SELECT COUNT(*) FROM relay_members WHERE removed_at IS NOT NULL AND member = ?";
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while count(&s, removed, &id).await == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "member still in the relay"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut ws = Client::connect(s.addr).await;
    let answer = ws.hello(&team, hoarded, "anna-pc", None).await;
    assert!(
        !matches!(answer.message, ServerMessage::Welcome(_)),
        "{answer:?}"
    );
}

/// An account from an invitation link nobody proved the address for neither sees nor deletes
/// what other teams sent to that address.
#[tokio::test]
async fn an_unproven_account_has_no_say_over_other_invitations_to_its_address() {
    let s = start(local_config()).await;
    let app = &s.server.router;
    let (first, _) = login(&s, "owner@example.org").await;
    grant_license(app, &first, "owner@example.org", 3).await;
    let team = create_team(app, &first, "First").await;
    let link = invite_links(app, &first, &team, &["fresh@example.org"], "member")
        .await
        .remove(0);
    let (second, _) = login(&s, "other@example.org").await;
    let other = create_team(app, &second, "SecretProject").await;
    sqlx::query(
        "INSERT INTO invitations (id, team_id, email, role, token_hash, invited_by, lang, \
         created_at, expires_at, last_sent_at) \
         SELECT 'i_x', id, 'fresh@example.org', 'member', 'hx', owner_id, 'en', 1, 9999999999, 1 \
         FROM teams WHERE id = ?",
    )
    .bind(&other)
    .execute(&s.server.state.relay.db)
    .await
    .unwrap();

    let path = format!("/invite/{link}");
    let joined = call(app, "POST", &path, &[("origin", ORIGIN)], Some(form(&[]))).await;
    let cookie = joined.cookie.expect("session after joining");
    let export = call(app, "GET", "/account/export", &[("cookie", &cookie)], None).await;
    let received = export.json()["invitationsReceived"].clone();
    assert_eq!(received.as_array().map(Vec::len), Some(1), "{received}");
    assert_eq!(received[0]["team"], "First");

    let page = call(app, "GET", "/account", &[("cookie", &cookie)], None).await;
    let csrf = between(&page.body, r#"name="csrf" value=""#, "\"").to_owned();
    let headers = [("cookie", cookie.as_str()), ("origin", ORIGIN)];
    let body = form(&[("csrf", &csrf), ("confirm", "fresh@example.org")]);
    let deleted = call(app, "POST", "/account/delete", &headers, Some(body)).await;
    assert!(deleted.status.is_success(), "{}", deleted.status);
    let users = "SELECT COUNT(*) FROM users WHERE email = ?";
    assert_eq!(count(&s, users, "fresh@example.org").await, 0);
    let open = "SELECT COUNT(*) FROM invitations WHERE team_id = ?";
    assert_eq!(count(&s, open, &other).await, 1);
    assert_eq!(count(&s, open, &team).await, 0);
}
