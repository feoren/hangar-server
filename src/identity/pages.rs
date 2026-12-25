//! Plain browser pages (approve device, magic link, invitation) without JavaScript. All
//! inserted values are escaped; the stylesheet comes from our own origin (CSP
//! `style-src 'self'`). Light and dark follow `prefers-color-scheme`.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Redirect, Response};

use super::auth::{User, ACCOUNT_PAGE, DEVICES_PAGE, DEVICE_PAGE, STATUS_PAGE, TEAMS_PAGE};
use crate::config::Config;
use crate::mail::i18n::{fill, pick, strings, Strings, LANGS};
use crate::mail::templates::escape;
use crate::util::{ct_eq, hmac_hex, utc_date, utc_minute};

const CSS: &str = r#":root{--canvas:#eef1f5;--panel:#fff;--border:#dde3ea;--text:#0e1116;--muted:#59636e;--primary:#0969da;--primary-hover:#0860ca;--on-primary:#fff;--error:#cf222e;--ok:#1a7f37;--beta:#9a6700;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--canvas:#0a0d11;--panel:#0e1116;--border:#262e39;--text:#e6edf3;--muted:#8592a3;--primary:#5aa9ff;--primary-hover:#7dbbff;--on-primary:#06121f;--error:#f47067;--ok:#57ab5a;--beta:#d29922}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:var(--canvas);color:var(--text);font:16px/1.5 'Inter Variable','Segoe UI Variable','Segoe UI',system-ui,-apple-system,sans-serif;display:flex;align-items:flex-start;justify-content:center;padding:48px 16px}
main{width:100%;max-width:480px}main.wide{max-width:640px}header{display:flex;gap:12px;align-items:center;justify-content:space-between;margin:0 0 16px}.brand{display:flex;gap:10px;align-items:center;font-weight:700;font-size:18px;min-width:0}.name{overflow-wrap:anywhere}.mark{width:28px;height:28px;flex:none;display:block}.beta{font-size:12px;font-weight:600;line-height:1;padding:4px 8px;border:1px solid currentColor;border-radius:999px;color:var(--beta)}
.card{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:28px}h1{font-size:20px;margin:0 0 12px}h2{font-size:17px;margin:28px 0 12px}a{color:var(--primary)}form+form{margin-top:20px}p{margin:0 0 16px}.muted{color:var(--muted);font-size:14px}.error{color:var(--error)}.ok{color:var(--ok)}
.code{font:600 28px/1.2 'Cascadia Mono',ui-monospace,Consolas,monospace;letter-spacing:.08em;margin:0 0 20px}label{display:block;font-size:14px;margin:0 0 6px}
input,select,textarea{width:100%;min-height:44px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:var(--canvas);color:var(--text);font:inherit;margin:0 0 16px}
.row{display:flex;gap:12px;flex-wrap:wrap}button,.button{display:inline-flex;align-items:center;justify-content:center;text-decoration:none;min-height:44px;padding:10px 20px;border-radius:10px;border:1px solid var(--primary);background:var(--primary);color:var(--on-primary);font-family:inherit;font-size:16px;font-weight:600;line-height:1;cursor:pointer}
.secondary{background:transparent;color:var(--text);border-color:var(--border)}button:hover,.button:hover{background:var(--primary-hover)}button.secondary:hover,.button.secondary:hover{background:var(--canvas)}
:focus-visible{outline:3px solid var(--primary);outline-offset:2px}
.devices{list-style:none;padding:0;margin:0 0 16px}.devices li{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;border-top:1px solid var(--border);padding:12px 0}.devices li:first-child{border-top:0}.devices p{margin:0;overflow-wrap:anywhere}.devices form{margin:0}
.running{display:flex;gap:10px;align-items:center}.running::before{content:"";width:10px;height:10px;flex:none;border-radius:50%;background:var(--ok);box-shadow:0 0 0 4px color-mix(in srgb,var(--ok) 22%,transparent)}
.label{font-size:14px;font-weight:600;margin:24px 0 6px}.address{font:600 15px/1.4 'Cascadia Mono',ui-monospace,Consolas,monospace;background:var(--canvas);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin:0 0 12px;overflow-wrap:anywhere;user-select:all}
.version{margin:20px 0 0}
textarea{min-height:104px;resize:vertical}input[type=file]{padding:8px}
nav{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin:0 0 16px}nav form{margin:0;margin-inline-start:auto}nav a,button.link{display:inline-flex;align-items:center;min-height:40px;padding:8px 12px;border:0;border-radius:10px;background:transparent;color:var(--muted);font-size:15px;font-weight:600;text-decoration:none}nav a:hover,button.link:hover{background:var(--panel);color:var(--text)}nav a[aria-current]{background:var(--panel);color:var(--text);box-shadow:inset 0 0 0 1px var(--border)}
.languages{position:relative;flex:none;font-size:14px}.languages summary{display:flex;align-items:center;min-height:40px;padding:8px 12px;border-radius:10px;color:var(--muted);cursor:pointer;list-style:none}.languages summary::-webkit-details-marker{display:none}.languages summary::after{content:"";width:6px;height:6px;margin-inline-start:8px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:translateY(-2px) rotate(45deg)}.languages summary:hover{background:var(--panel);color:var(--text)}.languages ul{position:absolute;inset-inline-end:0;z-index:1;display:grid;grid-template-columns:1fr 1fr;gap:2px;width:264px;max-width:calc(100vw - 32px);margin:4px 0 0;padding:8px;list-style:none;background:var(--panel);border:1px solid var(--border);border-radius:12px;box-shadow:0 8px 24px rgb(0 0 0/.18)}.languages a{display:block;padding:9px 10px;border-radius:8px;color:var(--text);text-decoration:none}.languages a:hover,.languages a[aria-current]{background:var(--canvas)}.languages a[aria-current]{font-weight:600}
.icon{width:22px;height:22px;flex:none;color:var(--muted)}.grow{flex:1 1 200px;min-width:0}.badge{display:inline-block;font-size:12px;font-weight:600;line-height:1;padding:4px 8px;border:1px solid currentColor;border-radius:999px;color:var(--beta);white-space:nowrap}.badge.plain{color:var(--muted)}
.devices .row{align-items:center;gap:8px}.devices select{width:auto;margin:0}.devices button{padding:10px 14px}.devices details{flex-basis:100%}.devices details p{margin:0 0 8px}.devices summary,.more>summary{display:inline-flex;align-items:center;min-height:40px;color:var(--muted);font-size:14px;cursor:pointer}
.teams a{font-weight:600}.steps{margin:0 0 16px;padding-inline-start:22px}.steps li{padding-inline-start:4px;margin:0 0 16px}.steps p{margin:0 0 8px}
dl{display:grid;grid-template-columns:minmax(120px,auto) 1fr;gap:0 20px;margin:0 0 16px}dt,dd{margin:0;padding:12px 0;border-top:1px solid var(--border)}dt{color:var(--muted)}dl>:nth-child(-n+2){border-top:0}dd{overflow-wrap:anywhere}
@media (max-width:480px){body{padding:24px 12px}.card{padding:20px}dl{grid-template-columns:1fr}dt{padding-bottom:0}dd{border-top:0;padding-top:2px}dl>dt:first-child{padding-top:0}}"#;

/// The Hangar Server logo (`docs/images/logo.svg`) inline: CSP allows no external images
/// beyond our own origin, and inline SVG needs no request.
const LOGO: &str = r##"<svg class="mark" viewBox="0 0 256 256" width="28" height="28" aria-hidden="true" focusable="false"><rect width="256" height="256" rx="56" fill="#141a24"/><path d="M216 58H80L40 98V124L176 160H40V200H176L216 160V134L80 98H216Z" fill="#b59aff" fill-rule="evenodd"/><path d="M168 102H200V118H168Z" fill="#f2e3c6"/></svg>"##;

pub async fn stylesheet() -> Response {
    let mut response = (StatusCode::OK, CSS).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    response
}

/// Names of the languages in themselves, in the order of [`LANGS`].
const LANG_NAMES: [&str; LANGS.len()] = [
    "Deutsch",
    "English",
    "Türkçe",
    "Français",
    "Español",
    "Português",
    "Ελληνικά",
    "Polski",
    "Русский",
    "日本語",
    "中文",
    "العربية",
];
/// Remembers the language chosen on a page.
const LANG_COOKIE: &str = "hangar_lang";
const LANG_COOKIE_TTL_S: i64 = 365 * 86_400;

/// How a page is drawn: language, name of the server, navigation. Cheap to copy; handlers get it
/// from [`t`] or [`view`] and pass it to [`page`] and [`message`].
#[derive(Clone, Copy)]
pub struct Ui<'a> {
    pub lang: &'static str,
    config: &'a Config,
    /// Set for signed-in people: the page that is marked in the navigation, and whether the
    /// person runs the server.
    nav: Option<(&'static str, bool)>,
    /// Set on pages a browser may load again with GET: the query to keep when the language
    /// changes.
    languages: Option<&'a str>,
}

impl<'a> Ui<'a> {
    /// Shows the navigation; `here` is the page to mark.
    pub fn signed_in(self, user: &User, here: &'static str) -> Self {
        Ui {
            nav: Some((here, user.operator)),
            ..self
        }
    }

    /// Keeps `query` (already safe for a URL) when the language changes.
    pub fn keeping(self, query: &'a str) -> Self {
        Ui {
            languages: Some(query),
            ..self
        }
    }
}

/// Page language: the one chosen on a page, otherwise from `Accept-Language`.
fn lang(headers: &HeaderMap, config: &Config) -> &'static str {
    pick(
        read_cookie(headers, LANG_COOKIE),
        headers.get("accept-language").and_then(|v| v.to_str().ok()),
        &config.default_lang,
    )
}

/// For answers to a form (POST); see [`view`] for pages.
pub fn t<'a>(headers: &HeaderMap, config: &'a Config) -> (Ui<'a>, &'static Strings) {
    let lang = lang(headers, config);
    let ui = Ui {
        lang,
        config,
        nav: None,
        languages: None,
    };
    (ui, strings(lang))
}

/// Like [`t`], for pages loaded with GET: they offer the choice of language.
pub fn view<'a>(headers: &HeaderMap, config: &'a Config) -> (Ui<'a>, &'static Strings) {
    let (ui, s) = t(headers, config);
    (ui.keeping(""), s)
}

/// `?lang=<code>` on a browser page: remembers the language and loads the same page without the
/// parameter. `route` is the matched route pattern, so only our own pages answer this way and
/// the target always stays on this server.
pub fn switch_language(route: &str, uri: &Uri, config: &Config) -> Option<Response> {
    let is_page = matches!(
        route,
        "/" | "/device" | "/invite/{token}" | "/auth/magic/{token}"
    ) || [ACCOUNT_PAGE, TEAMS_PAGE, STATUS_PAGE]
        .iter()
        .any(|page| route.starts_with(page));
    if !is_page {
        return None;
    }
    let query = uri.query()?;
    let chosen = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("lang="))?;
    let chosen = LANGS.iter().find(|lang| **lang == chosen)?;
    let rest: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("lang="))
        .collect();
    let target = if rest.is_empty() {
        uri.path().to_owned()
    } else {
        format!("{}?{}", uri.path(), rest.join("&"))
    };
    let mut response = Redirect::to(&target).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie(config, LANG_COOKIE, chosen, LANG_COOKIE_TTL_S),
    );
    Some(response)
}

/// The languages as plain links; `<details>` opens and closes without a script.
fn language_menu(ui: Ui<'_>, s: &Strings, keep: &str) -> String {
    let mut items = String::new();
    let mut current = "";
    for (code, name) in LANGS.iter().zip(LANG_NAMES) {
        let mark = if *code == ui.lang {
            current = name;
            r#" aria-current="true""#
        } else {
            ""
        };
        let keep = if keep.is_empty() {
            String::new()
        } else {
            format!("{}&amp;", escape(keep))
        };
        items.push_str(&format!(
            r#"<li><a href="?{keep}lang={code}" lang="{code}" hreflang="{code}"{mark}>{name}</a></li>"#
        ));
    }
    format!(
        r#"<details class="languages"><summary aria-label="{}: {current}">{current}</summary><ul>{items}</ul></details>"#,
        escape(s.nav_language)
    )
}

fn navigation(s: &Strings, here: &str, operator: bool) -> String {
    let mut links = vec![
        (TEAMS_PAGE, s.nav_teams),
        (DEVICES_PAGE, s.nav_devices),
        (ACCOUNT_PAGE, s.nav_account),
    ];
    if operator {
        links.push((STATUS_PAGE, s.nav_status));
    }
    let links: String = links
        .into_iter()
        .map(|(href, label)| {
            let mark = if href == here {
                r#" aria-current="page""#
            } else {
                ""
            };
            format!(r#"<a href="{href}"{mark}>{}</a>"#, escape(label))
        })
        .collect();
    format!(
        r#"<nav aria-label="{}">{links}<form method="post" action="/auth/logout"><button class="link" type="submit">{}</button></form></nav>"#,
        escape(s.nav_menu),
        escape(s.nav_sign_out)
    )
}

/// A complete page. `body` is finished, already escaped HTML.
pub fn page(ui: Ui<'_>, title: &str, body: &str, status: StatusCode) -> Response {
    let s = strings(ui.lang);
    let dir = if s.rtl { "rtl" } else { "ltr" };
    let name = ui.config.server_name.as_deref();
    let html = format!(
        r#"<!DOCTYPE html><html lang="{lang}" dir="{dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="robots" content="noindex"><title>{title} · {site}</title><link rel="stylesheet" href="/assets/style.css"></head><body><main{wide}><header><div class="brand">{logo}<span class="name">{brand}</span><span class="beta">Beta</span></div>{languages}</header>{nav}<section class="card">{body}</section></main></body></html>"#,
        lang = escape(ui.lang),
        title = escape(title),
        site = escape(name.unwrap_or("Hangar")),
        brand = escape(name.unwrap_or("Hangar Server")),
        logo = LOGO,
        wide = if ui.nav.is_some() {
            r#" class="wide""#
        } else {
            ""
        },
        languages = ui
            .languages
            .map(|keep| language_menu(ui, s, keep))
            .unwrap_or_default(),
        nav = ui
            .nav
            .map(|(here, operator)| navigation(s, here, operator))
            .unwrap_or_default(),
    );
    (status, Html(html)).into_response()
}

/// The start page `/`: the server runs, and in self-hosting the address the app needs and the
/// ways to the other pages. Shows nothing about the server's state beyond what `/health`
/// already tells everyone.
pub fn home(ui: Ui<'_>) -> Response {
    let s = strings(ui.lang);
    let local = ui.config.identity == crate::config::IdentityMode::Local;
    let mut body = format!(
        r#"<h1 class="running">{}</h1><p>{}</p>"#,
        escape(s.page_home_title),
        escape(if local {
            s.page_home_intro_local
        } else {
            s.page_home_intro
        })
    );
    if local {
        body.push_str(&format!(
            r#"<p class="label">{}</p><p class="address" dir="ltr">{}/api/v1</p><p class="muted">{}</p><p class="row"><a class="button" href="{DEVICE_PAGE}">{}</a><a class="button secondary" href="{TEAMS_PAGE}">{}</a><a class="button secondary" href="{ACCOUNT_PAGE}">{}</a></p>"#,
            escape(s.page_home_address),
            escape(&ui.config.public_url),
            escape(s.page_home_steps),
            escape(s.page_device_title),
            escape(s.page_teams_title),
            escape(s.page_account_title),
        ));
    }
    body.push_str(&format!(
        r#"<p class="muted version">{}</p>"#,
        escape(&fill(
            s.page_home_version,
            &[("version", crate::version::VERSION)]
        ))
    ));
    page(ui, s.page_home_title, &body, StatusCode::OK)
}

/// Page with a single message.
pub fn message(ui: Ui<'_>, title: &str, text: &str, class: &str, status: StatusCode) -> Response {
    page(ui, title, &message_body(title, text, class), status)
}

fn message_body(title: &str, text: &str, class: &str) -> String {
    format!(
        r#"<h1>{}</h1><p class="{class}">{}</p>"#,
        escape(title),
        escape(text)
    )
}

/// Page with a single message and the way on: a path of this server and its label.
pub fn message_to(
    ui: Ui<'_>,
    title: &str,
    text: &str,
    class: &str,
    status: StatusCode,
    (href, label): (&str, &str),
) -> Response {
    let body = format!(
        r#"{}<p><a class="button secondary" href="{}">{}</a></p>"#,
        message_body(title, text, class),
        escape(href),
        escape(label)
    );
    page(ui, title, &body, status)
}

/// How long ago `then` was, as HTML with the exact time as a tooltip; a date after 30 days. The
/// texts use abbreviations or counts of two and more, so no language needs plural rules.
pub fn ago(s: &Strings, then: i64, now: i64) -> String {
    let passed = (now - then).max(0);
    let text = match passed {
        0..=119 => s.page_ago_now.to_owned(),
        120..=7_199 => fill(s.page_ago_minutes, &[("n", &(passed / 60).to_string())]),
        7_200..=172_799 => fill(s.page_ago_hours, &[("n", &(passed / 3600).to_string())]),
        172_800..=2_591_999 => fill(s.page_ago_days, &[("n", &(passed / 86_400).to_string())]),
        _ => utc_date(then),
    };
    format!(
        r#"<time title="{}">{}</time>"#,
        utc_minute(then),
        escape(&text)
    )
}

/// Writing browser requests only from our own origin: `Origin` must match, alternatively
/// `Sec-Fetch-Site: same-origin`. Without either the request is refused (protection against login CSRF).
pub fn same_origin(headers: &HeaderMap, config: &Config) -> bool {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        return config.origin_allowed(origin)
            && origin
                .trim_end_matches('/')
                .eq_ignore_ascii_case(&config.public_url);
    }
    headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("same-origin")
}

pub fn cookie_name(config: &Config) -> &'static str {
    if config.is_https() {
        "__Host-hangar_team"
    } else {
        "hangar_team"
    }
}

pub fn session_cookie(config: &Config, token: &str, max_age_s: i64) -> HeaderValue {
    cookie(config, cookie_name(config), token, max_age_s)
}

/// Cookie of the browser that requested a magic link (binds the return with the
/// device code to this browser).
pub fn login_cookie_name(config: &Config) -> &'static str {
    if config.is_https() {
        "__Host-hangar_login"
    } else {
        "hangar_login"
    }
}

pub fn cookie(config: &Config, name: &str, value: &str, max_age_s: i64) -> HeaderValue {
    let secure = if config.is_https() { "; Secure" } else { "" };
    let value =
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}{secure}");
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// CSRF token of a browser session (synchronizer token, derived from the session).
pub fn csrf_token(config: &Config, session_id: &str) -> String {
    hmac_hex(&config.server_secret, &[b"csrf", session_id.as_bytes()])
}

pub fn csrf_ok(config: &Config, session_id: &str, sent: Option<&str>) -> bool {
    sent.is_some_and(|s| ct_eq(s.as_bytes(), csrf_token(config, session_id).as_bytes()))
}

pub fn hidden(name: &str, value: &str) -> String {
    format!(
        r#"<input type="hidden" name="{}" value="{}">"#,
        escape(name),
        escape(value)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IdentityMode;
    use crate::signed::KeySet;

    #[test]
    fn origin_check() {
        let config = Config::for_tests(IdentityMode::Local, KeySet::default());
        let mut h = HeaderMap::new();
        assert!(!same_origin(&h, &config));
        h.insert("origin", HeaderValue::from_static("http://localhost:8080"));
        assert!(same_origin(&h, &config));
        h.insert("origin", HeaderValue::from_static("https://evil.example"));
        assert!(!same_origin(&h, &config));
        let mut f = HeaderMap::new();
        f.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(same_origin(&f, &config));
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            HeaderValue::from_static("a=1; hangar_team=xyz; b=2"),
        );
        assert_eq!(read_cookie(&h, "hangar_team"), Some("xyz"));
        assert_eq!(read_cookie(&h, "c"), None);
    }
}
