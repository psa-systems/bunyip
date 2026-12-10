//! The landing page's "Latest announcements", read from `<BUNYIP_BLOG_URL>/feed.xml`.
//! Feed text is untrusted: kept as plain text for maud to escape; off-host links dropped.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, NaiveDate};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, Event};
use quick_xml::Reader;
use reqwest::header::{ETAG, IF_NONE_MATCH};
use reqwest::StatusCode;

use crate::api::ApiError;
use crate::ttl_cache::TtlCache;

// SPEC-11.29.18
/// Freshness window for the cached announcement list.
pub const ANNOUNCEMENTS_CACHE_TTL_SECS: u64 = 15 * 60;

// SPEC-11.29.18
/// Whole-request bound (connect, headers and body).
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);

// SPEC-11.29.18
/// Bytes read from the feed; anything past this is dropped unread.
pub const MAX_FEED_BYTES: usize = 256 * 1024;

// SPEC-11.29.18
/// Cards shown on the landing page.
pub const MAX_ANNOUNCEMENTS: usize = 3;

/// Summary length, in characters, before the word-boundary cut.
const SUMMARY_CHARS: usize = 160;

/// The category a feed item must carry, compared ignoring ASCII case.
const ANNOUNCEMENT_CATEGORY: &str = "Announcement";

/// One announcement card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub title: String,
    pub link: String,
    pub published: Option<NaiveDate>,
    pub summary: String,
}

/// The cached feed read: newest announcements plus the `ETag` to revalidate them with.
#[derive(Debug, Clone, Default)]
pub struct AnnouncementFeed {
    pub etag: Option<String>,
    pub items: Vec<Announcement>,
}

/// The cache `AppState` carries for the feed.
pub fn new_cache(ttl: Duration) -> TtlCache<AnnouncementFeed> {
    TtlCache::new(
        "<BUNYIP_BLOG_URL>/feed.xml",
        "AnnouncementFeed",
        "the landing page's Latest announcements cards",
        ttl,
    )
}

/// `blog_url` without a trailing slash.
fn blog_root(blog_url: &str) -> &str {
    blog_url.trim_end_matches('/')
}

/// The blog's RSS feed.
pub fn feed_url(blog_url: &str) -> String {
    format!("{}/feed.xml", blog_root(blog_url))
}

/// The blog's Announcement tag archive.
pub fn archive_url(blog_url: &str) -> String {
    format!("{}/blog/tag/announcement", blog_root(blog_url))
}

// SPEC-11.29.18: HTTPS only, and redirects may not leave the feed's host.
/// The feed client. `require_https` is off only in tests, which stub the feed over loopback HTTP.
fn build_client(require_https: bool) -> reqwest::Client {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        let same_host = attempt
            .previous()
            .first()
            .is_some_and(|first| first.host_str() == attempt.url().host_str());
        let scheme_ok = !require_https || attempt.url().scheme() == "https";
        if same_host && scheme_ok && attempt.previous().len() < 5 {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    reqwest::Client::builder()
        .https_only(require_https)
        .timeout(FETCH_TIMEOUT)
        .redirect(policy)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| build_client(true))
}

fn fetch_error(code: &str, status: u16, message: String) -> ApiError {
    ApiError {
        status,
        code: code.into(),
        message,
        retry_after: None,
        request_id: None,
        bucket: None,
    }
}

// SPEC-11.29.18: empty blog_url makes no request.
/// The newest announcements; empty when the blog is unset or the feed was never read.
pub async fn latest(cache: &TtlCache<AnnouncementFeed>, blog_url: &str) -> Vec<Announcement> {
    latest_with(client(), cache, blog_url).await
}

async fn latest_with(
    client: &reqwest::Client,
    cache: &TtlCache<AnnouncementFeed>,
    blog_url: &str,
) -> Vec<Announcement> {
    if blog_url.is_empty() {
        return Vec::new();
    }
    let prev = cache.last();
    cache
        .get_or_fetch(|| fetch_feed(client, blog_url, prev))
        .await
        .map(|feed| feed.items.clone())
        .unwrap_or_default()
}

// SPEC-11.29.18: revalidate with If-None-Match; 304 keeps the cached list.
async fn fetch_feed(
    client: &reqwest::Client,
    blog_url: &str,
    prev: Option<Arc<AnnouncementFeed>>,
) -> Result<AnnouncementFeed, ApiError> {
    let url = feed_url(blog_url);
    let mut req = client.get(&url);
    if let Some(etag) = prev.as_ref().and_then(|p| p.etag.as_deref()) {
        req = req.header(IF_NONE_MATCH, etag);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| fetch_error("FETCH_FAILED", 0, format!("GET {url}: {e}")))?;
    let status = resp.status();
    if status == StatusCode::NOT_MODIFIED {
        return prev.map(|p| (*p).clone()).ok_or_else(|| {
            fetch_error(
                "FEED_UNEXPECTED_304",
                304,
                format!("GET {url}: 304 with nothing cached"),
            )
        });
    }
    if !status.is_success() {
        return Err(fetch_error(
            "FEED_STATUS",
            status.as_u16(),
            format!("GET {url}: HTTP {status}"),
        ));
    }
    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = read_capped(resp, MAX_FEED_BYTES)
        .await
        .map_err(|e| fetch_error("FETCH_FAILED", status.as_u16(), format!("GET {url}: {e}")))?;
    let items = parse_feed(&String::from_utf8_lossy(&body), blog_url).ok_or_else(|| {
        fetch_error(
            "FEED_INVALID",
            status.as_u16(),
            format!("GET {url}: not an RSS feed"),
        )
    })?;
    Ok(AnnouncementFeed { etag, items })
}

// SPEC-11.29.18
/// The response body, cut at `cap` bytes. The rest is never read.
async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, reqwest::Error> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = cap - body.len();
        if chunk.len() >= room {
            body.extend_from_slice(&chunk[..room]);
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Default)]
struct Item {
    title: String,
    link: String,
    pub_date: String,
    description: String,
    announcement: bool,
}

#[derive(Clone, Copy)]
enum Field {
    Title,
    Link,
    PubDate,
    Description,
    Category,
}

fn field_of(name: &str) -> Option<Field> {
    match name {
        "title" => Some(Field::Title),
        "link" => Some(Field::Link),
        "pubDate" => Some(Field::PubDate),
        "description" => Some(Field::Description),
        "category" => Some(Field::Category),
        _ => None,
    }
}

// SPEC-11.29.18
/// Newest Announcement items on the blog host, in feed order. `None` when not RSS; a body cut
/// at the cap keeps the items completed before the cut.
fn parse_feed(xml: &str, blog_url: &str) -> Option<Vec<Announcement>> {
    let prefix = format!("{}/", blog_root(blog_url));
    // quick-xml never expands DTD entities; push_reference decodes only the predefined five and char refs.
    let mut reader = Reader::from_str(xml);
    let mut saw_channel = false;
    let mut item: Option<Item> = None;
    let mut field: Option<Field> = None;
    let mut text = String::new();
    let mut out = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                "channel" => saw_channel = true,
                "item" => item = Some(Item::default()),
                name if item.is_some() => {
                    field = field_of(name);
                    text.clear();
                }
                _ => {}
            },
            Ok(Event::Text(t)) if field.is_some() => text.push_str(&t.xml10_content()),
            Ok(Event::GeneralRef(r)) if field.is_some() => push_reference(&mut text, &r),
            Ok(Event::CData(c)) if field.is_some() => text.push_str(&c.xml10_content()),
            Ok(Event::End(e)) => match e.name().as_ref() {
                "item" => {
                    if let Some(done) = item.take().and_then(|i| announcement(i, &prefix)) {
                        out.push(done);
                        if out.len() == MAX_ANNOUNCEMENTS {
                            break;
                        }
                    }
                }
                name if field.is_some() && field_of(name).is_some() => {
                    if let (Some(it), Some(f)) = (item.as_mut(), field.take()) {
                        let value = text.trim().to_string();
                        match f {
                            Field::Title => it.title = value,
                            Field::Link => it.link = value,
                            Field::PubDate => it.pub_date = value,
                            Field::Description => it.description = value,
                            Field::Category => {
                                it.announcement |= value.eq_ignore_ascii_case(ANNOUNCEMENT_CATEGORY)
                            }
                        }
                    }
                    text.clear();
                }
                _ => {}
            },
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    saw_channel.then_some(out)
}

/// Appends a character or predefined entity reference; any other entity stays as written.
fn push_reference(text: &mut String, r: &BytesRef<'_>) {
    if let Ok(Some(c)) = r.resolve_char_ref() {
        text.push(c);
    } else if let Some(s) = resolve_predefined_entity(r) {
        text.push_str(s);
    } else {
        text.push('&');
        text.push_str(r);
        text.push(';');
    }
}

/// The card for a finished item; `None` when not an announcement, untitled, or off the blog.
fn announcement(item: Item, prefix: &str) -> Option<Announcement> {
    if !item.announcement || item.title.is_empty() || !item.link.starts_with(prefix) {
        return None;
    }
    if item.link.chars().any(char::is_whitespace) {
        return None;
    }
    Some(Announcement {
        title: item.title,
        link: item.link,
        published: DateTime::parse_from_rfc2822(&item.pub_date)
            .ok()
            .map(|d| d.date_naive()),
        summary: summarize(&item.description),
    })
}

// SPEC-11.29.18
/// Plain text from an HTML summary, cut on a word boundary near [`SUMMARY_CHARS`].
fn summarize(html: &str) -> String {
    let plain = collapse_whitespace(&decode_entities(&strip_tags(html)));
    if plain.chars().count() <= SUMMARY_CHARS {
        return plain;
    }
    let cut: String = plain.chars().take(SUMMARY_CHARS).collect();
    let head = match cut.rfind(' ') {
        Some(i) if i > 0 => &cut[..i],
        _ => cut.as_str(),
    };
    format!(
        "{}…",
        head.trim_end_matches(|c: char| c.is_ascii_punctuation())
    )
}

fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// Common HTML entities left after the XML layer is unescaped; others stay as written.
fn decode_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::{HeaderMap, StatusCode as AxumStatus};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;

    const BLOG: &str = "https://blog.example.com";

    fn item(title: &str, link: &str, categories: &[&str]) -> String {
        let cats: String = categories
            .iter()
            .map(|c| format!("<category>{c}</category>"))
            .collect();
        format!(
            "<item><title>{title}</title><link>{link}</link>\
             <pubDate>Mon, 07 Dec 2026 09:00:00 +0000</pubDate>\
             <description>&lt;p&gt;Summary of {title}.&lt;/p&gt;</description>{cats}</item>"
        )
    }

    fn feed(items: &[String]) -> String {
        format!(
            "<?xml version=\"1.0\"?><rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\"><channel>\
             <title>Blog</title><link>{BLOG}</link>\
             <atom:link href=\"{BLOG}/feed.xml\" rel=\"self\"/>{}</channel></rss>",
            items.concat()
        )
    }

    #[test]
    fn keeps_only_announcements_newest_three() {
        let xml = feed(&[
            item("One", &format!("{BLOG}/blog/one"), &["Announcement"]),
            item("Article", &format!("{BLOG}/blog/article"), &["Engineering"]),
            item(
                "Two",
                &format!("{BLOG}/blog/two"),
                &["release", "ANNOUNCEMENT"],
            ),
            item("Three", &format!("{BLOG}/blog/three"), &["announcement"]),
            item("Four", &format!("{BLOG}/blog/four"), &["Announcement"]),
        ]);
        let got = parse_feed(&xml, BLOG).expect("an RSS feed");
        let titles: Vec<_> = got.iter().map(|a| a.title.as_str()).collect();
        assert_eq!(titles, ["One", "Two", "Three"]);
        assert_eq!(got[0].summary, "Summary of One.");
        assert_eq!(got[0].published, NaiveDate::from_ymd_opt(2026, 12, 7));
    }

    #[test]
    fn an_off_host_link_is_dropped() {
        let xml = feed(&[
            item(
                "Evil",
                "https://blog.example.com.evil.test/x",
                &["Announcement"],
            ),
            item("Other", "https://elsewhere.test/blog/x", &["Announcement"]),
            item("Bare", BLOG, &["Announcement"]),
            item("Good", &format!("{BLOG}/blog/good"), &["Announcement"]),
        ]);
        let got = parse_feed(&xml, BLOG).expect("an RSS feed");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].title, "Good");
    }

    #[test]
    fn a_trailing_slash_on_blog_url_still_matches() {
        let xml = feed(&[item(
            "Good",
            &format!("{BLOG}/blog/good"),
            &["Announcement"],
        )]);
        assert_eq!(
            parse_feed(&xml, &format!("{BLOG}/")).map(|v| v.len()),
            Some(1)
        );
        assert_eq!(
            archive_url(&format!("{BLOG}/")),
            format!("{BLOG}/blog/tag/announcement")
        );
        assert_eq!(feed_url(BLOG), format!("{BLOG}/feed.xml"));
    }

    #[test]
    fn markup_in_a_title_stays_text() {
        let xml = feed(&[item(
            "&lt;script&gt;alert(1)&lt;/script&gt;",
            &format!("{BLOG}/blog/x"),
            &["Announcement"],
        )]);
        let got = parse_feed(&xml, BLOG).expect("an RSS feed");
        assert_eq!(got[0].title, "<script>alert(1)</script>");
    }

    #[test]
    fn not_an_rss_feed_is_none() {
        assert!(parse_feed("<html><body>hi</body></html>", BLOG).is_none());
        assert!(parse_feed("not xml at all", BLOG).is_none());
    }

    #[test]
    fn a_feed_cut_mid_item_keeps_the_items_before_the_cut() {
        let xml = feed(&[
            item("One", &format!("{BLOG}/blog/one"), &["Announcement"]),
            item("Two", &format!("{BLOG}/blog/two"), &["Announcement"]),
        ]);
        let cut = &xml[..xml.find("<item><title>Two").expect("second item") + 20];
        let got = parse_feed(cut, BLOG).expect("the channel opened");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].title, "One");
    }

    #[test]
    fn summary_strips_tags_and_cuts_on_a_word() {
        let long = format!("<p>{}</p>", "word ".repeat(60));
        let s = summarize(&long);
        assert!(s.ends_with('…'), "{s}");
        assert!(s.chars().count() <= SUMMARY_CHARS + 1, "{s}");
        assert!(!s.contains('<'));
        assert!(!s.contains("wor…"), "cut on a word boundary: {s}");
        assert_eq!(
            summarize("<b>Fish</b> &amp; chips&nbsp;today"),
            "Fish & chips today"
        );
    }

    /// Loopback blog stub: counts hits, 304s a matching `If-None-Match`, 500s once `fail` is set.
    struct Stub {
        url: String,
        hits: Arc<AtomicUsize>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    async fn stub_blog(body: String, etag: &'static str) -> Stub {
        let hits = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (h, f) = (Arc::clone(&hits), Arc::clone(&fail));
        let router = Router::new().route(
            "/feed.xml",
            get(move |headers: HeaderMap| {
                let (h, f, body) = (Arc::clone(&h), Arc::clone(&f), body.clone());
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    if f.load(Ordering::SeqCst) {
                        return AxumStatus::INTERNAL_SERVER_ERROR.into_response();
                    }
                    let tag = headers.get("if-none-match").and_then(|v| v.to_str().ok());
                    if tag == Some(etag) {
                        return AxumStatus::NOT_MODIFIED.into_response();
                    }
                    ([("etag", etag)], body).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the stub binds");
        let addr = listener.local_addr().expect("a local address");
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the stub serves");
        });
        Stub {
            url: format!("http://{addr}"),
            hits,
            fail,
        }
    }

    fn stub_feed(blog: &str, n: usize) -> String {
        let items: Vec<_> = (0..n)
            .map(|i| {
                item(
                    &format!("Post {i}"),
                    &format!("{blog}/blog/p{i}"),
                    &["Announcement"],
                )
            })
            .collect();
        feed(&items)
    }

    #[tokio::test]
    async fn an_empty_blog_url_makes_no_request() {
        let cache = new_cache(Duration::from_secs(60));
        assert!(latest_with(&build_client(false), &cache, "")
            .await
            .is_empty());
        assert!(cache.last().is_none(), "nothing was fetched");
    }

    #[tokio::test]
    async fn a_304_keeps_the_cached_list_and_a_later_error_serves_it() {
        // Links must sit on the stub's host, known only once bound, so the body lives in a cell.
        let cell: Arc<std::sync::Mutex<String>> = Arc::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (c, h, f) = (Arc::clone(&cell), Arc::clone(&hits), Arc::clone(&fail));
        let router = Router::new().route(
            "/feed.xml",
            get(move |headers: HeaderMap| {
                let (c, h, f) = (Arc::clone(&c), Arc::clone(&h), Arc::clone(&f));
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    if f.load(Ordering::SeqCst) {
                        return AxumStatus::INTERNAL_SERVER_ERROR.into_response();
                    }
                    let tag = headers.get("if-none-match").and_then(|v| v.to_str().ok());
                    if tag == Some("\"v1\"") {
                        return AxumStatus::NOT_MODIFIED.into_response();
                    }
                    let body = c.lock().expect("the cell").clone();
                    ([("etag", "\"v1\"")], body).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the stub binds");
        let blog = format!("http://{}", listener.local_addr().expect("a local address"));
        *cell.lock().expect("the cell") = stub_feed(&blog, 5);
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the stub serves");
        });

        let client = build_client(false);
        let cache = new_cache(Duration::from_secs(0));
        let first = latest_with(&client, &cache, &blog).await;
        assert_eq!(first.len(), MAX_ANNOUNCEMENTS);

        // The second read sends the ETag and gets 304: same list.
        *cell.lock().expect("the cell") = String::new();
        let revalidated = latest_with(&client, &cache, &blog).await;
        assert_eq!(revalidated, first);

        // A failure afterwards serves the last good list.
        fail.store(true, Ordering::SeqCst);
        let stale = latest_with(&client, &cache, &blog).await;
        assert_eq!(stale, first);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_feed_error_with_nothing_cached_is_empty() {
        let stub = stub_blog(String::new(), "\"v1\"").await;
        stub.fail.store(true, Ordering::SeqCst);
        let cache = new_cache(Duration::from_secs(60));
        assert!(latest_with(&build_client(false), &cache, &stub.url)
            .await
            .is_empty());
        assert_eq!(stub.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_production_client_refuses_plain_http() {
        let stub = stub_blog(String::new(), "\"v1\"").await;
        let cache = new_cache(Duration::from_secs(60));
        assert!(latest(&cache, &stub.url).await.is_empty());
        assert_eq!(stub.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_oversized_body_is_cut_at_the_cap() {
        let big = "x".repeat(MAX_FEED_BYTES * 2);
        let stub = stub_blog(big, "\"v1\"").await;
        let resp = build_client(false)
            .get(feed_url(&stub.url))
            .send()
            .await
            .expect("the stub answers");
        let body = read_capped(resp, MAX_FEED_BYTES)
            .await
            .expect("the body reads");
        assert_eq!(body.len(), MAX_FEED_BYTES);
    }
}
