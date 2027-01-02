#![allow(non_snake_case)]
//! Atlas Discover: a read-only front door to Freenet. Connects to the local node
//! over the WebSocket command API, GET+SUBSCRIBEs the index contract, and renders
//! browse + client-side search + Open. No identity, no writes, no delegate.

#[cfg(target_arch = "wasm32")]
use std::cell::{Cell, RefCell};

use atlas_activity::{Activity, EXT_ACTIVITY};
#[cfg(test)]
use atlas_common::SubjectId;
use atlas_common::{IndexEntry, IndexState, Kind, Locator, VerifyStatus};
use dioxus::prelude::*;
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, Error, HostResponse, WebApi,
};
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::ContractInstanceId;
#[cfg(target_arch = "wasm32")]
use gloo_timers::callback::Timeout;
// Not gated to wasm32: used by `set_shell_title`, which compiles on native too.
use wasm_bindgen::JsValue;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::spawn_local;

/// The index contract instance id, baked in at build time. REQUIRED: there is
/// deliberately no default.
///
/// A default is a trap here. The index re-keys on any `common/` change, and
/// `atlasctl` derives its target from the committed WASM, so after a re-key the
/// curator writes to the new address while a UI built with a stale default keeps
/// reading the old one. The failure is silent: the site renders the pre-re-key
/// snapshot indefinitely and simply stops showing anything new, with nothing
/// erroring.
///
/// (The published UI has NOT actually regressed this way — the 0.8.3 publish did
/// pass the migrated id via this env var. An earlier version of this comment
/// asserted it had, inferring a live bug from the stale default without checking the
/// deployed bytes. The trap was real; the regression was not.)
///
/// `env!` turns forgetting it into a build failure instead. Get the value from
/// `atlasctl key`.
const INDEX_ID: &str = env!(
    "ATLAS_INDEX_ID",
    "ATLAS_INDEX_ID must be set when building the Atlas UI — run `atlasctl key` \
     to get the current index contract id. A stale or defaulted value silently \
     freezes the published site at an old index generation."
);

/// `env!` is satisfied by an EMPTY value, which is exactly what
/// `ATLAS_INDEX_ID=$(atlasctl key)` produces when `atlasctl` fails (command
/// substitution discards the exit status). The build would succeed and the site
/// would show "bad index id" forever, which is the same silent-failure shape this
/// constant exists to prevent. Check the shape at compile time.
/// Range, not exactly 43-or-44: a uniformly random 32-byte value base58-encodes to
/// 44 chars ~94% of the time and 43 chars ~5.7%, but ~0.1% of legitimate ids are
/// SHORTER, and hard-failing the build on one of those would blame the operator for
/// a valid id. The point is to catch empty or obviously-truncated values.
const _: () = assert!(
    INDEX_ID.len() >= 40 && INDEX_ID.len() <= 44,
    "ATLAS_INDEX_ID must be a base58 contract instance id (40-44 chars); an empty value usually means the command substitution supplying it failed"
);

// `allow(dead_code)` below is scoped per-item, not crate-wide, and only for
// `not(target_arch = "wasm32")`. These items are unreferenced from native's
// stub `main` (see below) but exist so `cargo test -p atlas-ui` can exercise
// the pure logic that references them. On wasm32 the real `main` uses all of
// them, so the allow evaluates to nothing there — it must stay that way,
// since the wasm32 dead_code lint (promoted to an error by CI's `-D
// warnings`) is what catches an item accidentally left unreachable by a
// mis-gated `#[cfg]` on the real app. Do not widen this to crate scope or
// flip its polarity.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
static STATE: GlobalSignal<Option<IndexState>> = Signal::global(|| None);
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
static STATUS: GlobalSignal<String> = Signal::global(|| "connecting…".to_string());

#[cfg(target_arch = "wasm32")]
thread_local! {
    static API: RefCell<Option<WebApi>> = const { RefCell::new(None) };
    /// Connections lost in a row since the index last arrived.
    static LOST: Cell<u32> = const { Cell::new(0) };
    /// The one pending retry: a repeated index request while connected, or the
    /// next `connect` while not. Storing a new one cancels the old one.
    static RETRY: RefCell<Option<Timeout>> = const { RefCell::new(None) };
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const CSS: &str = r#"
:root { --bg:#fff; --fg:#16181d; --dim:#6b7280; --faint:#9aa1ab;
  --line:#e7e9ee; --card:#fff; --card-hover:#fafafb; --feat:#f7f7f9; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0d0f13; --fg:#e9eaed; --dim:#9aa1ab; --faint:#6b7280;
    --line:#23272f; --card:#14171d; --card-hover:#181c23; --feat:#171b22; }
}
* { box-sizing:border-box; }
html { -webkit-text-size-adjust:100%; }
body { margin:0; background:var(--bg); color:var(--fg); line-height:1.5;
  -webkit-font-smoothing:antialiased;
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif; }
.wrap { max-width:980px; margin:0 auto; padding:2.5rem 1.25rem 4rem; }
.head { display:flex; align-items:baseline; justify-content:space-between; gap:1rem;
  padding-bottom:1.1rem; border-bottom:1px solid var(--line); margin-bottom:1.5rem; }
.brand h1 { margin:0; font-size:1.7rem; font-weight:680; letter-spacing:-0.03em; }
.brand p { margin:.2rem 0 0; color:var(--dim); font-size:.9rem; }
.count { color:var(--faint); font-size:.78rem; white-space:nowrap;
  font-variant-numeric:tabular-nums; }
.searchrow { display:flex; flex-wrap:wrap; align-items:center; gap:.55rem .9rem; }
.search { width:100%; padding:.72rem .95rem; font-size:.98rem; color:var(--fg);
  background:var(--card); border:1px solid var(--line); border-radius:9px; outline:none;
  transition:border-color .15s; }
.searchrow .search { flex:1 1 15rem; min-width:0; }
.search::placeholder { color:var(--faint); }
.search:focus { border-color:var(--dim); }
.safe { display:flex; align-items:center; gap:.4rem; white-space:nowrap; cursor:pointer;
  color:var(--dim); font-size:.8rem; user-select:none; -webkit-user-select:none; }
.safe input { margin:0; accent-color:var(--dim); cursor:pointer; }
.status { color:var(--dim); font-size:.8rem; margin:.7rem 0 0; }
.results { color:var(--faint); font-size:.76rem; margin:.7rem 0 0;
  font-variant-numeric:tabular-nums; }
.grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(264px,1fr));
  gap:.85rem; margin-top:1.4rem; }
.card { position:relative; border:1px solid var(--line); border-radius:11px;
  padding:1.05rem 1.1rem; background:var(--card); display:flex; flex-direction:column;
  min-height:152px; transition:border-color .15s, transform .15s, background .15s; }
.card:hover { border-color:var(--dim); transform:translateY(-2px); background:var(--card-hover); }
.card.feat { background:var(--feat); }
.card-top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center;
  row-gap:.3rem; margin-bottom:.55rem; }
.kind { font-size:.66rem; text-transform:uppercase; letter-spacing:.09em; color:var(--faint);
  font-weight:600; }
.card-top .kind.app { color:var(--dim); text-transform:none; letter-spacing:0; margin-left:.45rem;
  margin-right:auto; }
/* `margin-left:auto` keeps this hugging the right edge next to the star whether
   or not the "on <app>" hint is present, instead of being spread to the middle
   by the row's space-between. */
.adult { font-size:.66rem; color:var(--dim); border:1px solid var(--line); border-radius:5px;
  padding:.04rem .4rem; margin-left:auto; white-space:nowrap; cursor:default; }
.star { color:var(--dim); font-size:.82rem; }
.card h3 { margin:0 0 .4rem; font-size:1.04rem; font-weight:620; letter-spacing:-0.01em;
  line-height:1.3; }
.act { color:var(--dim); font-size:.78rem; margin:-.2rem 0 .5rem; }
.snip { color:var(--dim); font-size:.875rem; line-height:1.45; margin:0 0 .8rem;
  display:-webkit-box; -webkit-line-clamp:3; -webkit-box-orient:vertical; overflow:hidden; }
.tags { display:flex; flex-wrap:wrap; gap:.32rem; margin:0 0 .9rem; }
.t { font-size:.68rem; color:var(--dim); background:transparent; border:1px solid var(--line);
  border-radius:5px; padding:.08rem .4rem; }
.open { margin-top:auto; align-self:flex-start; font-size:.8rem; text-decoration:none;
  color:var(--fg); border:1px solid var(--line); border-radius:7px; padding:.34rem .65rem;
  transition:border-color .15s; }
.open:hover { border-color:var(--dim); }
.open.unavail { color:var(--faint); border-style:dashed; cursor:default; }
.empty { color:var(--dim); padding:3rem 0; text-align:center; }
.foot { margin-top:2.5rem; padding-top:1.2rem; border-top:1px solid var(--line);
  color:var(--faint); font-size:.76rem; line-height:1.6; }
"#;

// This binary exists on native only so `cargo test -p atlas-ui` can run the
// pure-function tests (the test harness supplies its own `main` and never
// calls this one). Panic rather than exit cleanly: before this file grew a
// native stub, a non-wasm32 build of this crate failed to compile outright,
// and this repo has a standing rule against turning a loud build failure
// into a silent no-op (see the `ATLAS_INDEX_ID` comment above) — if `dx`'s
// platform selection ever resolves to something other than `web` for this
// crate, this should still fail loudly instead of shipping a binary that
// does nothing.
#[cfg(not(target_arch = "wasm32"))]
fn main() {
    panic!("atlas-ui is a wasm32-only web app; this native binary exists only so `cargo test -p atlas-ui` can run its pure-function tests");
}

#[cfg(target_arch = "wasm32")]
fn main() {
    std::panic::set_hook(Box::new(|info| {
        web_sys::console::error_1(&format!("atlas panic: {info}").into());
    }));
    launch(App);
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn App() -> Element {
    #[cfg(target_arch = "wasm32")]
    use_hook(|| {
        set_shell_title("Atlas");
        connect();
    });
    let mut query = use_signal(String::new);
    // Safe search is ON unless the visitor has previously turned it off. Read
    // once at mount; `use_signal`'s initializer does not re-run.
    let mut safe = use_signal(load_safe_search);
    let q = query().to_lowercase();
    let safe_on = safe();

    // `total` is the header count and must describe what is actually browsable,
    // so it counts only `browsable` entries but is deliberately blind to the
    // search query -- the per-query count is the separate "N results" line.
    // Counting all live entries here would claim 63 while the grid can only ever
    // reach 61.
    let (total, entries): (usize, Vec<IndexEntry>) = match STATE.read().as_ref() {
        Some(state) => {
            let mut v: Vec<IndexEntry> =
                browsable(state.live_entries(), safe_on).cloned().collect();
            v.sort_by(|a, b| {
                b.featured
                    .cmp(&a.featured)
                    .then(b.added_at.cmp(&a.added_at))
            });
            let total = v.len();
            (
                total,
                v.into_iter().filter(|e| matches_query(e, &q)).collect(),
            )
        }
        None => (0, Vec::new()),
    };
    let searching = !q.is_empty();
    let shown = entries.len();

    rsx! {
        style { dangerous_inner_html: CSS }
        div { class: "wrap",
            div { class: "head",
                div { class: "brand",
                    h1 { "Atlas" }
                    p { "Discover Freenet" }
                }
                if total > 0 {
                    div { class: "count", "{total} entries" }
                }
            }
            div { class: "searchrow",
                input {
                    class: "search",
                    placeholder: "Search apps, sites, and more…",
                    value: "{query}",
                    oninput: move |e| query.set(e.value()),
                }
                label { class: "safe",
                    input {
                        r#type: "checkbox",
                        checked: safe_on,
                        onchange: move |e| {
                            let on = e.checked();
                            safe.set(on);
                            store_safe_search(on);
                        },
                    }
                    "Safe search"
                }
            }
            // Only surface connection status while not yet ready (connecting,
            // looking for the index, errors); hide it in the normal case.
            if STATUS.read().as_str() != "ready" {
                div { class: "status", "{STATUS}" }
            }
            if searching && STATE.read().is_some() {
                div { class: "results",
                    if shown == 1 { "1 result" } else { "{shown} results" }
                }
            }
            if entries.is_empty() {
                div { class: "empty",
                    if STATE.read().is_none() {
                        "Loading…"
                    } else {
                        "Nothing matches."
                    }
                }
            } else {
                div { class: "grid",
                    for e in entries {
                        EntryCard { key: "{e.subject_id.as_str()}", entry: e }
                    }
                }
            }
            footer { class: "foot",
                "Atlas lists what it finds on Freenet. A listing is not an endorsement; open links at your own discretion."
            }
        }
    }
}

#[component]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn EntryCard(entry: IndexEntry) -> Element {
    let external = matches!(entry.locator, Locator::External { .. });
    // Resolution goes through the state's app registry, so an app-hosted entry
    // follows the app's CURRENT address. `None` means the registry does not know
    // the app (yet), which is a curator gap rather than a broken entry: render
    // the card without an Open link instead of emitting a href that 404s.
    let href = STATE
        .read()
        .as_ref()
        .and_then(|s| s.resolve_href(&entry.locator));
    // The app name is the useful label for an app-hosted resource: "delta site"
    // says far more than "site", and without it every Delta site in the index
    // looks identical to every other.
    let host_app = match &entry.locator {
        Locator::AppResource { app, .. } => STATE
            .read()
            .as_ref()
            .and_then(|s| {
                s.apps
                    .as_ref()
                    .and_then(|r| r.get(app))
                    .map(|a| a.name.clone())
            })
            .or_else(|| Some(app.clone())),
        _ => None,
    };
    let card_class = if entry.featured { "card feat" } else { "card" };
    rsx! {
        div { class: "{card_class}",
            div { class: "card-top",
                span { class: "kind", "{kind_label(&entry.kind)}" }
                if let Some(app) = host_app {
                    span { class: "kind app", "on {app}" }
                }
                // Shown for a general-audience landing too -- that is the whole
                // point. Safe search leaves those entries visible, so this is the
                // only warning a visitor gets that there is adult material
                // further in.
                if has_adult_sections(&entry) {
                    span {
                        class: "adult",
                        title: "There are adult sections inside this listing",
                        "adult sections"
                    }
                }
                if entry.featured {
                    span { class: "star", "★" }
                }
            }
            h3 { "{entry.title}" }
            if let Some(label) = activity_label(&entry, (js_sys::Date::now() / 1000.0) as u64) {
                div { class: "act", "{label}" }
            }
            p { class: "snip", "{entry.snippet}" }
            if !entry.tags.is_empty() {
                div { class: "tags",
                    for t in entry.tags.iter() {
                        span { class: "t", "{t}" }
                    }
                }
            }
            match href {
                Some(h) => rsx! {
                    a {
                        class: "open",
                        href: "{h}",
                        target: if external { "_blank" } else { "_self" },
                        "Open ↗"
                    }
                },
                None => rsx! {
                    span { class: "open unavail", title: "This app is not in the registry yet",
                        "Unavailable"
                    }
                },
            }
        }
    }
}

/// How active a room is, in the same words as River's Discover Rooms. `None` when
/// Atlas has not measured it lately or has marked it unreachable.
fn activity_label(e: &IndexEntry, now: u64) -> Option<String> {
    e.verified
        .as_ref()
        .filter(|v| e.kind == Kind::new("Room") && v.status.as_str() == VerifyStatus::LIVE)?;
    Activity::decode(e.ext.as_ref()?.get(EXT_ACTIVITY)?)?.label(now)
}

/// Set the browser tab title. When served by the Freenet gateway the app runs in
/// a sandboxed iframe whose parent "shell" owns the tab (and defaults its title
/// to "Freenet"), so we both set our own document title and postMessage the
/// title to the parent shell via its `__freenet_shell__` bridge (same mechanism
/// River uses).
///
/// Not gated to wasm32: `web_sys`/`js_sys`/`wasm_bindgen` compile fine on the
/// host target (they emit no-op/panicking stubs off-wasm), and this function
/// is never actually called from native's stub `main` — only `connect` and
/// `request_index` genuinely need `wasm32` to compile, because they reach
/// `freenet_stdlib::client_api::WebApi`, whose native implementation takes a
/// different argument list.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn set_shell_title(title: &str) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Some(doc) = window.document() {
        doc.set_title(title);
    }
    let msg = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &msg,
        &JsValue::from_str("__freenet_shell__"),
        &JsValue::TRUE,
    );
    let _ = js_sys::Reflect::set(
        &msg,
        &JsValue::from_str("type"),
        &JsValue::from_str("title"),
    );
    let _ = js_sys::Reflect::set(&msg, &JsValue::from_str("title"), &JsValue::from_str(title));
    let target = window
        .parent()
        .ok()
        .flatten()
        .unwrap_or_else(|| window.clone());
    let _ = target.post_message(&JsValue::from(msg), "*");
}

/// Whether an error from `WebApi` means the socket is gone. It reports a closed
/// socket as an error whose `source` is "close", exactly once per socket, also
/// when the connection never opened. Every other error either leaves the socket
/// usable or comes with that one, so reacting to more would reconnect twice.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn is_socket_close(source: Option<&str>) -> bool {
    source == Some("close")
}

/// How long to wait before reconnecting after `lost` connections in a row
/// (1 for the first): 2 s, doubling up to half a minute.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn reconnect_delay_ms(lost: u32) -> u32 {
    2_000u32
        .saturating_mul(2u32.saturating_pow(lost.saturating_sub(1)))
        .min(30_000)
}

/// What to tell the visitor while reconnecting. A node that is merely restarting
/// is back within the first few attempts; after that, a reload may be needed.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn reconnect_status(lost: u32) -> &'static str {
    if lost < 5 {
        "Connection lost. Reconnecting…"
    } else {
        "Still trying to reconnect. If this does not clear, reload the page."
    }
}

#[cfg(target_arch = "wasm32")]
fn retry_after(ms: u32, f: fn()) {
    RETRY.with(|r| *r.borrow_mut() = Some(Timeout::new(ms, f)));
}

/// Reconnect after a while, keeping the entries already on screen.
///
/// A restarted node no longer knows this page's auth token and closes the new
/// socket. The gateway's shell page sees that and reloads the page with a fresh
/// token, but only once the app has opened a socket again.
#[cfg(target_arch = "wasm32")]
fn connection_lost() {
    let lost = LOST.get().saturating_add(1);
    LOST.set(lost);
    *STATUS.write() = reconnect_status(lost).to_string();
    retry_after(reconnect_delay_ms(lost), connect);
}

#[cfg(target_arch = "wasm32")]
fn connect() {
    let url = match ws_url() {
        Some(u) => u,
        None => return,
    };
    let ws = match web_sys::WebSocket::new(&url) {
        Ok(w) => w,
        Err(_) => {
            *STATUS.write() = "websocket error".to_string();
            return;
        }
    };
    let api = WebApi::start(
        ws,
        |res| match res {
            Ok(HostResponse::ContractResponse(ContractResponse::GetResponse { state, .. })) => {
                match ciborium::de::from_reader::<IndexState, _>(state.as_ref()) {
                    Ok(st) => {
                        *STATE.write() = Some(st);
                        *STATUS.write() = "ready".to_string();
                        // Here and not when the socket opens: a node that accepts
                        // the socket and then drops it must not be retried every 2 s.
                        LOST.set(0);
                    }
                    Err(e) => *STATUS.write() = format!("decode error: {e}"),
                }
            }
            Ok(HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. })) => {
                spawn_local(request_index());
            }
            Ok(HostResponse::ContractResponse(ContractResponse::NotFound { .. })) => {
                // The index may not be hosted on a reachable peer yet (cross-node
                // propagation). Retry rather than hang on "Loading…".
                *STATUS.write() = "looking for the index…".to_string();
                retry_after(4000, || spawn_local(request_index()));
            }
            Ok(_) => {}
            Err(e) => {
                *STATUS.write() = format!("error: {e}");
                retry_after(5000, || spawn_local(request_index()));
            }
        },
        |e: Error| {
            if let Error::ConnectionError(e) = e {
                if is_socket_close(e.get("source").and_then(|s| s.as_str())) {
                    connection_lost();
                }
            }
        },
        || {
            *STATUS.write() = "connected".to_string();
            spawn_local(request_index());
        },
    );
    API.with(|a| *a.borrow_mut() = Some(api));
}

#[cfg(target_arch = "wasm32")]
async fn request_index() {
    let id = match INDEX_ID.parse::<ContractInstanceId>() {
        Ok(i) => i,
        Err(_) => {
            *STATUS.write() = "bad index id".to_string();
            return;
        }
    };
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: id,
        return_contract_code: false,
        subscribe: true,
        blocking_subscribe: false,
    });
    let api = API.with(|a| a.borrow_mut().take());
    if let Some(mut api) = api {
        // A failed send needs no handling here: it means the socket is closing,
        // and its close reconnects and asks again.
        let _ = api.send(req).await;
        API.with(|a| *a.borrow_mut() = Some(api));
    }
}

// Not gated to wasm32 — see the rationale comment on `set_shell_title` above.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn ws_url() -> Option<String> {
    let win = web_sys::window()?;
    let loc = win.location();
    let proto = loc.protocol().unwrap_or_else(|_| "http:".to_string());
    let host = loc.host().unwrap_or_default();
    let ws_proto = if proto == "https:" { "wss:" } else { "ws:" };
    let mut url = format!("{ws_proto}//{host}/v1/contract/command?encodingProtocol=native");
    if let Ok(tok) = js_sys::Reflect::get(&win, &"__FREENET_AUTH_TOKEN__".into()) {
        if let Some(t) = tok.as_string() {
            if !t.is_empty() {
                url.push_str(&format!("&authToken={t}"));
            }
        }
    }
    Some(url)
}

/// `kind` is an OPEN vocabulary, so this cannot be exhaustive and must not
/// pretend to be. A value this build has never seen renders as itself rather
/// than as a wrong label or a panic, which is what lets a new kind ship without
/// a contract re-key.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn kind_label(kind: &Kind) -> &str {
    match kind.as_str() {
        Kind::APP => "app",
        Kind::SITE => "site",
        Kind::EXTERNAL => "web",
        other => other,
    }
}

/// The entries a visitor can be shown: the grid, the search results and the
/// header count all start from these.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn browsable<'a>(
    entries: impl Iterator<Item = &'a IndexEntry>,
    safe: bool,
) -> impl Iterator<Item = &'a IndexEntry> {
    entries.filter(move |e| !is_unreachable(e) && passes_safe_search(e, safe))
}

/// Whether the crawler found this site broken. It keeps checking hidden sites
/// and lifts the mark once they work again.
///
/// Sites only. `atlasctl room-refresh` puts the same mark on a room it could not
/// read for a day, and such a room stays listed.
///
/// Matches the one status that says so. Most entries have no `verified` at all,
/// and an unknown status is no evidence that a site is down, so both stay shown.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn is_unreachable(e: &IndexEntry) -> bool {
    e.kind.as_str() == Kind::SITE
        && e.verified
            .as_ref()
            .is_some_and(|v| v.status.as_str() == VerifyStatus::UNREACHABLE)
}

/// `localStorage` key holding the visitor's safe-search choice.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const SAFE_SEARCH_KEY: &str = "atlas.safe_search";

/// Whether the safe-search filter applies to this entry's grid slot.
///
/// The filter is deliberately narrow: it hides only entries whose classified
/// landing is not the exact permissive value.
///
/// - `landing` anything other than the exact `general` — hidden. Involuntary exposure on following a link is
///   the single thing being prevented, so this is the whole filter.
/// - `landing == General` with `has_adult_sections == true` — SHOWN. That
///   combination IS the gated case: the visitor lands on general-audience
///   content and will not encounter adult material without navigating to it.
///   Hiding gated sites would remove most of a general-purpose imageboard or
///   forum from the index while preventing nothing. The card carries an "adult
///   sections" badge instead (see [`has_adult_sections`]).
/// - `class == None` — SHOWN. These entries predate the taxonomy and were
///   admitted under the older content gate, which is why showing them is not a
///   regression. `None` means "NOT ASSESSED", it does NOT mean "assessed and
///   found safe". If this default is ever inverted, that distinction is the
///   thing to reason about: flipping `None` to hidden would blank most of the
///   index on the strength of an absent judgement, and flipping it to "treated
///   as General" would be asserting a judgement nobody made.
///
/// Applied at READ time rather than at crawl time on purpose: policy can then
/// change with a UI deploy instead of a re-crawl and a re-signing of every
/// record.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn passes_safe_search(e: &IndexEntry, safe: bool) -> bool {
    if !safe {
        return true;
    }
    match &e.class {
        // MATCHES THE PERMISSIVE VALUE, never the negation of the restricted one.
        // `landing` is an open vocabulary: `!= "adult"` would show a future
        // `"explicit"` to a build that predates it, i.e. fail OPEN on exactly the
        // field where that is unacceptable. `is_general()` fails closed instead.
        Some(c) => c.landing.is_general(),
        None => true,
    }
}

/// Whether to badge a card as having adult material deeper inside.
///
/// Unclassified (`None`) means not assessed, so it gets no badge — the same
/// asymmetry as [`passes_safe_search`]: an absent judgement is never rendered as
/// a positive one in either direction.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn has_adult_sections(e: &IndexEntry) -> bool {
    e.class
        .as_ref()
        .map(|c| c.has_adult_sections)
        .unwrap_or(false)
}

/// Read the persisted safe-search choice, defaulting to ON.
///
/// Every failure path (no window, `localStorage` unavailable or blocked, key
/// absent, value unrecognised) returns `true`. Safe is the default, so a storage
/// problem must never silently unfilter the grid.
// Not gated to wasm32 — see the rationale comment on `set_shell_title` above.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn load_safe_search() -> bool {
    let stored = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(SAFE_SEARCH_KEY).ok().flatten());
    // Only the exact opt-out string turns the filter off.
    stored.as_deref() != Some("off")
}

/// Persist the safe-search choice. Best-effort: a blocked `localStorage` (private
/// browsing, storage disabled) leaves the toggle working for this page load and
/// simply does not survive a reload.
// Not gated to wasm32 — see the rationale comment on `set_shell_title` above.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn store_safe_search(on: bool) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(SAFE_SEARCH_KEY, if on { "on" } else { "off" });
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn matches_query(e: &IndexEntry, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    e.title.to_lowercase().contains(q)
        || e.snippet.to_lowercase().contains(q)
        || e.tags.iter().any(|t| t.to_lowercase().contains(q))
}

// Native-only: everything above this point that touches `web_sys` needs the
// `wasm32` target to compile at all, so these run against the pure functions
// only (`is_socket_close`, `reconnect_delay_ms`, `matches_query`, `kind_label`,
// `browsable`, `passes_safe_search`, `has_adult_sections`), via
// `cargo test -p atlas-ui` on the host target. There is no test harness in this
// crate for the rendered component tree or for the connection itself.
//
// `load_safe_search` / `store_safe_search` are NOT covered here: they reach
// `web_sys::window()`, whose non-wasm stub panics, so they can only be exercised
// in a browser.
#[cfg(test)]
mod tests {
    use super::*;
    use atlas_common::{Audience, Classification, Verification, Volatility};

    #[test]
    fn only_a_closed_socket_reconnects() {
        assert!(is_socket_close(Some("close")));
        // `onerror` fires just before `onclose`.
        assert!(!is_socket_close(Some("exec error")));
        assert!(!is_socket_close(Some("host response deserialization")));
        // A failed send has an `origin` and no `source`.
        assert!(!is_socket_close(None));
    }

    #[test]
    fn reconnect_delay_doubles_up_to_half_a_minute() {
        let delays: Vec<u32> = (1..=7).map(reconnect_delay_ms).collect();
        assert_eq!(
            delays,
            [2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000]
        );
        assert_eq!(reconnect_delay_ms(u32::MAX), 30_000);
    }

    #[test]
    fn reload_is_suggested_only_after_several_lost_connections() {
        assert!(!reconnect_status(1).contains("reload"));
        assert!(!reconnect_status(4).contains("reload"));
        assert!(reconnect_status(5).contains("reload"));
    }

    fn entry(title: &str, snippet: &str, tags: &[&str]) -> IndexEntry {
        IndexEntry {
            subject_id: SubjectId::parse("28VTg95wG2zvE").expect("valid test subject id"),
            version: 1,
            kind: Kind::new(Kind::SITE),
            title: title.to_string(),
            snippet: snippet.to_string(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            locator: Locator::Freenet {
                contract_id: "EqJ5YpEEV3XLqEvKWLQHFhGAac2qXzSUoE6k2zbdnXBr".to_string(),
                path: "/".to_string(),
            },
            featured: false,
            added_at: 0,
            class: None,
            verified: None,
            ext: None,
        }
    }

    /// An entry carrying a real classification. The two fields that are NOT
    /// varied (`volatility`, `classifier`) are curator metadata the UI must not
    /// read, so they are held constant on purpose: if a filter ever started
    /// depending on one, these tests would keep passing and that is worth
    /// knowing.
    fn classified(landing: Audience, has_adult_sections: bool) -> IndexEntry {
        IndexEntry {
            class: Some(Classification {
                landing,
                has_adult_sections,
                volatility: Volatility::new(Volatility::STATIC),
                classifier: 1,
                classified_at: 1_700_000_000,
            }),
            ..entry("A classified entry", "snippet", &[])
        }
    }

    fn verified(title: &str, status: &str) -> IndexEntry {
        IndexEntry {
            verified: Some(Verification {
                last_verified_at: 1_700_000_000,
                status: VerifyStatus::new(status),
            }),
            ..entry(title, "snippet", &[])
        }
    }

    /// A site the crawler found broken is left out, whatever safe search says.
    /// Everything else stays: most entries have never been stamped at all, and a
    /// status this build does not know is not evidence that a site is down.
    #[test]
    fn only_unreachable_entries_are_left_out_whatever_safe_search_says() {
        let all = [
            verified("down", VerifyStatus::UNREACHABLE),
            verified("live", VerifyStatus::LIVE),
            verified("changed", VerifyStatus::CHANGED),
            verified("unknown", "whatever-2031"),
            entry("never verified", "snippet", &[]),
        ];
        for safe in [true, false] {
            let shown: Vec<&str> = browsable(all.iter(), safe)
                .map(|e| e.title.as_str())
                .collect();
            assert_eq!(shown, ["live", "changed", "unknown", "never verified"]);
        }
    }

    /// Rooms carry the same mark, set by `atlasctl room-refresh`, but only sites are
    /// hidden for it.
    #[test]
    fn an_unreachable_room_stays_shown() {
        let room = IndexEntry {
            kind: Kind::new("Room"),
            ..verified("room", VerifyStatus::UNREACHABLE)
        };
        assert_eq!(browsable([room].iter(), false).count(), 1);
    }

    #[test]
    fn only_a_room_read_lately_says_how_active_it_is() {
        const NOW: u64 = 1_800_000_000;
        let room = |status: &str| IndexEntry {
            kind: Kind::new("Room"),
            ext: Some([("ac".to_string(), format!("{NOW}.{}.20", NOW - 60))].into()),
            ..verified("room", status)
        };
        let live = room(VerifyStatus::LIVE);
        assert_eq!(
            activity_label(&live, NOW).as_deref(),
            Some("Active today · 20+ people this week")
        );
        assert_eq!(activity_label(&live, NOW + 3 * 86_400), None);
        assert_eq!(activity_label(&room(VerifyStatus::UNREACHABLE), NOW), None);
        let site = IndexEntry {
            kind: Kind::new("Site"),
            ..live.clone()
        };
        assert_eq!(activity_label(&site, NOW), None);
        assert_eq!(activity_label(&IndexEntry { ext: None, ..live }, NOW), None);
    }

    /// Hiding broken sites must not replace the safe-search filter.
    #[test]
    fn browsable_still_applies_safe_search() {
        let all = [
            classified(Audience::new(Audience::ADULT), false),
            classified(Audience::new(Audience::GENERAL), false),
        ];
        assert_eq!(browsable(all.iter(), true).count(), 1);
        assert_eq!(browsable(all.iter(), false).count(), 2);
    }

    /// An empty query must not filter anything out -- the grid's default state
    /// is "show the whole index", and a query-less search that hid entries
    /// would look exactly like an empty index.
    #[test]
    fn an_empty_query_matches_everything() {
        assert!(matches_query(&entry("Anything", "at all", &[]), ""));
    }

    /// The caller lowercases the query once before looping; the entry side is
    /// lowercased here. Both halves are needed, so this asserts a capitalised
    /// entry matches a lowercase query rather than only the trivially-equal
    /// case.
    #[test]
    fn matching_ignores_case_on_the_entry_side() {
        let e = entry("River Chat", "A Decentralized Room", &["Messaging"]);
        assert!(matches_query(&e, "river"));
        assert!(matches_query(&e, "decentralized"));
        assert!(matches_query(&e, "messaging"));
    }

    #[test]
    fn a_query_matching_nothing_is_rejected() {
        assert!(!matches_query(
            &entry("River", "chat", &["messaging"]),
            "zzz"
        ));
    }

    /// The one thing safe search exists to do.
    #[test]
    fn safe_search_hides_an_adult_landing() {
        assert!(!passes_safe_search(
            &classified(Audience::new(Audience::ADULT), false),
            true
        ));
        assert!(!passes_safe_search(
            &classified(Audience::new(Audience::ADULT), true),
            true
        ));
    }

    /// The gated case: a general-audience landing with adult material deeper in
    /// stays VISIBLE. Involuntary exposure is what is being prevented, and a
    /// visitor landing on the general front page is not exposed. Hiding these
    /// would cut most of a general-purpose imageboard or forum from the index
    /// while preventing nothing.
    #[test]
    fn safe_search_keeps_a_general_landing_with_adult_sections() {
        assert!(passes_safe_search(
            &classified(Audience::new(Audience::GENERAL), true),
            true
        ));
        assert!(passes_safe_search(
            &classified(Audience::new(Audience::GENERAL), false),
            true
        ));
    }

    /// Unclassified entries predate the taxonomy and were admitted under the
    /// older content gate, so they are shown. This asserts the DEFAULT, not a
    /// judgement: `None` is "not assessed", never "assessed and found safe".
    #[test]
    fn safe_search_shows_an_unclassified_entry() {
        assert!(passes_safe_search(&entry("Old", "pre-taxonomy", &[]), true));
    }

    /// Turning the toggle off must not filter anything, including the entries
    /// that have no classification at all.
    #[test]
    fn safe_search_off_hides_nothing() {
        for e in [
            classified(Audience::new(Audience::ADULT), true),
            classified(Audience::new(Audience::GENERAL), false),
            entry("Old", "pre-taxonomy", &[]),
        ] {
            assert!(passes_safe_search(&e, false));
        }
    }

    /// The badge tracks `has_adult_sections` alone, independently of where the
    /// visitor lands, and an absent classification is never rendered as a
    /// positive claim in either direction.
    #[test]
    fn the_adult_sections_badge_follows_the_flag_not_the_landing() {
        assert!(has_adult_sections(&classified(
            Audience::new(Audience::GENERAL),
            true
        )));
        assert!(has_adult_sections(&classified(
            Audience::new(Audience::ADULT),
            true
        )));
        assert!(!has_adult_sections(&classified(
            Audience::new(Audience::GENERAL),
            false
        )));
        assert!(!has_adult_sections(&entry("Old", "pre-taxonomy", &[])));
    }

    /// The known kinds must have DISTINCT labels. `kind` is an open vocabulary
    /// now, so a missing arm is no longer a compile error and this is the only
    /// thing catching the copy-paste that gives a new kind an existing kind's
    /// label, silently mislabelling every card of that kind.
    #[test]
    fn known_kinds_have_distinct_labels() {
        let kinds = [
            Kind::new(Kind::APP),
            Kind::new(Kind::SITE),
            Kind::new(Kind::EXTERNAL),
        ];
        let mut labels: Vec<&str> = kinds.iter().map(kind_label).collect();
        assert!(labels.iter().all(|l| !l.is_empty()));
        labels.sort_unstable();
        let before = labels.len();
        labels.dedup();
        assert_eq!(before, labels.len(), "two kinds share a label: {labels:?}");
    }

    /// An unknown kind renders as itself rather than as a wrong label or a
    /// panic. This is what lets a new kind ship with no contract re-key, so it
    /// is the property worth pinning.
    #[test]
    fn an_unknown_kind_renders_as_itself() {
        assert_eq!(kind_label(&Kind::new("room")), "room");
        assert_eq!(kind_label(&Kind::new("whatever-2031")), "whatever-2031");
    }

    /// The safe-search filter must key off the exact permissive value, so a
    /// landing this build has never heard of is HIDDEN rather than shown.
    ///
    /// Deleting `is_general()` in favour of `!= "adult"` passes every other test
    /// in this module and fails only this one, which is the entire reason it
    /// exists: with an open vocabulary the two are not equivalent, and the
    /// difference is a fail-open on the one field where that matters.
    #[test]
    fn an_unrecognised_landing_fails_closed() {
        let future = classified(Audience::new("explicit"), false);
        assert!(
            !passes_safe_search(&future, true),
            "an unrecognised landing must be hidden while safe search is on"
        );
        assert!(
            passes_safe_search(&future, false),
            "with safe search off the visitor has opted in, so it shows"
        );
    }
}
