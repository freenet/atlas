# FREENET.md

This file enumerates the Freenet contracts published from this repository — what each one is for, where its source lives, and how to depend on it — for anyone integrating with Atlas rather than building it. It's a convention (see [freenet-core#5194](https://github.com/freenet/freenet-core/issues/5194)), not a protocol requirement: a fixed, predictable place to look before reading source.

## Contracts

### atlas-index-contract
- **Purpose:** The discovery index itself — signed metadata entries (descriptions, search terms, ratings) that the UI and crawler read and write. This is the thing a competing curator, analyzer, or alternative UI would actually want to read from or publish into.
- **Source:** [`contracts/index-contract/`](contracts/index-contract/)
- **Shared types crate:** [`atlas-common`](common/) ("Shared types for the Atlas discovery layer on Freenet") — not yet published to crates.io; depend via a git or path dependency for now.
- **Deployed key:** re-keys on any change under `common/` or `contracts/` (content-addressed: `hash(compiled_wasm, params)`), so **there is no single fixed address to cite here** — see the README's "Publishing" section for the current one and `cli/src/migration.rs`'s `LEGACY_INDEX_CODE_HASHES` for the full history of prior generations, which a client re-derives and probes to recover across an upgrade.

### web-container
- **Purpose:** Serves the compiled Atlas UI.
- **Source:** not vendored — reuses the generic, reusable `web-container-contract` WASM (the same one River publishes; see [`contracts/web-container/`](contracts/web-container/), which holds only the compiled artifact, not source).
- **Deployed key:** currently `771DvtPMwt2PumPyrFvsz7fpvU1gogcmb5qtS1yYEEH9` (see README for the live, current value — this moves on republish).

## Other components

- **[`cli/`](cli/) — `atlasctl`.** Command-line publishing/query client.
- **[`crawler/`](crawler/) — `atlas-crawler`.** Background service that discovers and describes resources (via an LLM) and publishes entries into the index. Someone building a competing curator would look here for the shape of a well-formed entry, not to reuse the crawler itself.

## River rooms in the index

Public River rooms are indexed as ordinary entries, so reading them needs no new
contract or API: read the index state and filter. The Rust implementation is the
[`atlas-rooms`](rooms/) crate, whose `search::search` is the read path River's
Discover Rooms mirrors. **No contract or `common/` change was needed, so the
index address does not move.**

| `IndexEntry` field | Meaning for a room |
|---|---|
| `kind` | `"Room"` |
| `locator` | `AppResource { app: "river", resource: <room owner verifying key, base58, FULL key>, path: "" }`, URI `app:river/<owner key>` |
| `title` | The owner's room name, a sanitised snapshot taken from the owner-signed configuration. The contract requires a title; this is the one owner-sourced field. |
| `snippet` | Atlas's OWN characterisation (curator or LLM), or empty. Never the owner's description. |
| `ext.ss` | Source of `snippet`: `c` curator, `l` LLM. Absent when `snippet` is empty. |
| `ext.ts` | Source of `title`, always `o` (owner). |
| `ext.cv` | Owner-signed `configuration_version` the title was read at. A read at a lower version is ignored as stale. |
| `ext.rv` | Room-descriptor schema version, `1`. |
| `ext.ac` | How active the room was: `<read at>.<newest message, or 0>.<people>`. The first two are Unix seconds; `people` is a lower bound on how many posted in the week before the reading, rounded down to 1, 2, 5, 10, 20, 50 or 100. Show it only while `verified` is `live` and the reading is under two days old. Updated at most daily, or with any other change to the entry. Message times come from senders' clocks and identities are free, so it can be gamed: use it to order and describe rooms, not to vouch for them. Words and rules: [`atlas-activity`](activity/). |
| `tags`, `class`, `featured` | Curator-asserted, as for any entry. Unclassified rooms are hidden by safe search. |
| `verified` | When Atlas last read the room's signed state: `live` (read and valid) or `unreachable` (reads have proved nothing for a day or more; not a takedown). The Atlas site still lists such a room; it hides only `Site` entries marked `unreachable`, which takes repeated misses. |

**Identity.** The room's identity is the owner key. It survives room-WASM
re-keys because River derives the contract from the owner key plus the CURRENT
room-contract code hash, which it resolves from its own signed pointer record
(`river.room-contract`). Atlas stores no contract id and no room-WASM hash.
`atlasctl` resolves that pointer at run time and refuses to guess when it does
not resolve. Short handles are display-only.

**The owner's description is not in the index.** It is owner-signed in the
room's own state, so a client reads it from the room. The index carries only
what Atlas asserts, so the two are never merged and a stale copy of the owner's
words cannot outlive an edit.

**Who is indexed.** Only rooms whose owner-signed configuration verifies
(`verify_strict`) against the owner key in the locator, is `PrivacyMode::Public`
with a plaintext name, and that either a curator has submitted
(`atlasctl room-add`) or the owner has opted into discovery via
`Configuration.public_admission.listed == true` (river#974; UI toggle gated behind
a launch flag in river#1131, so rooms that have not published that field yet
remain unlisted unless curator-submitted). When `atlas-crawler` discovers a room
link (`?room=<owner-key>` or `app:river/<owner-key>`), it checks the room with
`atlasctl room-inspect`, safety-rates the room's public name, description, and
the newest recent-message window (up to `MAX_MESSAGES_READ` / 32 KiB of message
lines, with `invitation=` secrets redacted) at add time
with the LLM, and publishes eligible general-audience rooms via
`atlasctl room-add --require-listed --landing general` with an empty `snippet`
(leaving the owner's description in room state and longitudinal summaries to
[#84](https://github.com/freenet/atlas/issues/84)). `--require-listed` refuses
already-indexed rooms (so it cannot overwrite or delist a curator entry) and
records `ext.sb = "o"`, so `room-refresh` delists opt-in rooms if
`public_admission` is later cleared (`listed == None`) as well as when
`listed == false` or the room goes private, and clears their classification if the owner renames the room (hiding it under
safe search until the monitor re-verifies and reclassifies it as `feed`). A curator running `atlasctl room-add <owner-key>` without
`--require-listed` promotes an opt-in room to curator-submitted. Rooms that are
not yet `listed == true` stay out of `crawler-seen.txt` initially and retry
across up to 12 quarantine backoff cycles (about 170 days) before retiring to
`crawler-seen.txt`, after which only `atlas-crawler --forget` or `atlasctl
room-add` brings them in. An indexed room that is later delisted comes back by
itself once its owner lists it again, or after the refusal cooldown if the monitor
delisted it (both described below). A refresh also delists any room
whose owner-signed configuration this reader cannot parse (fail closed), ignores
a read older than any listing for that owner (equal is not stale), and on an
unreadable room changes nothing at first. The entry is marked `unreachable` only
after 6 failed reads in a row spanning at least 24 hours, counted in
`river_room_failed_reads.json` in the key directory. A sweep in which most reads
fail looks like an outage here and counts against no room, so a sweep of a single
room never marks it. An unchanged room is re-stamped `live` about
every 36 hours with a new `ext.ac`, or weekly if its activity cannot be measured.

**Limits of the privacy gate, stated plainly.**
- **Freshness.** The gate proves the configuration was signed by the owner, not
  that it is current. `atlasctl` reads rooms with a plain GET and keeps a
  persisted anti-rollback floor for River's room-contract pointer
  (`river_room_pointer_floor.json` in the key directory), and a listed room's
  configuration version never goes backwards. A node may still serve an older
  copy of a room, and the version guard only protects rooms already listed, so
  a FIRST `room-add` has nothing to compare against. `room-add` prints the
  owner-signed configuration version and privacy mode it read: the curator
  checks them against the room before publishing.
- **Serialized floor updates and withdrawal persistence.** `atlasctl` takes an
  exclusive advisory lock (`river_room_pointer_floor.json.lock`) around pointer
  floor updates, enforces monotonic floor progression (refusing to overwrite a
  newer or withdrawn floor), and persists a signed `Withdrawn` floor before
  returning the unavailable error.
- **A sweep delists at most a fifth of the rooms, with a floor of 3, unless
  their owners clearly asked for it** or `--force-delist` is passed, because a
  River configuration change this reader cannot parse delists every room it
  touches (fail closed). A room whose owner-signed configuration says `Private`
  or `listed = false` is always delisted and does not count toward the cap; an
  unreadable configuration, an unusable name or a policy that is missing does.
  Over the cap, all the delistings that count are held back, everything else is
  published, and the sweep names the held-back rooms and exits with code 3. The
  floor means an index of 3 rooms or fewer is not protected by the cap.
  `--dry-run` reports what would be held back.
- **Opt-out depends on the field name.** The reader looks for `public_admission`
  by name. For curator-submitted rooms (`room-add` without `--require-listed`),
  an absent policy (`listed == None`) remains eligible, whereas `listed == false`
  always delists; for crawler-added opt-in rooms (`--require-listed`,
  `ext.sb = "o"`), `listed == None` also delists on `room-refresh`. The golden
  fixtures fail if the field name changes.
- **Scheduled `room-refresh` and ongoing room monitoring.** `atlas-crawler` state
  writer modes share an exclusive state lock (`crawler.lock`) in the state
  directory (the daemon acquires it per pass and releases it while sleeping so
  `--recheck` can run between passes; `--not-general-tombstone` only writes to
  the index). Normal/daemon `atlas-crawler` passes (unless `--no-room-monitor` is
  passed, defaulting `--room-monitor-interval` to 3600s) and standalone
  `atlas-crawler --room-monitor` (defaulting `--room-monitor-interval` to 0s and
  also refusing to run while `atlas-crawler.service` is active) run
  `atlasctl room-refresh` on that cadence and monitor every currently indexed
  `[Room]` entry (both curator-submitted and opt-in) via
  `atlasctl room-inspect --include-indexed`:
  - Inspection uses a two-pass River edit/delete projection and retains the
    contiguous newest visible messages up to `MAX_MESSAGES_READ` (1,000
    messages) and `MAX_SNAPSHOT_MSG_BYTES` (32 KiB of formatted message lines,
    defensively keeping at least one newest message) without setting `truncated`
    when older history falls outside that window. By design (superseding the
    earlier fail-closed history cap so active rooms stay indexable with bounded
    token spend), safety rating, link discovery, and fingerprinting cover only
    this newest window: older visible messages outside the window (including
    later edits to them) are not safety-rated or fingerprinted. In rooms
    configured with large `max_message_size` (for example 8,000 bytes), the
    32 KiB window can hold as few as ~4 messages, so content displaced from the
    window is no longer rated and a delisted room can re-qualify after its
    refusal cooldown once unsafe messages age out. `truncated` is reserved for
    unreadable, malformed, or private entries anywhere in `recent_messages`
    (which still fail closed), owner descriptions exceeding `MAX_DESC_BYTES`
    (4 KiB), or kept messages exceeding `MAX_MSG_BYTES` (16 KiB, which clears
    once newer messages push the oversized message out of the window): Phase 2
    refuses to auto-index truncated snapshots and the monitor flags them for
    curator review rather than vouching links or auto-reclassifying. Each
    `LLM_TEXT_CHARS` chunk is still charged against `--max`, `--daily-max`, and
    `--monthly-max`.
  - Quiet, non-truncated rooms whose windowed-snapshot BLAKE3 fingerprint is
    unchanged spend zero LLM tokens.
  - Rooms with new messages (or an opt-in room whose `class` was cleared after a
    rename) are safety-checked across the full windowed snapshot (including long
    headers) in chunks with per-chunk budget reservation/settlement and
    fingerprint-keyed saved chunk progress (resuming across passes while a room
    is unchanged; active rooms whose snapshot changes restart at chunk 0 and fit
    within a single default pass per room when budget remains), using a
    dedicated per-pass `--room-monitor-max` budget (default 20, shared across
    rooms checked in that pass, and sharing `--daily-max` and `--monthly-max`)
    and fair least-recently-attempted rotation.
  - Rooms get their own suitability question (`ROOM_SYSTEM_PROMPT`), because
    anyone can post in one: a stray troll message that the room does not take up
    does not count against it, but an explicit name, description or message, or
    an ongoing unsuitable conversation, does.
  - Rooms failing the general-audience safety gate are delisted (with
    subject/version precondition checks and live-index tombstone verification)
    and placed under a timed refusal cooldown (default 1 day, after which the
    room is queued again and judged if its snapshot has changed; an unchanged
    snapshot stays refused for 30 days without spending tokens; stored in
    `crawler-room-monitor.txt` rather than permanent `crawler-seen.txt`; a
    curator can still override with `atlas-crawler --forget` once room content
    changes, or publish as non-general via `atlasctl room-add --landing
    not-general`), capped at `--room-monitor-max-removals` per pass
    (default `max(1, 20% of indexed rooms)`) so excess failures are flagged once
    per snapshot for curator review rather than triggering a mass wipe. Rooms
    already published as non-general are flagged once per version for curator
    review rather than auto-tombstoned. Repeated content-dependent classifier
    failures on unchanged content back off and flag the room instead of
    re-billing every pass.
  - Rooms that this `room-refresh` delists, for example because the owner stopped
    listing them, are looked at again every 6 hours (at no token cost, at most 10
    per pass; remembered as `delisted` lines in `crawler-room-monitor.txt`). Once
    the room is eligible again (so `listed = true`, also for a room a curator
    submitted), at a configuration no older than the one it was delisted at, it is
    taken out of `crawler-seen.txt`, queued and safety-rated like a new room. Rooms
    removed with `atlasctl remove`, or
    delisted by running `atlasctl room-refresh` by hand, are not.
  - Healthy verified rooms contribute `?room=` and `open#` discovery links in
    per-member round-robin order under a per-room rolling 24h
    `--room-daily-cap` (default 8) that only counts genuinely new candidates and
    commits cap debits only after the pending queue is persisted. All safety
    checks and link extraction are gated on the same strict River room signature
    and privacy-gate verification (`verify_strict`), and rooms with unverified
    or inconclusive safety checks never vouch links.

```bash
atlasctl room-add <owner-key> --landing general --tags rust,chat \
    --characterization "A busy channel for Rust learners."   # --require-listed for opt-in only
atlasctl room-inspect <owner-key> [--json]                   # crawler eligibility + public text
atlasctl room-refresh [<owner-key>]    # renames, going private, opt-out, re-verification
atlasctl rooms [query] [--tag t] [--json] [--only-live] [--all]
```

For room links to map and resolve in the UI, the `river` app must be registered
with link template `/?room={resource}{path}` (`atlasctl app-set --app river ...`;
tracked in [#86](https://github.com/freenet/atlas/issues/86)). `atlas-crawler` runs `atlasctl room-refresh` and ongoing room-content safety
rechecks on the configured `--room-monitor-interval` cadence (default 3600s in
normal/daemon runs, 0s in standalone `--room-monitor`; longitudinal room
summaries remain tracked under
[#84](https://github.com/freenet/atlas/issues/84)); manual `room-add` entries
stay hidden by safe search until classified
([#87](https://github.com/freenet/atlas/issues/87)).

## Notes for integrators

- The index contract's frequent, silent re-keying (any `common/`/`contracts/` change) is exactly the failure class [freenet-core#5194](https://github.com/freenet/freenet-core/issues/5194) is meant to fix. **Atlas now publishes a pointer record — resolve it instead of pinning a key** (below).

## Stable identity: resolve the pointer, do not pin the key

Atlas's index contract re-keys on any `common/` or `contracts/` change. A build-time constant pointing at it goes stale silently, and the stale key still answers — it returns an older, frozen index rather than an error.

**That is not a hypothetical.** On 2026-08-18 this repository's own key documentation was found naming `4uasDWz1zGhT845Tkey9ai3Yo8GRXRvtVC7hX3o5tj6A` as the index id. That value derives from a *preserved legacy* WASM and was two re-keys behind. Both ids answered a GET: the stale one returned 17,209 bytes against the current 69,446.

### The author verifying key — your trust anchor

```
430b530d2089c82db23df0b6f01e3f7d04069714ad8ee48e3732280f6f31e9f8
```

Pin this 32-byte value as a constant. It is Atlas's root identity and the entire trust anchor: take it from anywhere else and you may resolve a validly-signed pointer belonging to somebody else. You can check it without trusting this file — it is the owner key from which Atlas's web-container id `771DvtPMwt2PumPyrFvsz7fpvU1gogcmb5qtS1yYEEH9` derives.

Atlas is a **single-writer** system, so this key is genuinely a root key rather than a release key: losing it makes the live Atlas permanently un-updatable.

### The pointer

| `app_id` | Points at | Pointer key (fixed, GET this) |
|---|---|---|
| `atlas.index-contract` | [`contracts/index-contract/`](contracts/index-contract/) | `BwsKx5iDhjBJGDNAPtZbbC9f6twDAUrnb2Yh1D6Wng2K` |

Derivable offline from the pointer contract's frozen code hash `8wnAPaSRY1oYZCz723fdwK6BgzL6q8ozP3buVovXnt6v` and `(author_vk ‖ app_id)`, so you need not trust the table.

The record names the index's current **code hash**; derive the contract key from that hash plus **your own params** (`root_vk ‖ slug`, `default` for the main index) — not the pointer's. That step is the one integrators get wrong.

Current record: [`pointer-records.toml`](pointer-records.toml), checked by CI on every PR (`scripts/check-pointer-freshness.sh`) — if the index WASM changes and no new record is signed, the build fails.

### How to resolve

```rust
use freenet_migrate::pointer::{resolve_app_pointer, PointerFloor, PointerOutcome};

let outcome = resolve_app_pointer(&mut io, &ATLAS_ROOT_VK, b"atlas.index-contract", floor).await?;
```

Handle **every** arm — a bare `if let Some(r) = outcome.resolved()` silently does nothing on the outcomes that carry no record, so a withdrawal, a rollback attempt and a plain timeout all become "no output". Only `NeverPublished` permits falling back to a baked-in key. Persist `outcome.next_floor()`, keyed by `(author_vk, app_id)`. Non-Rust implementers: wire format and hex test vectors are in the [pointer contract's README](https://github.com/freenet/freenet-migrate/tree/main/contracts/pointer-contract).

### What the pointer does NOT tell you

**It solves addressing only.** It tells you which code hash is current; it says nothing about whether the state under the previous key came with it. For Atlas the index is curator-published and re-published forward, so in practice it does — but that is a property of how Atlas operates, not something the pointer guarantees, and it is worth keeping the two apart.

- Depend on `atlas-common` for the wire types rather than re-deriving the index's state/summary/delta shapes by hand.
