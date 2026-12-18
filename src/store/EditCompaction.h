#pragma once

// How many versions of an edited message the server keeps.
//
// ── The incident (2026-12-18) ────────────────────────────────────────────
//
// Scrolling up a channel was slow, and only in one channel. An integration
// bot keeps a live status board as ONE message and edits it every couple of
// minutes. Every edit is a full m.replace event carrying the whole board in
// four text fields (body and formatted_body, in the fallback and in
// m.new_content), about 46 KB, so after three months the production database
// held 60,013 edits of that single message: 2.6 GB of a 2.9 GB file. The
// newest 2,000 events in the room held 20 visible messages.
//
// None of those edits is ever a row in anybody's timeline. The server already
// serves the original with the WINNING edit folded in (kEditJoin in
// SqliteStore.cpp), so a superseded edit is only good for "Show edit history".
// But /messages handed every one of them out, so each 100-event history page
// was ~4.6 MB of JSON for zero or one visible message, and the client's
// scroll-up fill (client util/HistoryFill.h) fetched ten of them, one after
// another, before it showed anything.
//
// ── The rule ─────────────────────────────────────────────────────────────
//
// Each edited message keeps its newest kKeptEditVersions replacement events
// intact; older ones are tombstoned the way a redaction tombstones an edit:
// the row, its id, its stream position and its m.replace relation survive,
// the text does not, and redacted_by is the edit's own sender (the author
// superseded it). /messages does not hand tombstoned edits out at all
// (SqliteStore::get_room_events_paginated), so a page is a page of messages.
//
// Ten is far deeper than anyone edits a message by hand, so "Show edit
// history" is unchanged for people. A bot board keeps its last ten versions.
//
// What is given up: redacting the winning edit falls back to the newest
// SURVIVING edit (reresolve_edit_locked), which for a message edited more than
// ten times is now the oldest kept one, not the one before it. If all kept
// edits are redacted the message shows its original text.
//
// Applied in two places, which must agree, hence the shared SQL below:
//   * SqliteStore::apply_edit, each time an edit lands (one message's edits);
//   * migrate_v34, once, for everything written before the rule existed.

namespace bsfchat::edit_compaction {

inline constexpr int kKeptEditVersions = 10;

// The tombstone, as an UPDATE's SET list over `events`. The relation is
// rebuilt from the row's own `replaces` column, exactly as redact_event() and
// migrate_v23 do, so a client still recognises the empty row as an edit.
inline constexpr const char* kTombstoneSet =
    "content = json_object('m.relates_to', "
    "                      json_object('rel_type', 'm.replace', 'event_id', replaces)), "
    "edited_by = NULL, redacted_by = sender";

} // namespace bsfchat::edit_compaction
