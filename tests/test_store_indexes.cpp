// The indexed edit and reaction lookups, and the v32 backfill behind them
// (audit 2026-11-15, R-7/8).
//
// find_reaction_event() used json_extract over every reaction a sender made in
// a room, and reresolve_edit_locked() used `content LIKE '%<id>%'` over every
// message in it. Both now ride columns written at insert (`relates_to`,
// `replaces`); these tests pin that the answers did not change, including for
// rows written before the column existed.

#include <gtest/gtest.h>

#include "store/EditCompaction.h"
#include "store/Migrations.h"
#include "store/SqliteStore.h"

#include <bsfchat/Constants.h>

#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <optional>
#include <set>
#include <vector>
#include <string>

using namespace bsfchat;
using json = nlohmann::json;

namespace {

std::string temp_db_path(const std::string& name) {
    return (std::filesystem::temp_directory_path() /
            ("bsfchat-indexes-" + name + "-" + std::to_string(::getpid()) + ".db")).string();
}

void remove_db(const std::string& path) {
    std::filesystem::remove(path);
    std::filesystem::remove(path + "-wal");
    std::filesystem::remove(path + "-shm");
}

void seed(SqliteStore& store) {
    store.create_user("@alice:test", "hash");
    store.create_room("!r:test", "@alice:test");
    store.set_membership("!r:test", "@alice:test", "join");
    store.insert_event("$msg", "!r:test", "@alice:test", "m.room.message", std::nullopt,
                       json{{"msgtype", "m.text"}, {"body", "hi"}}.dump(), 1);
    store.insert_event("$react", "!r:test", "@alice:test", std::string(event_type::kReaction),
                       std::nullopt,
                       json{{"m.relates_to",
                             {{"rel_type", "m.annotation"}, {"event_id", "$msg"}, {"key", "👍"}}}}
                           .dump(),
                       2);
}

} // namespace

TEST(StoreIndexes, ReactionDedupeFindsExactlyTheMatchingReaction) {
    SqliteStore store(":memory:");
    store.initialize();
    seed(store);

    EXPECT_EQ(store.find_reaction_event("!r:test", "@alice:test", "$msg", "👍").value_or(""),
              "$react");
    EXPECT_FALSE(store.find_reaction_event("!r:test", "@alice:test", "$msg", "🎉"));
    EXPECT_FALSE(store.find_reaction_event("!r:test", "@bob:test", "$msg", "👍"));
    EXPECT_FALSE(store.find_reaction_event("!other:test", "@alice:test", "$msg", "👍"));
    ASSERT_TRUE(store.redact_event("$react", "@alice:test"));
    EXPECT_FALSE(store.find_reaction_event("!r:test", "@alice:test", "$msg", "👍"))
        << "a redacted reaction must not block re-reacting";
}

TEST(StoreIndexes, V32BackfillsReactionsWrittenBeforeTheColumn) {
    const auto path = temp_db_path("v32");
    remove_db(path);
    {
        SqliteStore store(path);
        store.initialize();
        seed(store);
    }
    // Rewind to the v31 shape as far as the data goes: the column exists but
    // holds nothing, exactly what ALTER TABLE leaves on an upgraded database.
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(db, "UPDATE events SET relates_to = NULL; PRAGMA user_version = 31",
                               nullptr, nullptr, nullptr),
                  SQLITE_OK);
        sqlite3_close(db);
    }
    {
        SqliteStore store(path);
        store.initialize();
        EXPECT_EQ(store.find_reaction_event("!r:test", "@alice:test", "$msg", "👍").value_or(""),
                  "$react")
            << "a reaction from before v32 is invisible to the dedupe";
    }
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
        EXPECT_EQ(get_schema_version(db), kTargetSchemaVersion);
        sqlite3_close(db);
    }
    remove_db(path);
}

TEST(StoreIndexes, AnEditStillResolvesAndARedactedEditFallsBack) {
    SqliteStore store(":memory:");
    store.initialize();
    seed(store);
    auto edit = [&](const std::string& id, const std::string& body, int64_t ts) {
        store.insert_event(id, "!r:test", "@alice:test", "m.room.message", std::nullopt,
                           json{{"msgtype", "m.text"},
                                {"body", "* " + body},
                                {"m.new_content", {{"msgtype", "m.text"}, {"body", body}}},
                                {"m.relates_to", {{"rel_type", "m.replace"}, {"event_id", "$msg"}}}}
                               .dump(),
                           ts);
        ASSERT_TRUE(store.apply_edit("$msg", id));
    };
    edit("$e1", "first", 3);
    edit("$e2", "second", 4);
    EXPECT_EQ(store.get_edit_pointer("$msg").value_or(""), "$e2");
    // Redacting the winning edit re-resolves through reresolve_edit_locked,
    // which now finds candidates by `replaces` instead of a LIKE scan.
    ASSERT_TRUE(store.redact_event("$e2", "@alice:test"));
    EXPECT_EQ(store.get_edit_pointer("$msg").value_or(""), "$e1");
}

// ── Edit compaction (schema v34, store/EditCompaction.h) ─────────────────────
//
// A bot board edited all day was 99% of one room's events and 2.6 GB of a
// 2.9 GB database, and /messages handed every edit out at ~46 KB each.

namespace {

void insert_edit(SqliteStore& store, const std::string& id, const std::string& target,
                 const std::string& body, int64_t ts) {
    store.insert_event(id, "!r:test", "@alice:test", "m.room.message", std::nullopt,
                       json{{"msgtype", "m.text"},
                            {"body", "* " + body},
                            {"m.new_content", {{"msgtype", "m.text"}, {"body", body}}},
                            {"m.relates_to", {{"rel_type", "m.replace"}, {"event_id", target}}}}
                           .dump(),
                       ts);
}

// Events (ids) /messages would return, newest first, paging all the way back.
std::vector<std::string> history_ids(SqliteStore& store, int limit) {
    std::vector<std::string> out;
    std::optional<std::string> from;
    for (int guard = 0; guard < 1000; ++guard) {
        auto [events, next] = store.get_room_events_paginated("!r:test", limit, "b", from);
        for (const auto& e : events) out.push_back(e.event_id);
        if (!next) break;
        from = "s" + std::to_string(*next);
    }
    return out;
}

int count(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    EXPECT_EQ(sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr), SQLITE_OK) << sql;
    int n = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) n = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return n;
}

constexpr int kKept = edit_compaction::kKeptEditVersions;

} // namespace

TEST(EditCompaction, AnEditKeepsTheNewestVersionsAndTombstonesTheRest) {
    const auto path = temp_db_path("compact-live");
    remove_db(path);
    const int edits = kKept + 15;
    {
        SqliteStore store(path);
        store.initialize();
        seed(store);
        for (int i = 1; i <= edits; ++i) {
            const auto id = "$e" + std::to_string(i);
            insert_edit(store, id, "$msg", "v" + std::to_string(i), 10 + i);
            ASSERT_TRUE(store.apply_edit("$msg", id));
        }
        EXPECT_EQ(store.get_edit_pointer("$msg").value_or(""), "$e" + std::to_string(edits));
        // The message still reads as its newest version.
        auto ev = store.get_event_by_id("$msg");
        ASSERT_TRUE(ev);
        EXPECT_EQ(ev->content.data.value("body", ""), "v" + std::to_string(edits));
    }
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE replaces = '$msg' AND redacted_by IS NULL"),
              kKept);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE replaces = '$msg' "
                        "AND redacted_by = '@alice:test'"),
              edits - kKept);
    // The kept ones are the newest; the tombstones keep their relation and
    // nothing else, the same shape a redacted edit has.
    EXPECT_EQ(count(db, "SELECT MIN(stream_position) FROM events WHERE replaces = '$msg' "
                        "AND redacted_by IS NULL") >
                  count(db, "SELECT MAX(stream_position) FROM events WHERE replaces = '$msg' "
                            "AND redacted_by IS NOT NULL"),
              true);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE replaces = '$msg' "
                        "AND redacted_by IS NOT NULL AND content = "
                        "'{\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$msg\"}}'"),
              edits - kKept);
    // And the lookup apply_edit makes on every edit rides the partial index.
    sqlite3_stmt* plan = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db,
                                 "EXPLAIN QUERY PLAN SELECT e.event_id FROM events e "
                                 " WHERE e.replaces = ?1 AND e.redacted_by IS NULL "
                                 " ORDER BY e.stream_position DESC LIMIT -1 OFFSET 9",
                                 -1, &plan, nullptr),
              SQLITE_OK);
    std::string detail;
    while (sqlite3_step(plan) == SQLITE_ROW) {
        detail += reinterpret_cast<const char*>(sqlite3_column_text(plan, 3));
        detail += "\n";
    }
    sqlite3_finalize(plan);
    EXPECT_NE(detail.find("idx_events_live_edits"), std::string::npos) << detail;
    sqlite3_close(db);
    remove_db(path);
}

TEST(EditCompaction, HistoryLeavesOutTombstonedEditsButKeepsEverythingElse) {
    SqliteStore store(":memory:");
    store.initialize();
    seed(store);  // $msg (pos 1), $react
    const int edits = kKept + 40;
    for (int i = 1; i <= edits; ++i) {
        const auto id = "$e" + std::to_string(i);
        insert_edit(store, id, "$msg", "v" + std::to_string(i), 10 + i);
        ASSERT_TRUE(store.apply_edit("$msg", id));
        if (i % 20 == 0) {
            store.insert_event("$m" + std::to_string(i), "!r:test", "@alice:test",
                               "m.room.message", std::nullopt,
                               json{{"msgtype", "m.text"}, {"body", "real"}}.dump(), 10 + i);
        }
    }
    // A user's own redaction of a message: still a row (a tombstone the client
    // draws as "message deleted"), so still in history.
    store.insert_event("$gone", "!r:test", "@alice:test", "m.room.message", std::nullopt,
                       json{{"msgtype", "m.text"}, {"body", "oops"}}.dump(), 999);
    ASSERT_TRUE(store.redact_event("$gone", "@alice:test"));

    // Small pages, so the filter has to hold across page boundaries too.
    const auto ids = history_ids(store, 7);
    auto has = [&](const std::string& id) {
        return std::find(ids.begin(), ids.end(), id) != ids.end();
    };
    EXPECT_TRUE(has("$msg"));
    EXPECT_TRUE(has("$react"));
    EXPECT_TRUE(has("$gone"));
    EXPECT_TRUE(has("$m20"));
    EXPECT_TRUE(has("$m40"));
    for (int i = 1; i <= edits; ++i) {
        const auto id = "$e" + std::to_string(i);
        EXPECT_EQ(has(id), i > edits - kKept) << id;
    }
    // Nothing twice, nothing skipped: 1 msg + 1 reaction + 2 real + kept edits + $gone.
    EXPECT_EQ(ids.size(), static_cast<size_t>(1 + 1 + 2 + kKept + 1));
    std::set<std::string> unique(ids.begin(), ids.end());
    EXPECT_EQ(unique.size(), ids.size());
}

TEST(EditCompaction, RedactingTheWinnerFallsBackToTheNewestKeptEdit) {
    SqliteStore store(":memory:");
    store.initialize();
    seed(store);
    const int edits = kKept + 5;
    for (int i = 1; i <= edits; ++i) {
        const auto id = "$e" + std::to_string(i);
        insert_edit(store, id, "$msg", "v" + std::to_string(i), 10 + i);
        ASSERT_TRUE(store.apply_edit("$msg", id));
    }
    ASSERT_TRUE(store.redact_event("$e" + std::to_string(edits), "@alice:test"));
    EXPECT_EQ(store.get_edit_pointer("$msg").value_or(""), "$e" + std::to_string(edits - 1));
    // Redact every kept edit and the message reads as its original text: a
    // tombstone is never resurrected as the winner.
    for (int i = edits - 1; i > edits - kKept; --i) {
        ASSERT_TRUE(store.redact_event("$e" + std::to_string(i), "@alice:test"));
    }
    EXPECT_FALSE(store.get_edit_pointer("$msg"));
    auto ev = store.get_event_by_id("$msg");
    ASSERT_TRUE(ev);
    EXPECT_EQ(ev->content.data.value("body", ""), "hi");
}

TEST(EditCompaction, MigrationV34CompactsTheBacklogAndSparesTheWinner) {
    const auto path = temp_db_path("v34");
    remove_db(path);
    const int edits = kKept + 30;
    {
        SqliteStore store(path);
        store.initialize();
        seed(store);
    }
    // Write the backlog the way a v33 server did: every edit live, the target
    // pointing at the newest, no index. Raw SQL, because the v34 store would
    // compact as it went.
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(db, "DROP INDEX idx_events_live_edits; PRAGMA user_version = 33",
                               nullptr, nullptr, nullptr),
                  SQLITE_OK);
        sqlite3_close(db);
    }
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
        int64_t pos = count(db, "SELECT MAX(stream_position) FROM events");
        for (int i = 1; i <= edits; ++i) {
            const auto id = "$e" + std::to_string(i);
            const auto content =
                json{{"msgtype", "m.text"},
                     {"body", "* v" + std::to_string(i)},
                     {"m.new_content", {{"msgtype", "m.text"}, {"body", "v" + std::to_string(i)}}},
                     {"m.relates_to", {{"rel_type", "m.replace"}, {"event_id", "$msg"}}}}
                    .dump();
            const auto sql =
                "INSERT INTO events (event_id, room_id, sender, event_type, content, "
                "origin_server_ts, stream_position, replaces) VALUES ('" + id +
                "', '!r:test', '@alice:test', 'm.room.message', '" + content + "', " +
                std::to_string(10 + i) + ", " + std::to_string(++pos) + ", '$msg')";
            ASSERT_EQ(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK) << sql;
        }
        // The winner is deliberately NOT among the newest: whatever left a
        // pointer there, the migration must never tombstone the version the
        // message is showing.
        ASSERT_EQ(sqlite3_exec(db, "UPDATE events SET edited_by = '$e3' WHERE event_id = '$msg'",
                               nullptr, nullptr, nullptr),
                  SQLITE_OK);
        sqlite3_close(db);
    }
    {
        SqliteStore store(path);
        store.initialize();
        EXPECT_EQ(store.get_edit_pointer("$msg").value_or(""), "$e3");
        auto ev = store.get_event_by_id("$msg");
        ASSERT_TRUE(ev);
        EXPECT_EQ(ev->content.data.value("body", ""), "v3");
    }
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path.c_str(), &db), SQLITE_OK);
    EXPECT_EQ(get_schema_version(db), kTargetSchemaVersion);
    // The newest kKept by position, plus the winner outside that window.
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE replaces = '$msg' AND redacted_by IS NULL"),
              kKept + 1);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE event_id = '$e3' AND redacted_by IS NULL"),
              1);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM events WHERE replaces = '$msg' "
                        "AND redacted_by IS NOT NULL"),
              edits - kKept - 1);
    EXPECT_EQ(count(db, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_events_live_edits'"), 1);
    sqlite3_close(db);
    remove_db(path);
}
