// Storage / sync review, December 2026: typing that stopped, typing-only rooms
// and their counts, the shown-rooms record under a parked poll, shutdown of a
// parked poll, server-wide name/icon/screen-share state, the join read marker,
// the unread cap, media grants of redacted edits, transaction pruning and the
// current-state query plan.

#include <gtest/gtest.h>

#include "api/RoomHandler.h"
#include "api/SyncHandler.h"
#include "api/TypingHandler.h"
#include "auth/LocalAuth.h"
#include "auth/MediaAccess.h"
#include "auth/Permissions.h"
#include "core/Config.h"
#include "store/SqliteStore.h"
#include "sync/SyncEngine.h"

#include <bsfchat/Constants.h>
#include <bsfchat/Identifiers.h>
#include <bsfchat/MatrixTypes.h>
#include <bsfchat/Permissions.h>

#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <regex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace bsfchat;
using json = nlohmann::json;

namespace {

std::string temp_db_path(const std::string& name) {
    return (std::filesystem::temp_directory_path() /
            ("bsfchat-storefix-" + name + "-" + std::to_string(::getpid()) + ".db"))
        .string();
}

void remove_db(const std::string& path) {
    std::filesystem::remove(path);
    std::filesystem::remove(path + "-wal");
    std::filesystem::remove(path + "-shm");
}

ServerRole role(const std::string& id, int position, permission::Flags flags) {
    ServerRole r;
    r.id = id;
    r.name = id;
    r.position = position;
    r.permissions = flags;
    return r;
}

struct Fixture {
    std::string db_path;
    Config config;
    std::unique_ptr<SqliteStore> store;
    std::unique_ptr<SyncEngine> sync;
    int64_t ts = 1000;

    explicit Fixture(const std::string& name) {
        db_path = temp_db_path(name);
        remove_db(db_path);
        config = Config::defaults();
        config.server_name = "test";
        open();
        ServerRolesContent content;
        content.roles.push_back(role(permission::role_id::kEveryone, 0,
                                     permission::kEveryoneDefault));
        content.roles.push_back(role(permission::role_id::kAdmin, 100, permission::kAllFlags));
        json j;
        to_json(j, content);
        store->set_server_state(std::string(event_type::kServerRoles), "", "@server:test",
                                j.dump());
    }

    void open() {
        store = std::make_unique<SqliteStore>(db_path);
        store->initialize();
        sync = std::make_unique<SyncEngine>(*store, config);
    }
    void close() {
        sync.reset();
        store.reset();
    }

    ~Fixture() {
        close();
        remove_db(db_path);
    }

    std::string add_user(const std::string& localpart,
                         const std::vector<std::string>& extra_roles = {}) {
        std::string uid = "@" + localpart + ":test";
        store->create_user(uid, hash_password("password", 4));
        store->store_access_token("token-" + localpart, uid, "dev");
        MemberRolesContent c;
        c.role_ids = {std::string(permission::role_id::kEveryone)};
        for (const auto& r : extra_roles) c.role_ids.push_back(r);
        json j;
        to_json(j, c);
        store->set_server_state(std::string(event_type::kMemberRoles), uid, "@server:test",
                                j.dump());
        return uid;
    }

    std::string add_channel(const std::string& creator, const std::string& name) {
        auto room_id = generate_room_id("test");
        store->create_room(room_id, creator);
        store->set_membership(room_id, creator, std::string(membership::kJoin));
        state(room_id, creator, event_type::kRoomCreate, "", json{{"creator", creator}});
        state(room_id, creator, event_type::kRoomMember, creator, json{{"membership", "join"}});
        state(room_id, creator, event_type::kRoomName, "", json{{"name", name}});
        state(room_id, creator, event_type::kRoomJoinRules, "", json{{"join_rule", "public"}});
        state(room_id, creator, event_type::kRoomType, "", json{{"type", "text"}});
        return room_id;
    }

    std::string state(const std::string& room_id, const std::string& sender,
                      std::string_view type, const std::string& state_key, const json& content) {
        auto id = generate_event_id("test");
        store->insert_event(id, room_id, sender, std::string(type), state_key, content.dump(),
                            ts++);
        sync->notify_new_event();
        return id;
    }

    void join_member(const std::string& room_id, const std::string& user_id) {
        store->set_membership(room_id, user_id, std::string(membership::kJoin));
        state(room_id, user_id, event_type::kRoomMember, user_id, json{{"membership", "join"}});
    }

    void deny_view(const std::string& room_id, const std::string& user_id) {
        ChannelPermissionOverride ov;
        ov.deny = permission::kViewChannel;
        json j;
        to_json(j, ov);
        state(room_id, "@server:test", event_type::kChannelPermissions, "user:" + user_id, j);
    }

    std::string say(const std::string& room_id, const std::string& sender,
                    const std::string& body) {
        auto id = generate_event_id("test");
        store->insert_event(id, room_id, sender, std::string(event_type::kRoomMessage),
                            std::nullopt, json{{"msgtype", "m.text"}, {"body", body}}.dump(),
                            ts++);
        sync->notify_new_event();
        return id;
    }

    std::string token_now(const std::string& user_id) {
        return sync->handle_sync(user_id, "", 0).next_batch;
    }
};

bool state_has(const SyncResponse& r, const std::string& room_id, std::string_view type) {
    auto it = r.rooms.join.find(room_id);
    if (it == r.rooms.join.end()) return false;
    for (const auto& ev : it->second.state.events) {
        if (ev.type == type) return true;
    }
    return false;
}

// Every bsfchat.server.info in the state sections of a response.
std::vector<RoomEvent> server_info_in_state(const SyncResponse& r) {
    std::vector<RoomEvent> out;
    for (const auto& [room_id, joined] : r.rooms.join) {
        (void)room_id;
        for (const auto& ev : joined.state.events) {
            if (ev.type == event_type::kServerInfo) out.push_back(ev);
        }
    }
    return out;
}

} // namespace

// ── Typing: an emptied list is said once; a typing-only room keeps counts ───

TEST(TypingStopped, AnEmptiedListIsSentOnceAndATypingOnlyRoomCarriesCounts) {
    Fixture f("typing-stop");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto room = f.add_channel(alice, "general");
    f.join_member(room, bob);
    TypingHandler typing(*f.store, *f.sync, f.config);
    SyncHandler handler(*f.store, *f.sync, f.config);
    handler.set_typing_handler(&typing);

    f.say(room, bob, "unread for alice");

    auto set_typing = [&](bool on) {
        static const std::regex re(R"(/_matrix/client/v3/rooms/([^/]+)/typing/(.+))");
        httplib::Request req;
        req.path = "/_matrix/client/v3/rooms/" + room + "/typing/" + bob;
        req.body = json{{"typing", on}, {"timeout", 30000}}.dump();
        req.set_header("Authorization", "Bearer token-bob");
        ASSERT_TRUE(std::regex_match(req.path, req.matches, re));
        httplib::Response res;
        typing.handle_typing(req, res);
        ASSERT_TRUE(res.status == -1 || res.status == 200) << res.status << " " << res.body;
    };
    std::string since = f.token_now(alice);
    auto poll = [&] {
        httplib::Request req;
        req.path = "/_matrix/client/v3/sync";
        req.params.emplace("since", since);
        req.params.emplace("timeout", "0");
        req.set_header("Authorization", "Bearer token-alice");
        httplib::Response res;
        handler.handle_sync(req, res);
        auto body = json::parse(res.body);
        since = body.value("next_batch", since);
        return body;
    };
    auto typing_events = [&](const json& body) {
        std::vector<json> out;
        auto rooms = body.value("rooms", json::object()).value("join", json::object());
        if (!rooms.contains(room)) return out;
        for (const auto& ev : rooms[room].value("ephemeral", json::object())
                                  .value("events", json::array())) {
            if (ev.value("type", "") == "m.typing") out.push_back(ev["content"]["user_ids"]);
        }
        return out;
    };

    set_typing(true);
    auto first = poll();
    auto events = typing_events(first);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0], json::array({bob}));
    // Typing-only: no timeline in this room since the token, and the badge
    // must not read as zero.
    auto& r = first["rooms"]["join"][room];
    ASSERT_TRUE(r.contains("unread_notifications")) << r.dump();
    EXPECT_EQ(r["unread_notifications"].value("notification_count", -1), 1);

    set_typing(false);
    auto stopped = typing_events(poll());
    ASSERT_EQ(stopped.size(), 1u) << "no m.typing when the list went empty";
    EXPECT_TRUE(stopped[0].is_array() && stopped[0].empty());

    EXPECT_TRUE(typing_events(poll()).empty()) << "the empty list is said once, not every poll";
}

// ── The shown-rooms record survives a parked poll's discarded re-scans ─────

TEST(ShownRecord, ARoleGrantDuringALongParkedPollIsStillRestated) {
    Fixture f("shown-parked");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto room = f.add_channel(alice, "staff");
    f.join_member(room, bob);
    f.deny_view(room, bob);
    const auto since = f.token_now(bob);

    SyncResult result;
    std::thread poller([&] { result = f.sync->handle_sync_full(bob, since, 5000); });
    // Each wake re-scans and finds nothing bob may see. Those scans used to be
    // recorded, and six of them evicted the record `since` is diffed against.
    for (int i = 0; i < 6; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        f.say(room, alice, "hidden " + std::to_string(i));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    MemberRolesContent c;
    c.role_ids = {std::string(permission::role_id::kEveryone),
                  std::string(permission::role_id::kAdmin)};
    json j;
    to_json(j, c);
    f.store->set_server_state(std::string(event_type::kMemberRoles), bob, "@server:test",
                              j.dump());
    f.say(room, alice, "after the grant");
    poller.join();

    EXPECT_TRUE(state_has(result.response, room, event_type::kRoomName))
        << "the room bob gained arrived without its state";
}

// ── shutdown() releases a parked poll ───────────────────────────────────────

TEST(SyncShutdown, AParkedPollReturnsAtOnce) {
    Fixture f("shutdown");
    auto alice = f.add_user("alice");
    f.add_channel(alice, "general");
    const auto since = f.token_now(alice);
    std::atomic<bool> done{false};
    const auto start = std::chrono::steady_clock::now();
    std::thread poller([&] {
        f.sync->handle_sync(alice, since, 25000);
        done = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    f.sync->shutdown();
    poller.join();
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
    // And nothing parks afterwards.
    const auto again = std::chrono::steady_clock::now();
    f.sync->handle_sync(alice, since, 25000);
    EXPECT_LT(std::chrono::steady_clock::now() - again, std::chrono::seconds(5));
}

// ── Server name/icon and screen-share caps are server-wide ──────────────────

TEST(ServerWideState, InitialSyncCarriesOnlyTheLatestCopyFromAnyRoom) {
    Fixture f("sw-initial");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto lobby = f.add_channel(alice, "lobby");
    f.join_member(lobby, bob);
    auto staff = f.add_channel(alice, "staff");  // bob is not in it

    f.state(lobby, alice, event_type::kServerInfo, "", json{{"name", "Old"}});
    f.state(staff, alice, event_type::kServerInfo, "", json{{"name", "New"}});

    for (const auto& who : {alice, bob}) {
        auto r = f.sync->handle_sync(who, "", 0);
        auto copies = server_info_in_state(r);
        ASSERT_EQ(copies.size(), 1u) << who;
        EXPECT_EQ(copies[0].content.data.value("name", ""), "New") << who;
    }
}

TEST(ServerWideState, AWriteInARoomTheReaderCannotSeeStillReachesThem) {
    Fixture f("sw-incremental");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto lobby = f.add_channel(alice, "lobby");
    f.join_member(lobby, bob);
    auto staff = f.add_channel(alice, "staff");
    f.join_member(staff, bob);
    f.deny_view(staff, bob);
    f.say(lobby, alice, "unread");
    const auto since = f.token_now(bob);

    f.state(staff, alice, event_type::kServerScreenShare, "", json{{"max_fps", 15}});
    auto r = f.sync->handle_sync(bob, since, 0);
    ASSERT_TRUE(r.rooms.join.count(lobby));
    EXPECT_FALSE(r.rooms.join.count(staff));
    ASSERT_TRUE(state_has(r, lobby, event_type::kServerScreenShare));
    EXPECT_EQ(r.rooms.join[lobby].unread_count.value_or(-1), 1)
        << "the room it rides in lost its counts";

    // Once.
    auto again = f.sync->handle_sync(bob, r.next_batch, 0);
    EXPECT_FALSE(state_has(again, lobby, event_type::kServerScreenShare));

    // And it wakes a parked poll.
    std::thread writer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        f.state(staff, alice, event_type::kServerScreenShare, "", json{{"max_fps", 30}});
    });
    const auto start = std::chrono::steady_clock::now();
    auto woken = f.sync->handle_sync(bob, again.next_batch, 10000);
    writer.join();
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
    EXPECT_TRUE(state_has(woken, lobby, event_type::kServerScreenShare));
}

TEST(ServerWideState, SurvivesTheRoomAndIsBackfilledOnAnOldDatabase) {
    Fixture f("sw-persist");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto lobby = f.add_channel(alice, "lobby");
    auto staff = f.add_channel(alice, "staff");
    f.state(lobby, alice, event_type::kServerInfo, "", json{{"name", "Old"}});
    f.state(staff, alice, event_type::kServerInfo, "", json{{"name", "New"}});

    // A database written before the copy was recorded.
    f.close();
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(f.db_path.c_str(), &db), SQLITE_OK);
        sqlite3_exec(db,
                     "DELETE FROM server_meta WHERE key LIKE 'server_wide_state.%';"
                     "DELETE FROM server_state WHERE event_type = 'bsfchat.server.info';",
                     nullptr, nullptr, nullptr);
        sqlite3_close(db);
    }
    f.open();
    auto state = f.store->get_server_wide_state();
    ASSERT_EQ(state.size(), 1u);
    EXPECT_EQ(state[0].event.content.data.value("name", ""), "New");

    f.store->delete_room(staff);
    f.close();
    f.open();
    state = f.store->get_server_wide_state();
    ASSERT_EQ(state.size(), 1u);
    EXPECT_EQ(state[0].event.content.data.value("name", ""), "New")
        << "deleting the room took the server's name with it";
}

TEST(ServerWideState, TheCurrentIconIsReadableByEveryMember) {
    Fixture f("sw-icon");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto staff = f.add_channel(alice, "staff");  // bob is not in it
    const std::string media_id = "0123456789abcdef0123456789abcdef";
    f.store->insert_media(media_id, alice, "image/png", "icon.png", 3, "/dev/null");
    const std::string mxc = "mxc://test/" + media_id;
    MediaAccess access(*f.store, f.config);
    EXPECT_FALSE(access.may_read_uri(bob, mxc));
    f.state(staff, alice, event_type::kServerInfo, "", json{{"name", "S"}, {"avatar", mxc}});
    EXPECT_TRUE(access.may_read_uri(bob, mxc));
}

// ── /join marks what is already there as read ───────────────────────────────

TEST(JoinReadMarker, AJoinStartsWithNothingUnreadAndARejoinChangesNothing) {
    Fixture f("join-marker");
    auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    auto bob = f.add_user("bob");
    auto room = f.add_channel(alice, "general");
    for (int i = 0; i < 5; ++i) f.say(room, alice, "history " + std::to_string(i));
    RoomHandler rooms(*f.store, *f.sync, f.config);
    auto join = [&] {
        httplib::Request req;
        req.path = "/_matrix/client/v3/rooms/" + room + "/join";
        req.set_header("Authorization", "Bearer token-bob");
        httplib::Response res;
        rooms.handle_join(req, res);
        return res.status;
    };
    auto status = join();
    ASSERT_TRUE(status == -1 || status == 200) << status;
    EXPECT_EQ(f.store->count_unread(bob, room), 0);
    f.say(room, alice, "new");
    status = join();
    ASSERT_TRUE(status == -1 || status == 200) << status;
    EXPECT_EQ(f.store->count_unread(bob, room), 1) << "a repeated join marked unread as read";
}

// ── count_unread stops at its cap ───────────────────────────────────────────

TEST(UnreadCap, CountingStopsAtTheCap) {
    Fixture f("unread-cap");
    auto alice = f.add_user("alice");
    auto bob = f.add_user("bob");
    auto room = f.add_channel(alice, "general");
    f.join_member(room, bob);
    for (int i = 0; i < SqliteStore::kUnreadCountCap + 5; ++i) f.say(room, alice, "m");
    EXPECT_EQ(f.store->count_unread(bob, room), SqliteStore::kUnreadCountCap);
}

// ── Redacting a message drops its edits' media grants too ───────────────────

TEST(RedactionMediaRefs, AnEditsGrantGoesWithTheMessage) {
    Fixture f("redact-refs");
    auto alice = f.add_user("alice");
    auto room = f.add_channel(alice, "general");
    const std::string media_id = "abcdef0123456789abcdef0123456789";
    f.store->insert_media(media_id, alice, "image/png", "a.png", 3, "/dev/null");
    const std::string mxc = "mxc://test/" + media_id;
    auto original = f.say(room, alice, "text");
    json edit = {{"msgtype", "m.image"},
                 {"body", "* img"},
                 {"url", mxc},
                 {"m.new_content", {{"msgtype", "m.image"}, {"body", "img"}, {"url", mxc}}},
                 {"m.relates_to", {{"rel_type", "m.replace"}, {"event_id", original}}}};
    insert_event_vetted(*f.store, f.config, generate_event_id("test"), room, alice,
                        std::string(event_type::kRoomMessage), std::nullopt, edit.dump(),
                        f.ts++);
    ASSERT_FALSE(f.store->get_media_rooms(mxc).empty()) << "fixture: the edit bound nothing";
    ASSERT_TRUE(f.store->redact_event(original, generate_event_id("test")));
    EXPECT_TRUE(f.store->get_media_rooms(mxc).empty())
        << "the redacted edit still grants the object";
}

// ── Old retry-dedup records are pruned ──────────────────────────────────────

TEST(TransactionPrune, RecordsPastRetentionGoAtStartup) {
    Fixture f("txn-prune");
    auto alice = f.add_user("alice");
    auto room = f.add_channel(alice, "general");
    SqliteStore::TransactionKey old_key{alice, "dev", room, "old"};
    SqliteStore::TransactionKey new_key{alice, "dev", room, "new"};
    f.store->record_transaction(old_key, "$old");
    f.store->record_transaction(new_key, "$new");
    f.close();
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(f.db_path.c_str(), &db), SQLITE_OK);
        sqlite3_exec(db, "UPDATE event_transactions SET created_at = 1 WHERE txn_id = 'old'",
                     nullptr, nullptr, nullptr);
        sqlite3_close(db);
    }
    f.open();
    EXPECT_FALSE(f.store->get_transaction_event(old_key));
    EXPECT_EQ(f.store->get_transaction_event(new_key).value_or(""), "$new");
}

// ── Current state reads probe, not walk ─────────────────────────────────────

TEST(StateQueryPlan, CurrentStateDoesNotScanTheRoomsMessages) {
    Fixture f("state-plan");
    auto alice = f.add_user("alice");
    auto busy = f.add_channel(alice, "busy");
    auto quiet = f.add_channel(alice, "quiet");
    for (int i = 0; i < 10000; ++i) f.say(busy, alice, "m");
    auto time_of = [&](const std::string& room) {
        const auto start = std::chrono::steady_clock::now();
        for (int i = 0; i < 30; ++i) {
            auto state = f.store->get_state_events(room);
            EXPECT_TRUE(std::any_of(state.begin(), state.end(), [](const RoomEvent& e) {
                return e.type == event_type::kRoomName;
            }));
        }
        return std::chrono::steady_clock::now() - start;
    };
    time_of(busy);  // warm
    const auto quiet_t = time_of(quiet);
    const auto busy_t = time_of(busy);
    // Same state, 10k more messages. Walking them made the busy room's read
    // tens of times slower; a probe per state key makes them about equal.
    EXPECT_LT(busy_t, quiet_t * 8 + std::chrono::milliseconds(5));
}
