// Regression tests for the December 2026 review of src/api, src/auth, src/http.

#include <gtest/gtest.h>

#include "api/AuthHandler.h"
#include "api/EventHandler.h"
#include "api/PresenceHandler.h"
#include "api/RoomHandler.h"
#include "auth/LocalAuth.h"
#include "auth/Permissions.h"
#include "core/Config.h"
#include "http/RequestGuard.h"
#include "store/SqliteStore.h"
#include "sync/SyncEngine.h"

#include <bsfchat/Constants.h>
#include <bsfchat/Identifiers.h>
#include <bsfchat/MatrixTypes.h>
#include <bsfchat/Permissions.h>

#include <nlohmann/json.hpp>

#include <unistd.h>

#include <atomic>
#include <filesystem>
#include <memory>
#include <regex>
#include <string>
#include <thread>
#include <vector>

using namespace bsfchat;
using json = nlohmann::json;

namespace {

std::string temp_db_path(const std::string& name) {
    return (std::filesystem::temp_directory_path() /
            ("bsfchat-review12-" + name + "-" + std::to_string(::getpid()) + ".db")).string();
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
    std::unique_ptr<RoomHandler> rooms;
    int64_t ts = 1000;

    explicit Fixture(const std::string& name) {
        db_path = temp_db_path(name);
        remove_db(db_path);
        config = Config::defaults();
        config.server_name = "test";
        store = std::make_unique<SqliteStore>(db_path);
        store->initialize();
        sync = std::make_unique<SyncEngine>(*store, config);
        rooms = std::make_unique<RoomHandler>(*store, *sync, config);

        ServerRolesContent content;
        content.roles.push_back(role(permission::role_id::kEveryone, 0,
                                     permission::kEveryoneDefault));
        content.roles.push_back(role(permission::role_id::kAdmin, 100, permission::kAllFlags));
        json j;
        to_json(j, content);
        store->set_server_state(std::string(event_type::kServerRoles), "", "@server:test",
                                j.dump());
    }

    ~Fixture() {
        rooms.reset();
        sync.reset();
        store.reset();
        remove_db(db_path);
    }

    std::string add_user(const std::string& localpart,
                         const std::vector<std::string>& extra_roles = {}) {
        std::string uid = "@" + localpart + ":test";
        store->create_user(uid, hash_password("password", 10));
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
        state(room_id, creator, event_type::kRoomType, "", json{{"type", "text"}});
        state(room_id, creator, event_type::kRoomJoinRules, "",
              json{{"join_rule", join_rule::kPublic}});
        return room_id;
    }

    void state(const std::string& room_id, const std::string& sender,
               std::string_view type, const std::string& state_key, const json& content) {
        store->insert_event(generate_event_id("test"), room_id, sender, std::string(type),
                            state_key, content.dump(), ts++);
        sync->notify_new_event();
    }

    void join_member(const std::string& room_id, const std::string& user_id) {
        store->set_membership(room_id, user_id, std::string(membership::kJoin));
        state(room_id, user_id, event_type::kRoomMember, user_id, json{{"membership", "join"}});
    }

    void set_override(const std::string& room_id, const std::string& target,
                      permission::Flags allow, permission::Flags deny = 0) {
        ChannelPermissionOverride ov;
        ov.allow = allow;
        ov.deny = deny;
        json j;
        to_json(j, ov);
        state(room_id, "@server:test", event_type::kChannelPermissions, target, j);
    }

    httplib::Response call(void (RoomHandler::*method)(const httplib::Request&,
                                                       httplib::Response&),
                           const std::string& path, const std::string& token,
                           const std::string& body = "") {
        httplib::Request req;
        req.path = path;
        req.body = body;
        req.set_header("Authorization", "Bearer " + token);
        httplib::Response res;
        ((*rooms).*method)(req, res);
        return res;
    }

};

size_t member_events(SqliteStore& store, const std::string& room_id, const std::string& user) {
    size_t n = 0;
    for (const auto& ev : store.get_room_events(room_id, 1000)) {
        if (ev.type == event_type::kRoomMember && ev.state_key == user) ++n;
    }
    return n;
}

int status_of(const httplib::Response& res) { return res.status == -1 ? 200 : res.status; }

httplib::Response send_message(EventHandler& events, const std::string& room_id,
                               const std::string& token, const std::string& txn,
                               const json& content) {
    httplib::Request req;
    req.path = "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/" + txn;
    req.body = content.dump();
    req.set_header("Authorization", "Bearer " + token);
    httplib::Response res;
    events.handle_send_event(req, res);
    return res;
}

json html_message(const std::string& body, const std::string& html) {
    return json{{"msgtype", "m.text"},
                {"body", body},
                {"format", "org.matrix.custom.html"},
                {"formatted_body", html}};
}

} // namespace

// ── The EMBED_LINKS scan ───────────────────────────────────────────────────

// It was a std::regex, which recurses per character: the largest formatted_body
// the size gate admits, all one URL, overflowed the stack and killed the
// process. Run on a std::thread because that is what an HTTP worker is.
TEST(LinkScan, ALinkAsLongAsTheSizeLimitAllowsDoesNotCrash) {
    Fixture f("longlink");
    const auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    const auto room = f.add_channel(alice, "general");
    EventHandler events(*f.store, *f.sync, f.config);

    const size_t body_max = f.config.send_limits.max_message_bytes;
    const size_t html_max = body_max * limits::kFormattedBodyMultiplier;
    const std::string scheme = "https://";
    const auto content = html_message(scheme + std::string(body_max - scheme.size(), 'a'),
                                      scheme + std::string(html_max - scheme.size(), 'a'));
    int status = 0;
    std::thread([&] {
        status = status_of(send_message(events, room, "token-alice", "t1", content));
    }).join();
    EXPECT_EQ(status, 200);
}

TEST(LinkScan, StillFindsWhatTheRegexFoundAndNothingElse) {
    Fixture f("linkscan");
    const auto admin = f.add_user("admin", {std::string(permission::role_id::kAdmin)});
    const auto bob = f.add_user("bob");
    const auto room = f.add_channel(admin, "general");
    f.join_member(room, bob);
    f.set_override(room, "role:" + std::string(permission::role_id::kEveryone), 0,
                   permission::kEmbedLinks);
    f.config.send_limits.enabled = false;
    EventHandler events(*f.store, *f.sync, f.config);

    int n = 0;
    const auto send = [&](const std::string& body) {
        return status_of(send_message(events, room, "token-bob", "t" + std::to_string(n++),
                                      json{{"msgtype", "m.text"}, {"body", body}}));
    };
    for (const char* link : {"http://a", "see https://example.org", "HTTPS://X", "xhttp://a",
                             "ftp://a http://b", "://http://c", "https://\xC3\xA9"}) {
        EXPECT_EQ(send(link), 403) << link;
    }
    for (const char* plain : {"hello", "http://", "https:// x", "https://<b>", "ftp://a",
                              "://", "http:/a", "http://\n", "ttp://a", "http://\"q"}) {
        EXPECT_EQ(send(plain), 200) << plain;
    }
}

// ── Route matching on long paths ───────────────────────────────────────────

// httplib's route regexes recurse per character too; an 8 KB path against
// /join/(.+) crashed a worker. The pre-routing guard refuses it first.
TEST(PathCap, APathOverTheCapIsRefusedBeforeRouting) {
    httplib::Request req;
    req.path = "/_matrix/client/v3/join/" + std::string(8000, 'a');
    auto refusal = refuse_long_path(req);
    ASSERT_TRUE(refusal.has_value());
    EXPECT_EQ(refusal->status, 414);

    req.path = "/" + std::string(kMaxRequestPathBytes - 1, 'a');
    EXPECT_FALSE(refuse_long_path(req).has_value());
    req.path += "a";
    EXPECT_TRUE(refuse_long_path(req).has_value());
}

// ── CORS ───────────────────────────────────────────────────────────────────

TEST(Cors, PreflightAllowsPatch) {
    httplib::Request req;
    req.set_header("Origin", "https://app.example");
    httplib::Response res;
    apply_cors_headers(req, res, {"https://app.example"});
    EXPECT_NE(res.get_header_value("Access-Control-Allow-Methods").find("PATCH"),
              std::string::npos);
}

// ── Membership writes that change nothing ──────────────────────────────────

TEST(Membership, JoiningARoomYouAreInWritesNothing) {
    Fixture f("rejoin");
    const auto admin = f.add_user("admin", {std::string(permission::role_id::kAdmin)});
    const auto bob = f.add_user("bob");
    const auto room = f.add_channel(admin, "general");
    f.join_member(room, bob);
    const auto before = member_events(*f.store, room, bob);

    for (int i = 0; i < 5; ++i) {
        auto res = f.call(&RoomHandler::handle_join, "/_matrix/client/v3/rooms/" + room + "/join",
                          "token-bob");
        ASSERT_EQ(status_of(res), 200) << res.body;
        EXPECT_EQ(json::parse(res.body).value("room_id", ""), room);
    }
    auto put = f.call(&RoomHandler::handle_set_state,
                      "/_matrix/client/v3/rooms/" + room + "/state/m.room.member/" + bob,
                      "token-bob", json{{"membership", "join"}}.dump());
    EXPECT_EQ(status_of(put), 200) << put.body;
    EXPECT_FALSE(json::parse(put.body).value("event_id", "").empty());
    EXPECT_EQ(member_events(*f.store, room, bob), before);
}

TEST(Membership, RealJoinsAreMetered) {
    Fixture f("joinlimit");
    f.config.send_limits.membership_limit = 2;
    f.rooms = std::make_unique<RoomHandler>(*f.store, *f.sync, f.config);
    const auto admin = f.add_user("admin", {std::string(permission::role_id::kAdmin)});
    const auto bob = f.add_user("bob");
    std::vector<std::string> rooms;
    for (int i = 0; i < 3; ++i) rooms.push_back(f.add_channel(admin, "c" + std::to_string(i)));

    EXPECT_EQ(status_of(f.call(&RoomHandler::handle_join,
                               "/_matrix/client/v3/rooms/" + rooms[0] + "/join", "token-bob")), 200);
    EXPECT_EQ(status_of(f.call(&RoomHandler::handle_join,
                               "/_matrix/client/v3/rooms/" + rooms[1] + "/join", "token-bob")), 200);
    // A no-op is free...
    EXPECT_EQ(status_of(f.call(&RoomHandler::handle_join,
                               "/_matrix/client/v3/rooms/" + rooms[1] + "/join", "token-bob")), 200);
    // ...and a third real join is over the budget.
    EXPECT_EQ(status_of(f.call(&RoomHandler::handle_join,
                               "/_matrix/client/v3/rooms/" + rooms[2] + "/join", "token-bob")), 429);
}

// ── Presence ───────────────────────────────────────────────────────────────

namespace {
httplib::Response put_presence(PresenceHandler& presence, const std::string& user,
                               const std::string& token, const json& body) {
    httplib::Request req;
    req.path = "/_matrix/client/v3/presence/" + user + "/status";
    req.body = body.dump();
    req.set_header("Authorization", "Bearer " + token);
    static const std::regex kPresence(R"(/_matrix/client/v3/presence/([^/]+)/status)");
    std::regex_match(req.path, req.matches, kPresence);
    httplib::Response res;
    presence.handle_put_presence(req, res);
    return res;
}
} // namespace

TEST(Presence, ARestatementIsNotNews) {
    Fixture f("presence");
    const auto admin = f.add_user("admin", {std::string(permission::role_id::kAdmin)});
    const auto bob = f.add_user("bob");
    const auto room = f.add_channel(admin, "general");
    f.join_member(room, bob);
    PresenceHandler presence(*f.store, *f.sync, f.config);

    ASSERT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "online"}})), 200);
    f.state(room, admin, event_type::kRoomTopic, "", json{{"topic", "moves the head"}});
    const auto since = f.store->get_current_stream_position();

    ASSERT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "online"}})), 200);
    EXPECT_TRUE(presence.live_for_sync({bob}, admin, since).empty())
        << "an unchanged presence was stamped as a change";

    ASSERT_EQ(status_of(put_presence(presence, bob, "token-bob",
                                     {{"presence", "online"}, {"status_msg", "busy"}})), 200);
    EXPECT_EQ(presence.live_for_sync({bob}, admin, since).size(), 1u);
}

TEST(Presence, ChangesAreMeteredAndRestatementsAreNot) {
    Fixture f("presencelimit");
    f.config.send_limits.presence_limit = 2;
    const auto bob = f.add_user("bob");
    PresenceHandler presence(*f.store, *f.sync, f.config);

    EXPECT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "online"}})), 200);
    for (int i = 0; i < 5; ++i) {
        EXPECT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "online"}})),
                  200);
    }
    EXPECT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "unavailable"}})),
              200);
    EXPECT_EQ(status_of(put_presence(presence, bob, "token-bob", {{"presence", "online"}})), 429);
}

// ── Concurrent retries of one transaction ──────────────────────────────────

TEST(Transactions, ConcurrentRetriesStoreOneMessage) {
    Fixture f("txnrace");
    const auto alice = f.add_user("alice", {std::string(permission::role_id::kAdmin)});
    const auto room = f.add_channel(alice, "general");
    f.config.send_limits.enabled = false;
    EventHandler events(*f.store, *f.sync, f.config);

    std::vector<std::string> ids(8);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < ids.size(); ++i) {
        threads.emplace_back([&, i] {
            auto res = send_message(events, room, "token-alice", "same-txn",
                                    json{{"msgtype", "m.text"}, {"body", "once"}});
            if (status_of(res) == 200) ids[i] = json::parse(res.body).value("event_id", "");
        });
    }
    for (auto& t : threads) t.join();
    for (const auto& id : ids) EXPECT_EQ(id, ids.front());
    size_t stored = 0;
    for (const auto& ev : f.store->get_room_events(room, 1000)) {
        if (ev.type == event_type::kRoomMessage) ++stored;
    }
    EXPECT_EQ(stored, 1u);
}

// ── Direct rooms ───────────────────────────────────────────────────────────

TEST(DirectRooms, ConcurrentCreatesForOnePairMakeOneRoom) {
    Fixture f("dmrace");
    f.config.send_limits.enabled = false;
    f.rooms = std::make_unique<RoomHandler>(*f.store, *f.sync, f.config);
    const auto alice = f.add_user("alice");
    const auto bob = f.add_user("bob");

    std::vector<std::string> ids(6);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < ids.size(); ++i) {
        threads.emplace_back([&, i] {
            const bool from_alice = i % 2 == 0;
            auto res = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                              from_alice ? "token-alice" : "token-bob",
                              json{{"is_direct", true},
                                   {"invite", json::array({from_alice ? bob : alice})}}
                                  .dump());
            if (status_of(res) == 200) ids[i] = json::parse(res.body).value("room_id", "");
        });
    }
    for (auto& t : threads) t.join();
    for (const auto& id : ids) {
        EXPECT_FALSE(id.empty());
        EXPECT_EQ(id, ids.front());
    }
}

TEST(DirectRooms, ADmOneSideLeftIsStillNotAnOutsidersToDelete) {
    Fixture f("dmleft");
    const auto admin = f.add_user("admin", {std::string(permission::role_id::kAdmin)});
    const auto alice = f.add_user("alice");
    const auto bob = f.add_user("bob");
    auto created = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                          "token-alice",
                          json{{"is_direct", true}, {"invite", json::array({bob})}}.dump());
    ASSERT_EQ(status_of(created), 200) << created.body;
    const auto room = json::parse(created.body).value("room_id", "");
    f.store->set_membership(room, bob, std::string(membership::kLeave));

    auto res = f.call(&RoomHandler::handle_delete_room, "/_matrix/client/v3/rooms/" + room,
                      "token-admin");
    EXPECT_EQ(status_of(res), 403) << res.body;
    EXPECT_TRUE(f.store->room_exists(room));

    // Once nobody is left in it, it is nobody's conversation.
    f.store->set_membership(room, alice, std::string(membership::kLeave));
    res = f.call(&RoomHandler::handle_delete_room, "/_matrix/client/v3/rooms/" + room,
                 "token-admin");
    EXPECT_EQ(status_of(res), 200) << res.body;
}

// ── Login: the rehash never restores an old password ───────────────────────

TEST(Login, RehashOnlyReplacesTheVerifiedHash) {
    Fixture f("rehash");
    const auto bob = f.add_user("bob");
    const auto old_hash = *f.store->get_password_hash(bob);
    f.store->update_password_hash(bob, "changed-meanwhile");
    EXPECT_FALSE(f.store->replace_password_hash_if(bob, old_hash, "rehash-of-old"));
    EXPECT_EQ(*f.store->get_password_hash(bob), "changed-meanwhile");
    EXPECT_TRUE(f.store->replace_password_hash_if(bob, "changed-meanwhile", "upgraded"));
    EXPECT_EQ(*f.store->get_password_hash(bob), "upgraded");
}

// ── Private channels made in one request ───────────────────────────────────

TEST(PrivateChannel, CreatedWithItsOverridesAndSaysSo) {
    Fixture f("private");
    // A channel builder: MANAGE_CHANNELS, not MANAGE_ROLES, not admin.
    ServerRolesContent content;
    content.roles.push_back(role(permission::role_id::kEveryone, 0, permission::kEveryoneDefault));
    content.roles.push_back(role(permission::role_id::kAdmin, 100, permission::kAllFlags));
    content.roles.push_back(role("builder", 50,
                                 permission::kEveryoneDefault | permission::kManageChannels));
    json j;
    to_json(j, content);
    f.store->set_server_state(std::string(event_type::kServerRoles), "", "@server:test",
                              j.dump());
    const auto builder = f.add_user("builder", {"builder"});
    const auto bob = f.add_user("bob");

    auto res = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                      "token-builder",
                      json{{"name", "secret"}, {"bsfchat.private", true}}.dump());
    ASSERT_EQ(status_of(res), 200) << res.body;
    const auto body = json::parse(res.body);
    EXPECT_EQ(body.value("bsfchat.private", false), true);
    const auto room = body.value("room_id", "");

    PermissionsEngine perms(*f.store, f.config);
    EXPECT_TRUE(perms.can(builder, room, permission::kViewChannel));
    EXPECT_FALSE(perms.can(bob, room, permission::kViewChannel));

    // The overrides precede every membership event, so nobody could have
    // synced the room while it was still public.
    bool seen_override = false;
    auto evs = f.store->get_room_events(room, 1000, "f");
    for (const auto& ev : evs) {
        if (ev.type == event_type::kChannelPermissions) seen_override = true;
        if (ev.type == event_type::kRoomMember) {
            EXPECT_TRUE(seen_override) << "member event before the private override";
        }
    }
    EXPECT_TRUE(seen_override);

    // Without the key nothing changes, and the reply does not claim it.
    res = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                 "token-builder", json{{"name", "open"}}.dump());
    ASSERT_EQ(status_of(res), 200);
    EXPECT_FALSE(json::parse(res.body).contains("bsfchat.private"));
    EXPECT_TRUE(perms.can(bob, json::parse(res.body).value("room_id", ""),
                          permission::kViewChannel));

    // Only channels.
    res = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                 "token-builder",
                 json{{"name", "cat"}, {"is_category", true}, {"bsfchat.private", true}}.dump());
    EXPECT_EQ(status_of(res), 400);
    res = f.call(&RoomHandler::handle_create_room, "/_matrix/client/v3/createRoom",
                 "token-builder", json{{"name", "x"}, {"bsfchat.private", "yes"}}.dump());
    EXPECT_EQ(status_of(res), 400);
}

TEST(PrivateChannel, AdvertisedInVersions) {
    Fixture f("privversions");
    AuthHandler handler(*f.store, *f.sync, f.config);
    httplib::Request req;
    req.path = "/_matrix/client/versions";
    httplib::Response res;
    handler.handle_versions(req, res);
    ASSERT_EQ(status_of(res), 200);
    const auto body = json::parse(res.body);
    EXPECT_TRUE(body["unstable_features"].value("bsfchat.private_channels", false));
    EXPECT_TRUE(body["unstable_features"].value("bsfchat.server", false));
}
