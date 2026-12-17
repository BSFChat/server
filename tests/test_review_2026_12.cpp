// Regression tests for the December 2026 review of src/api, src/auth, src/http.

#include <gtest/gtest.h>

#include "api/EventHandler.h"
#include "api/RoomHandler.h"
#include "auth/LocalAuth.h"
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
