#include "api/SyncHandler.h"
#include "api/TypingHandler.h"
#include "api/PresenceHandler.h"
#include "auth/Permissions.h"
#include "auth/RoomVisibility.h"
#include "core/Config.h"
#include "http/JsonIo.h"
#include "http/Middleware.h"
#include "http/RateLimitResponse.h"
#include "store/SqliteStore.h"
#include "sync/SyncEngine.h"

#include <algorithm>
#include <chrono>
#include <functional>
#include <optional>
#include <set>

#include <bsfchat/Constants.h>
#include <bsfchat/ErrorCodes.h>
#include <bsfchat/MatrixTypes.h>
#include <bsfchat/Permissions.h>

#include <nlohmann/json.hpp>

namespace bsfchat {

using json = nlohmann::json;

SyncHandler::SyncHandler(SqliteStore& store, SyncEngine& sync_engine, const Config& config)
    : store_(store), sync_engine_(sync_engine), config_(config) {}

namespace {
// Bounds on the restate cache. Far above any real deployment's account count
// and number of distinct visibility profiles; past them the cache is simply
// cleared and refilled, so a flood of accounts costs recomputation, not RAM.
constexpr size_t kMaxCachedUsers = 8192;
constexpr size_t kMaxCachedDevices = 16384;
constexpr size_t kMaxCachedRoomSets = 256;

// Which device is polling: a digest of its access token, never the token
// itself (it is kept in long-lived maps). Every signed-in device has its own
// token, so this tells two devices of one account apart without a store
// lookup. Empty when there is no bearer token, which cannot get this far.
std::string device_key_of(const httplib::Request& req) {
    auto token = extract_access_token(req.get_header_value("Authorization"));
    if (!token) return {};
    return std::to_string(std::hash<std::string>{}(*token));
}
} // namespace

SyncHandler::RoomList SyncHandler::visible_rooms_for(const std::string& user_id,
                                                     PermissionsEngine& perms) {
    // Sampled BEFORE computing. A write that lands while we compute bumps the
    // generation past this value, so whatever we cache below is discarded by
    // the next caller rather than trusted.
    const uint64_t generation = store_.visibility_generation();
    {
        std::lock_guard lock(restate_mutex_);
        if (restate_generation_ != generation) {
            visible_rooms_cache_.clear();
            peers_cache_.clear();
            restate_generation_ = generation;
        }
        auto it = visible_rooms_cache_.find(user_id);
        if (it != visible_rooms_cache_.end()) return it->second;
    }
    auto rooms = std::make_shared<const std::vector<std::string>>(
        visible_joined_rooms(store_, perms, user_id));
    std::lock_guard lock(restate_mutex_);
    if (restate_generation_ == generation && store_.visibility_generation() == generation) {
        if (visible_rooms_cache_.size() >= kMaxCachedUsers) visible_rooms_cache_.clear();
        visible_rooms_cache_[user_id] = rooms;
    }
    return rooms;
}

SyncHandler::RoomList SyncHandler::peers_of(const RoomList& rooms) {
    std::vector<std::string> key = *rooms;
    std::sort(key.begin(), key.end());
    const uint64_t generation = store_.visibility_generation();
    {
        std::lock_guard lock(restate_mutex_);
        if (restate_generation_ == generation) {
            auto it = peers_cache_.find(key);
            if (it != peers_cache_.end()) return it->second;
        }
    }
    auto peers = std::make_shared<const std::vector<std::string>>(
        store_.get_joined_members_of_rooms(key));
    std::lock_guard lock(restate_mutex_);
    if (restate_generation_ == generation && store_.visibility_generation() == generation) {
        if (peers_cache_.size() >= kMaxCachedRoomSets) peers_cache_.clear();
        peers_cache_[std::move(key)] = peers;
    }
    return peers;
}

void SyncHandler::handle_sync(const httplib::Request& req, httplib::Response& res) {
    auto user_id = authenticate(store_, req.get_header_value("Authorization"));
    if (!user_id) {
        res.status = 401;
        res.set_content(auth_error(req.get_header_value("Authorization")).to_json().dump(), "application/json");
        return;
    }

    std::string since;
    if (req.has_param("since")) since = req.get_param_value("since");

    int timeout = limits::kDefaultSyncTimeoutMs;
    if (req.has_param("timeout")) {
        // Unguarded std::stoi threw straight out of the handler on any
        // malformed query param (`?timeout=abc`, `?timeout=99999999999999`).
        try {
            timeout = std::stoi(req.get_param_value("timeout"));
        } catch (const std::exception&) {
            timeout = limits::kDefaultSyncTimeoutMs;
        }
        timeout = std::clamp(timeout, 0, limits::kMaxSyncTimeoutMs);
    }

    // Only an incremental sync with a timeout can park; an initial sync and a
    // timeout=0 poll return at once and need no slot. Over the per-account cap
    // the poll is answered immediately instead of parked — see
    // sync/ParkedSyncGate.h for why that and not a 429. The slot lives until
    // this function returns, i.e. for exactly as long as the worker is held.
    // Declared before everything the response is built into, so it is
    // released only after the JSON DOM below has been destroyed.
    //
    // A `since` this server did not mint for this account is refused, not
    // served as a full replay from position 0 (audit 3): that was an initial
    // sync's worth of scanning that bypassed the gate below. The desktop
    // client drops a rejected resumed token on M_INVALID_PARAM and falls back
    // to a real initial sync, which does pass the gate.
    if (!since.empty() && !sync_engine_.accepts_since(*user_id, since)) {
        res.status = 400;
        res.set_content(
            MatrixError::invalid_param("Unrecognised since token; start again without one")
                .to_json()
                .dump(),
            "application/json");
        return;
    }

    InitialSyncGate::Slot initial_slot;
    if (since.empty()) {
        initial_slot = initial_syncs_.enter(*user_id, kInitialSyncPatience,
                                            kInitialSyncAccountPatience);
        if (initial_slot.refused()) {
            send_rate_limited(res, 1000, "Too many initial syncs in progress for this account");
            return;
        }
    }

    ParkedSyncGate::Slot parked_slot;
    if (!since.empty() && timeout > 0) {
        parked_slot = parked_.try_park(*user_id);
        if (!parked_slot) timeout = 0;
    }

    const std::string device_key = device_key_of(req);
    auto result = sync_engine_.handle_sync_full(*user_id, since, timeout, device_key);
    auto& response = result.response;

    // Joined-room list is fetched once and shared by the typing and presence
    // passes below — this used to be queried twice per poll.
    //
    // VISIBLE joined rooms, not joined rooms. SyncEngine filters
    // response.rooms.join by VIEW_CHANNEL, and the typing pass below then adds
    // rooms back into that same map — so an unfiltered list here handed the
    // caller the room id of every private channel they are denied, the moment
    // anybody typed in one, undoing the filter the sync itself had just
    // applied. The presence pass carries no room ids, but there is no reason to
    // derive who the caller "shares a room with" from rooms they cannot see.
    //
    // One engine spans both passes and the whole list; see
    // auth/RoomVisibility.h for why per-room construction is the expensive way
    // to write this.
    //
    // Cached across polls (visible_rooms_for): an idle poll that returns on a
    // typing wake no longer re-derives the caller's whole room list.
    RoomList joined_rooms_ptr;
    std::optional<PermissionsEngine> perms;
    if (typing_handler_ || presence_handler_) {
        perms.emplace(store_, config_);
        joined_rooms_ptr = visible_rooms_for(*user_id, *perms);
    }
    static const std::vector<std::string> kNoRooms;
    const std::vector<std::string>& joined_rooms = joined_rooms_ptr ? *joined_rooms_ptr : kNoRooms;

    // Inject typing indicators into joined rooms
    if (typing_handler_) {
        // Typing from accounts the caller ignores is dropped (audit 3,
        // 2026-11-19): /sync already drops their messages, and "X is typing"
        // from somebody you blocked is the same harassment by another route.
        // The ignore list is read once, and only when somebody is typing.
        std::optional<std::vector<std::string>> ignored;
        auto typing_in = [&](const std::string& room_id) {
            auto users = typing_handler_->get_typing_users(room_id);
            if (users.empty()) return users;
            if (!ignored) {
                ignored = store_.get_ignored_users(*user_id);
                std::sort(ignored->begin(), ignored->end());
            }
            if (!ignored->empty()) {
                users.erase(std::remove_if(users.begin(), users.end(),
                                           [&](const std::string& u) {
                                               return std::binary_search(ignored->begin(),
                                                                         ignored->end(), u);
                                           }),
                            users.end());
            }
            return users;
        };
        // Rooms this response tells the device somebody is typing in. Kept per
        // device after the response is built, so that when a room's list goes
        // empty the device is told so once (an m.typing with no user_ids)
        // instead of never: a client only replaces its list when an m.typing
        // arrives, so it showed the last name "typing" forever.
        std::set<std::string> typing_now;
        auto make_typing = [](const std::vector<std::string>& users) {
            RoomEvent typing_event;
            typing_event.type = std::string(event_type::kTyping);
            typing_event.content.data = {{"user_ids", users}};
            return typing_event;
        };
        // A room added to the response for its ephemeral alone still carries
        // its counts: a client reads an absent unread_notifications as zero
        // and cleared the badge of every room somebody started typing in.
        auto ephemeral_only_room = [&](const std::string& room_id) {
            JoinedRoom joined;
            joined.unread_count = store_.count_unread(*user_id, room_id);
            joined.highlight_count = store_.count_unread_mentions(*user_id, room_id);
            return joined;
        };

        // Add typing info to rooms already in the response
        for (auto& [room_id, joined] : response.rooms.join) {
            // Being IN rooms.join is not the same as being allowed to see what
            // happens inside. SyncEngine exempts categories from VIEW_CHANNEL
            // so the sidebar can still render the container node, so a room the
            // caller is denied can legitimately be sitting in this map — and a
            // denied category is meant to be a name-and-ordering stub, nothing
            // more. Attaching "X is typing" to it hands the caller live
            // activity from inside a room whose contents are the thing being
            // withheld, which is precisely what the stub exists to prevent.
            //
            // kViewChannel is asked directly rather than through can_view_room,
            // for the reason that helper's own header gives: its category
            // exemption is a rule about LISTING a room, not about acting or
            // observing inside one, and a typing indicator is activity inside
            // one. Same gate and same shape as PUT /rooms/{id}/typing/{user},
            // which refuses to let a denied user publish the indicator in the
            // first place; this is the read half of that write.
            //
            // Asked only for a room someone is typing in: the typing list is
            // an in-memory read, the permission check is store reads, and
            // this pass runs on every woken poll (S2-4).
            auto typing_users = typing_in(room_id);
            if (typing_users.empty()) continue;
            if (!perms->can(*user_id, room_id, permission::kViewChannel)) continue;
            {
                joined.ephemeral = EphemeralEvents{};
                joined.ephemeral->events.push_back(make_typing(typing_users));
                typing_now.insert(room_id);
            }
        }

        // Also add rooms where someone is typing but no timeline events occurred
        for (const auto& room_id : joined_rooms) {
            if (response.rooms.join.count(room_id)) continue; // already handled
            // The same gate as the pass above. joined_rooms is the LISTING set,
            // which keeps denied categories as stubs; without this, a room the
            // first pass refused came straight back here with its typing list.
            // Typing list first, for the reason given in the pass above.
            auto typing_users = typing_in(room_id);
            if (typing_users.empty()) continue;
            if (!perms->can(*user_id, room_id, permission::kViewChannel)) continue;
            {
                JoinedRoom joined = ephemeral_only_room(room_id);
                joined.ephemeral = EphemeralEvents{};
                joined.ephemeral->events.push_back(make_typing(typing_users));
                response.rooms.join[room_id] = std::move(joined);
                typing_now.insert(room_id);
            }
        }

        // The rooms this device was last told somebody is typing in and is
        // not now: one empty m.typing each. Only into a room the caller can
        // still see; one they lost is dropped from their sidebar by the sync
        // itself and must not come back for this. An initial sync starts the
        // device from nothing, so it owes nothing.
        std::set<std::string> typing_before;
        const std::string typing_key = *user_id + '\x1f' + device_key;
        {
            std::lock_guard lock(restate_mutex_);
            auto it = typing_sent_.find(typing_key);
            if (it != typing_sent_.end()) {
                if (!since.empty()) typing_before = std::move(it->second);
                if (typing_now.empty()) {
                    typing_sent_.erase(it);
                } else {
                    it->second = typing_now;
                }
            } else if (!typing_now.empty()) {
                if (typing_sent_.size() >= kMaxCachedDevices) typing_sent_.clear();
                typing_sent_[typing_key] = typing_now;
            }
        }
        for (const auto& room_id : typing_before) {
            if (typing_now.count(room_id)) continue;
            if (std::find(joined_rooms.begin(), joined_rooms.end(), room_id) ==
                joined_rooms.end()) {
                continue;
            }
            if (!perms->can(*user_id, room_id, permission::kViewChannel)) continue;
            auto it = response.rooms.join.find(room_id);
            if (it == response.rooms.join.end()) {
                it = response.rooms.join.emplace(room_id, ephemeral_only_room(room_id)).first;
            }
            if (!it->second.ephemeral) it->second.ephemeral = EphemeralEvents{};
            it->second.ephemeral->events.push_back(make_typing({}));
        }
    }

    // Inject presence events for every user the requester shares a
    // room with. Matrix delivers presence at the top level (not
    // per-room) and the client folds it into a global user→state
    // map, so we collect distinct user-ids across all joined rooms
    // and emit one m.presence event per known peer.
    if (presence_handler_) {
        // Drop entries nobody has refreshed in a long time; entries_ is an
        // in-memory map that otherwise grew without bound and kept anyone who
        // ever went "online" online forever, until the process restarted.
        presence_handler_->sweep_expired();

        // Only people who are actually there.
        //
        // get_room_members() returns every row in room_members with no
        // membership predicate — that is correct for GET /rooms/{id}/members,
        // which is a roster endpoint and is supposed to report 'leave' and
        // 'ban' as memberships. It is wrong here: presence is a statement that
        // a person is around, and this pass was making it about accounts that
        // had left, been kicked, or been SERVER-BANNED, complete with
        // last_active_ago. The last of those contradicts the ban projection
        // outright, which goes out of its way to blank a banned user's own
        // sync (SyncEngine::handle_sync).
        //
        // Both halves are needed and neither is redundant. The membership
        // filter is the ordinary case. is_server_banned() is the backstop for
        // the same reason SyncEngine keeps its own copy of that check: the ban
        // projection rewrites the membership rows, so a crash between the
        // ban-list write and the projection leaves a 'join' row behind, and
        // this should fail closed on it.
        //
        // The co-membership scoping around this is separately meaningless
        // while auto-join force-joins everyone into every channel, so nothing
        // here is a live disclosure today. It is the mechanism that per-
        // channel-visible user lists would be built on, and a filter that is
        // wrong now would be a bypass then.
        //
        // One statement over the whole visible list, joined rows only, cached
        // per visible-room set (peers_of) — it used to be get_room_members()
        // per room, rooms x members rows, on every delivered poll.
        //
        // Sampled before the peer list is derived, for the full-restatement
        // rule below.
        const uint64_t peers_generation = store_.visibility_generation();
        // Bind first: peers_of returns a shared_ptr by value, and a range-for
        // over `*temporary` does not keep the temporary alive in C++20. When
        // the cache declines to keep the vector (a visibility write raced the
        // build), this was the only owner and the loop read freed memory.
        // Sorted (get_joined_members_of_rooms returns set order), which
        // live_for_sync's binary search relies on.
        const auto peers = peers_of(joined_rooms_ptr);
        // Touch ourselves so other peers see us as recently-active
        // simply by virtue of having opened a sync stream.
        presence_handler_->touch(*user_id);

        // Which peers to restate (audit 2-2026-11-18, S2-4). This pass used to
        // emit every online peer, with one is_server_banned() query each, on
        // every delivered poll: a message to N parked polls cost N² queries
        // and N² presence events. A poll that returned because something
        // happened now carries only the peers whose presence changed since its
        // token (PresenceHandler::live_for_sync() argues why nothing is
        // missed), and the ban backstop is one statement.
        //
        // The full restatement stays for an initial sync and an idle reply.
        // It is also forced on an account's first delivered poll after its
        // peer list may have changed (a new visibility generation) — the
        // delta cannot see somebody who BECAME a peer, e.g. through a newly
        // shared private room, without their presence changing — and at
        // least once per kFullPresenceInterval regardless, as a backstop: on
        // a busy server a client may never sit out an idle timeout. Both are
        // per account and rare next to messages, so neither puts O(N) back on
        // the per-message path.
        //
        // Per DEVICE (audit 3, 2026-11-19), not per account: the restatement
        // is owed to each client, and keyed on the account the first device
        // to poll after a peer-list change consumed it, so the account's
        // other devices never learned about the new peer.
        int64_t presence_since = result.presence_since;
        {
            const auto now = std::chrono::steady_clock::now();
            const std::string full_key = *user_id + '\x1f' + device_key;
            std::lock_guard lock(restate_mutex_);
            auto it = last_full_presence_.find(full_key);
            if (it == last_full_presence_.end() || it->second.generation != peers_generation ||
                now - it->second.at >= kFullPresenceInterval) {
                presence_since = -1;
            }
            if (presence_since < 0) {
                if (it == last_full_presence_.end() &&
                    last_full_presence_.size() >= kMaxCachedDevices) {
                    last_full_presence_.clear();
                }
                last_full_presence_[full_key] = FullPresence{now, peers_generation};
            }
        }
        auto shown = presence_handler_->live_for_sync(*peers, *user_id, presence_since);

        // Only people who are actually there: `peers` is joined rows only
        // (see peers_of), and server-banned accounts are dropped here as the
        // backstop for a crash between the ban-list write and the ban
        // projection, which would leave a 'join' row behind.
        std::vector<std::string> banned;
        if (!shown.empty()) banned = store_.get_server_banned_user_ids();
        std::sort(banned.begin(), banned.end());

        PresenceEvents pe;
        for (const auto& [uid, entry] : shown) {
            if (std::binary_search(banned.begin(), banned.end(), uid)) continue;
            RoomEvent ev;
            ev.type = std::string(event_type::kPresence);
            ev.sender = uid;
            json content = {{"presence", entry.presence}};
            if (!entry.status_msg.empty()) {
                content["status_msg"] = entry.status_msg;
            }
            // Optional last_active_ago in ms — clients use this to
            // render "5 min ago" hints. We compute against the
            // entry's last_active_at in the steady_clock domain.
            auto ago = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - entry.last_active_at).count();
            if (ago >= 0) content["last_active_ago"] = ago;
            ev.content.data = std::move(content);
            pe.events.push_back(std::move(ev));
        }
        if (!pe.events.empty()) response.presence = std::move(pe);
    }

    // Lenient serialisation. This response is assembled from OTHER accounts'
    // data — their presence, their messages, their state — and the strict
    // dump() throws on any invalid UTF-8 anywhere in it; the throw escaped as a
    // 500, so one bad string from one account made /sync fail for everyone
    // who shared a room with it (audit S1). The server no longer manufactures
    // such strings (PresenceHandler, core/Utf8.h), and this makes sure no
    // single field can ever again take the whole poll down with it: a bad byte
    // becomes U+FFFD in one field of one event.
    json resp;
    to_json(resp, response);
    // rooms.leave is not in the protocol's SyncResponse yet, so it is written
    // into the JSON here rather than by to_json. Fold it into protocol and
    // drop this line together with SyncResult — see sync/SyncEngine.h.
    attach_leave_section(resp, result.leave);
    res.set_content(dump_response_json(resp), "application/json");
}

} // namespace bsfchat
