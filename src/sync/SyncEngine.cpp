#include "sync/SyncEngine.h"
#include "auth/Permissions.h"
#include "core/Config.h"
#include "core/InstanceSecret.h"
#include "core/Logger.h"
#include "store/SqliteStore.h"
#include "sync/SyncToken.h"

#include <bsfchat/Constants.h>
#include <bsfchat/Permissions.h>

#include <algorithm>
#include <functional>
#include <optional>
#include <set>
#include <unordered_map>

namespace bsfchat {

// auth/RoomVisibility.h's, declared alone because that header's can_view_room
// would collide with this file's own.
bool is_category_room(SqliteStore& store, const std::string& room_id);

namespace {

// is_category_room is RoomVisibility's: the copy that used to live here read
// the stored content with json::value(), so a `{"type":5}` turned every
// non-viewer's /sync into an error (audit 3, fix-first #3).

// How much of a room a user may be shown. Three answers, not two, because a
// category is genuinely a third case and collapsing it into `true` is what
// made it a hole: `is_category_room(...) || perms.can(..., kViewChannel)`
// exempted a category from VIEW_CHANNEL ENTIRELY, so its full state, member
// list and timeline went to every joined user regardless of any deny override.
// Every account is force-joined into every channel on this data model (see
// auth/AutoJoin.cpp and the membership-vs-visibility audit), so "joined" is
// not a filter, and one MANAGE_CHANNELS write retyping a private channel as a
// category published its history to the whole server.
//
// `kCategoryStub` is the exemption the sidebar actually needs, and nothing
// more. /messages and /search never carried the exemption at all, which is the
// tell that the blanket version was an accident rather than a policy.
enum class RoomView {
    kNone,          // not shown at all
    kCategoryStub,  // named and ordered in the sidebar; no contents
    kFull,          // ordinary VIEW_CHANNEL access
};

// The only state a category contributes to a viewer without VIEW_CHANNEL.
//
// Derived from what the client actually consumes for a category node, not from
// what seemed safe: RoomListModel::getCategoriesWithChannels() reads exactly
// roomId, displayName, roomType and sortOrder, which come from m.room.name,
// bsfchat.room.type and bsfchat.room.category (parent_id + order). It reads no
// topic, no members, no timeline and no unread counts for a category header,
// so none of those are sent. Adding a type here widens the exemption — do it
// only with a client change that needs it.
bool is_category_stub_state(const RoomEvent& event) {
    if (!event.state_key.has_value() || !event.state_key->empty()) return false;
    return event.type == event_type::kRoomName ||
           event.type == event_type::kRoomType ||
           event.type == event_type::kRoomCategory;
}

RoomView room_view(SqliteStore& store, PermissionsEngine& perms, const std::string& user_id,
                   const std::string& room_id) {
    if (perms.can(user_id, room_id, permission::kViewChannel)) return RoomView::kFull;
    // A category the user cannot view is still named to them: the sidebar has
    // to render the container node even when every channel inside it is
    // hidden, and a category that vanished would re-file its visible children
    // under "Uncategorized".
    //
    // Judgement call recorded deliberately: the stub is emitted whether or not
    // the user can see any child. Making it conditional would need a
    // VIEW_CHANNEL evaluation per child, which build_incremental_sync — which
    // walks events, not rooms — cannot do without a full room walk on every
    // poll. The two sync paths would then disagree and the node would flicker
    // in and out of the sidebar. What the stub discloses is a name and a sort
    // order; the history, roster and state that made this a HIGH finding are
    // gone either way.
    if (is_category_room(store, room_id)) return RoomView::kCategoryStub;
    return RoomView::kNone;
}

// room_view(), remembered across polls in `cache` — see SyncEngine::ViewCache.
// Sampled-before / checked-after on the generation, so an answer computed
// while a visibility write was landing is used once and not kept.
constexpr std::size_t kMaxCachedViews = 1u << 16;

RoomView cached_room_view(SyncEngine::ViewCache& cache, SqliteStore& store,
                          PermissionsEngine& perms, const std::string& user_id,
                          const std::string& room_id) {
    const uint64_t generation = store.visibility_generation();
    std::string key;
    key.reserve(user_id.size() + 1 + room_id.size());
    key.append(user_id).push_back('\x1f');
    key.append(room_id);
    {
        std::lock_guard lock(cache.mutex);
        if (cache.generation != generation) {
            cache.views.clear();
            cache.generation = generation;
        }
        auto it = cache.views.find(key);
        if (it != cache.views.end()) return static_cast<RoomView>(it->second);
    }
    const RoomView view = room_view(store, perms, user_id, room_id);
    std::lock_guard lock(cache.mutex);
    if (cache.generation == generation && store.visibility_generation() == generation) {
        if (cache.views.size() >= kMaxCachedViews) cache.views.clear();
        cache.views[std::move(key)] = static_cast<int>(view);
    }
    return view;
}

// The sidebar node, and only the sidebar node. No timeline, so no prev_batch
// and no `limited`; no member list; no unread or highlight counts (a count is
// a message-volume oracle on a channel you cannot read).
JoinedRoom category_stub(SqliteStore& store, const std::string& room_id) {
    JoinedRoom stub;
    for (auto& event : store.get_state_events(room_id)) {
        if (is_category_stub_state(event)) stub.state.events.push_back(std::move(event));
    }
    return stub;
}

// m.direct for `user_id`, derived from rooms.is_direct. It is a full
// replacement by Matrix convention, so it always lists every DM, never a delta
// — which is what makes restating it on a delivered response harmless.
//
// The room marks itself direct too (is_direct on both participants'
// m.room.member content, see RoomHandler), but only for DMs opened by a server
// that writes it. For every DM that already existed when such a server was
// installed, this is still the only thing in /sync that says the room is one.
void attach_direct_rooms(SqliteStore& store, const std::string& user_id,
                         SyncResponse& response) {
    auto direct = store.get_direct_rooms(user_id);
    if (direct.empty()) return;
    auto& out = response.direct_rooms.emplace();
    for (auto& [room_id, peer] : direct) out[peer].push_back(std::move(room_id));
}

// Categories bypass VIEW_CHANNEL so the sidebar can still show the container
// node even when individual child channels are hidden.
bool can_view_room(SqliteStore& store, PermissionsEngine& perms, const std::string& user_id,
                   const std::string& room_id) {
    return is_category_room(store, room_id) ||
           perms.can(user_id, room_id, permission::kViewChannel);
}

// One room's invite section: the stripped state and nothing else. Already
// stated wins, so a delta that found the invite is never overwritten by the
// restatement below.
void attach_invite(SqliteStore& store, const std::string& user_id, const std::string& room_id,
                   SyncResponse& response) {
    if (response.rooms.invite.count(room_id)) return;
    InvitedRoom invited;
    invited.invite_state.events = store.get_invite_state(room_id, user_id);
    response.rooms.invite[room_id] = std::move(invited);
}

// Whether an invite into `room_id` was sent by somebody `user_id` ignores.
//
// A block has to cover invites or it does not cover the thing people are
// actually blocking for: the whole point of a DM invite from a stranger is that
// it arrives whether or not you want it, and a block that silenced their
// messages but still delivered their invitations would leave the harassment
// route open and the feature looking broken.
//
// SUPPRESSED AT DELIVERY, NOT REFUSED AT THE INVITE. The inviter's POST
// succeeds and returns exactly what it returned before; the membership row is
// written; the invite simply never appears in the ignoring user's /sync. That
// asymmetry is the requirement, not a shortcut around one — a block whose
// subject can detect it by watching their own invite fail is a block that tells
// them they have been blocked and by whom, which is what makes a second account
// worth registering. Nothing else about the room changes: if the invite is
// later accepted by some other route, or the block is lifted, the row is still
// there and the room appears.
bool invite_is_from_ignored_user(SqliteStore& store, const std::string& user_id,
                                 const std::string& room_id) {
    auto inviter = store.get_invite_sender(room_id, user_id);
    // No inviter found means no m.room.member invite event to read a sender
    // from — a membership row written by some path that does not emit one. Fail
    // OPEN (deliver the invite): a block is a filter over a known sender, and
    // silently swallowing invites whose origin cannot be established would be a
    // far stranger failure than showing one.
    if (!inviter) return false;
    return store.is_ignoring(user_id, *inviter);
}

// Every invite this user currently has pending, whether or not it arrived in
// this delta — the same restatement m.direct gets, for the same reason.
//
// The delta path alone is enough for an invite sent from now on and nothing at
// all for one that is already pending: a client resumes from a persisted sync
// token, so it never asks for an initial sync again, and the member event
// announcing an older invite sits below that token forever. Upgrading the
// server would therefore have fixed nothing for the invites an owner actually
// has outstanding. Restating them fixes that within one poll.
//
// Safe for the long poll, and structurally so: this runs from deliver(), on
// the response AFTER the decision to keep waiting has been taken on it. A
// pending invite can therefore never make an empty response look non-empty —
// which would return instantly, poll again with an advanced token, find the
// same invite still pending, and spin.
//
// It is also what makes a delivered response's invite set authoritative: it is
// read from current membership, so an invite accepted or declined elsewhere is
// simply absent next poll and the client drops it. That is the whole of
// rooms.leave's job here, without the section.
void attach_pending_invites(SqliteStore& store, const Config& config,
                            const std::string& user_id, SyncResponse& response) {
    auto invited = store.get_invited_rooms(user_id);
    if (invited.empty()) return;  // the common case: one indexed lookup, no rows
    PermissionsEngine perms(store, config);
    for (const auto& room_id : invited) {
        // Ahead of the visibility gate below, and it does not matter which
        // order these two run in — both end in `continue` and neither is
        // observable — but a blocked inviter is the cheaper question (one
        // primary-key probe against an almost always empty table) and asking it
        // first keeps the permission engine off the path for the case that has
        // already been decided.
        if (invite_is_from_ignored_user(store, user_id, room_id)) continue;
        // The same gate every other room in the response passes. An invite into
        // a channel this user's roles cannot view would be an invitation to
        // accept and still see nothing, and it would surface a channel the
        // server has decided they cannot see.
        if (!can_view_room(store, perms, user_id, room_id)) continue;
        attach_invite(store, user_id, room_id, response);
    }
}

// ── Account data ─────────────────────────────────────────────────────────
//
// The section that was missing: /sync carried no account data at all, so a
// document written on one device — a block list, a read marker — reached the
// account's other devices never. See docs/read-state.md.
//
// Stored content is text this server hands back as it was PUT, so it is parsed
// here rather than trusted. A row that will not parse is SKIPPED, not thrown
// on: the alternative is one malformed document taking out /sync for that
// account entirely, on the endpoint a client cannot work without.
std::optional<AccountDataEvent> account_data_event(const std::string& type,
                                                   const std::string& content_json) {
    auto content = nlohmann::json::parse(content_json, nullptr, /*allow_exceptions=*/false);
    if (content.is_discarded() || !content.is_object()) {
        get_logger()->warn("account data for type '{}' is not a JSON object; not delivered",
                           type);
        return std::nullopt;
    }
    return AccountDataEvent{type, std::move(content)};
}

// `m.fully_read` for one room: the Matrix room account-data document naming
// how far its owner has read.
//
// The marker is STORED as a stream position, which is meaningless to a client
// — it is this server's internal ordering. What goes on the wire is the event
// that position points at: its id, which is the spec's field, and its
// origin_server_ts, which is what this client's unread dot compares against
// (client/src/core/ReadState.h). Resolving it here costs one indexed lookup
// per CHANGED marker, which is the reason the section is a delta.
//
// nullopt when the position resolves to no surviving event — an empty room, or
// a marker below everything left after a purge. There is nothing truthful to
// say then, and saying "read up to timestamp 0" would be a marker that moves
// the client's own backwards.
std::optional<AccountDataEvent> fully_read_event(SqliteStore& store,
                                                 const SqliteStore::ReadMarker& marker) {
    auto marked = store.resolve_read_marker(marker.room_id, marker.last_read_pos);
    if (!marked) return std::nullopt;
    return AccountDataEvent{
        std::string(event_type::kFullyRead),
        nlohmann::json{{std::string(fully_read::kEventId), marked->event_id},
                       {std::string(fully_read::kOriginServerTs), marked->origin_server_ts}}};
}

// Server name/icon (bsfchat.server.info) and screen-share caps
// (bsfchat.server.screenshare) are SERVER-wide, whatever room they were
// written into: see SqliteStore::ServerWideState. On the wire they stay what
// every client already parses, a state event of that type (state_key "") in
// some joined room's `state.events`, so old clients need nothing new:
//
//   * A copy that is not the server's current one is removed from every
//     room's `state.events` (timelines are history and are left alone). An
//     initial sync used to carry each room's own copy, stale ones included,
//     and a client applied whichever it met last.
//   * The current copy is delivered once: on an initial sync, and on the
//     incremental sync whose range (since_pos, upto_pos] contains its write.
//     If the response does not already hold it (the reader can see the room
//     it was written in), it is added to `state.events` of the room it was
//     written in if that room is in the response with full view, else of the
//     last such room in the response, else of `fallback_room()`. Its
//     `room_id` field still names the room it was written in.
//
// `since_pos` < 0 means an initial sync. Runs before the unread-count pass,
// so a room added here gets its counts like any other.
void apply_server_wide_state(SqliteStore& store, SyncResponse& response, int64_t since_pos,
                             int64_t upto_pos,
                             const std::function<bool(const std::string&)>& is_full,
                             const std::function<std::optional<std::string>()>& fallback_room) {
    const auto current = store.get_server_wide_state();
    if (current.empty()) return;
    auto is_current = [&](const RoomEvent& ev) {
        for (const auto& s : current) {
            if (s.event.event_id == ev.event_id) return true;
        }
        return false;
    };
    for (auto& [room_id, joined] : response.rooms.join) {
        (void)room_id;
        auto& events = joined.state.events;
        events.erase(std::remove_if(events.begin(), events.end(),
                                    [&](const RoomEvent& ev) {
                                        return ev.state_key && ev.state_key->empty() &&
                                               SqliteStore::is_server_wide_state_type(ev.type) &&
                                               !is_current(ev);
                                    }),
                     events.end());
    }
    for (const auto& s : current) {
        if (since_pos >= 0 && (s.stream_position <= since_pos || s.stream_position > upto_pos)) {
            continue;
        }
        bool present = false;
        for (const auto& [room_id, joined] : response.rooms.join) {
            (void)room_id;
            for (const auto* list : {&joined.state.events, &joined.timeline.events}) {
                for (const auto& ev : *list) {
                    if (ev.event_id == s.event.event_id) present = true;
                }
            }
        }
        if (present) continue;
        std::optional<std::string> target;
        if (response.rooms.join.count(s.event.room_id) && is_full(s.event.room_id)) {
            target = s.event.room_id;
        } else {
            for (auto it = response.rooms.join.rbegin(); it != response.rooms.join.rend(); ++it) {
                if (is_full(it->first)) {
                    target = it->first;
                    break;
                }
            }
        }
        if (!target) target = fallback_room();
        if (!target) continue;
        response.rooms.join[*target].state.events.push_back(s.event);
    }
}

} // namespace

SyncEngine::SyncEngine(SqliteStore& store, const Config& config)
    : store_(store), config_(config) {
    current_position_ = store_.get_current_stream_position();
}

const std::vector<unsigned char>& SyncEngine::token_key() {
    // If the derivation throws — an empty secret, an OpenSSL failure, a CSPRNG
    // that will not produce 256 bits — call_once leaves the flag clear, so the
    // next request retries rather than caching a broken key. It also means
    // /sync answers 500 while the condition lasts, which is correct: there is
    // no safe degraded token, and handing out a predictable one would restore
    // the oracle silently.
    std::call_once(token_key_once_, [this] {
        token_key_ = sync_token::derive_key(get_or_create_instance_secret(store_),
                                            config_.server_name);
    });
    return token_key_;
}

std::string SyncEngine::mint_token(const std::string& user_id, int64_t position) {
    return sync_token::mint(token_key(), user_id, position);
}

int64_t SyncEngine::parse_token(const std::string& user_id, const std::string& token) {
    auto pos = sync_token::parse(token_key(), user_id, token);
    if (!pos || *pos < 0) return 0;
    return *pos;
}

bool SyncEngine::accepts_since(const std::string& user_id, const std::string& since_token) {
    auto pos = sync_token::parse(token_key(), user_id, since_token);
    return pos && *pos >= 0;
}

void SyncEngine::notify_new_event() {
    auto pos = store_.get_current_stream_position();
    {
        // Must be held while publishing the new position: a waiter evaluates
        // its predicate under this same lock, and a notify slipping in between
        // that evaluation and the wait would otherwise be lost entirely.
        std::lock_guard lock(wait_mutex_);
        // Monotonic, never a plain assignment. The head is read after the
        // insert's transaction has committed and released the store mutex, so
        // two writers can reach here in the opposite order to their commits:
        // B commits position 6 and publishes 6, then A — which committed 5 and
        // sampled the head as 5 before B got there — would drag the published
        // head back to 5. A waiter that had already examined 6 then parks
        // against a head that no longer exceeds it and sits out its timeout
        // holding an event that is committed and visible.
        if (pos > current_position_.load()) {
            current_position_ = pos;
        }
    }
    new_event_cv_.notify_all();
}

void SyncEngine::shutdown() {
    {
        std::lock_guard lock(wait_mutex_);
        shutting_down_ = true;
    }
    new_event_cv_.notify_all();
}

void SyncEngine::notify_ephemeral() {
    {
        std::lock_guard lock(wait_mutex_);
        ++ephemeral_seq_;
    }
    new_event_cv_.notify_all();
}

void SyncEngine::notify_ephemeral_for(const std::vector<std::string>& user_ids) {
    if (user_ids.empty()) return;
    {
        // Under wait_mutex_ for the reason notify_new_event gives: a waiter
        // evaluates its predicate under this lock, so a bump that slipped in
        // between that evaluation and the wait would be lost.
        std::lock_guard lock(wait_mutex_);
        const uint64_t stamp = ++user_ephemeral_clock_;
        for (const auto& uid : user_ids) user_ephemeral_seq_[uid] = stamp;
    }
    // Still notify_all: there is one condition variable, and every parked
    // thread re-evaluates its predicate. That is a few comparisons per waiter;
    // what the scoping removes is the full sync pass and the HTTP round trip
    // each of them used to make after returning.
    new_event_cv_.notify_all();
}

void SyncEngine::notify_ephemeral_for(const std::string& user_id) {
    notify_ephemeral_for(std::vector<std::string>{user_id});
}

uint64_t SyncEngine::user_ephemeral_seq_locked(const std::string& user_id) const {
    auto it = user_ephemeral_seq_.find(user_id);
    return it == user_ephemeral_seq_.end() ? 0 : it->second;
}

void SyncEngine::set_post_scan_hook_for_test(std::function<void()> hook) {
    post_scan_hook_for_test_ = std::move(hook);
}

void attach_leave_section(nlohmann::json& response_json, const LeftRooms& leave) {
    if (leave.empty()) return;
    nlohmann::json section = nlohmann::json::object();
    for (const auto& [room_id, left] : leave) {
        nlohmann::json events = nlohmann::json::array();
        for (const auto& event : left.timeline) {
            nlohmann::json ev;
            to_json(ev, event);
            events.push_back(std::move(ev));
        }
        section[room_id] = {{"bsfchat.reason", left.reason},
                            {"timeline", {{"events", std::move(events)}}}};
    }
    response_json["rooms"]["leave"] = std::move(section);
}

SyncResponse SyncEngine::handle_sync(const std::string& user_id,
                                      const std::string& since_token,
                                      int timeout_ms,
                                      const std::string& device_key) {
    return handle_sync_full(user_id, since_token, timeout_ms, device_key).response;
}

namespace {
// Bounds on the shown-rooms record. Past them it is cleared and refilled: a
// device whose record went costs at most one missed restatement (the pre-fix
// behaviour), never a wrong one.
constexpr std::size_t kMaxShownAccounts = 8192;
constexpr std::size_t kMaxShownDevices = 16384;
constexpr std::size_t kShownPositionsPerDevice = 4;
} // namespace

SyncEngine::ShownViews SyncEngine::current_views(const std::string& user_id,
                                                 PermissionsEngine& perms) {
    // Sampled before computing, kept only if unchanged after — the same rule
    // as every other cache keyed on the generation.
    const uint64_t generation = store_.visibility_generation();
    {
        std::lock_guard lock(shown_mutex_);
        auto it = user_views_.find(user_id);
        if (it != user_views_.end() && it->second.generation == generation) {
            return it->second.views;
        }
    }
    auto views = std::make_shared<std::unordered_map<std::string, int>>();
    for (const auto& room_id : store_.get_joined_rooms(user_id)) {
        const RoomView view = cached_room_view(view_cache_, store_, perms, user_id, room_id);
        if (view != RoomView::kNone) views->emplace(room_id, static_cast<int>(view));
    }
    ShownViews shared = std::move(views);
    std::lock_guard lock(shown_mutex_);
    if (store_.visibility_generation() == generation) {
        if (user_views_.size() >= kMaxShownAccounts && !user_views_.count(user_id)) {
            user_views_.clear();
        }
        user_views_[user_id] = UserViews{generation, shared};
    }
    return shared;
}

SyncEngine::ShownViews SyncEngine::shown_at(const std::string& shown_key, int64_t pos) {
    std::lock_guard lock(shown_mutex_);
    auto it = shown_log_.find(shown_key);
    if (it == shown_log_.end()) return nullptr;
    for (auto e = it->second.rbegin(); e != it->second.rend(); ++e) {
        if (e->first == pos) return e->second;
    }
    return nullptr;
}

void SyncEngine::record_shown(const std::string& shown_key, int64_t pos, ShownViews views) {
    std::lock_guard lock(shown_mutex_);
    auto it = shown_log_.find(shown_key);
    if (it == shown_log_.end()) {
        if (shown_log_.size() >= kMaxShownDevices) shown_log_.clear();
        it = shown_log_.emplace(shown_key, std::deque<std::pair<int64_t, ShownViews>>{}).first;
    }
    auto& log = it->second;
    // Same position again (an idle poll, a retried token): what the
    // device now holds under that token is the newer answer.
    for (auto& entry : log) {
        if (entry.first == pos) {
            entry.second = std::move(views);
            return;
        }
    }
    log.emplace_back(pos, std::move(views));
    while (log.size() > kShownPositionsPerDevice) log.pop_front();
}

SyncResult SyncEngine::handle_sync_full(const std::string& user_id,
                                        const std::string& since_token,
                                        int timeout_ms,
                                        const std::string& device_key) {
    const std::string shown_key =
        device_key.empty() ? user_id : user_id + '\x1f' + device_key;
    // A banned user sees nothing, whatever their membership rows say.
    //
    // The ban projection already sets every room_members row to "ban", so this is
    // belt and braces — but it is the cheap kind: one primary-key lookup at the
    // top of the one endpoint a client polls continuously, and it fails closed for
    // any room whose projection was missed (a crash between the ban-list write and
    // the projection, or a row written by some future code path). It also returns
    // immediately rather than long-polling, so a banned client stops holding a
    // request thread open.
    if (store_.is_server_banned(user_id)) {
        SyncResult banned;
        banned.response.next_batch = mint_token(user_id, store_.get_current_stream_position());
        return banned;
    }

    if (since_token.empty()) {
        // An initial sync lists only the rooms the reader is in now, so it has
        // nothing to say in rooms.leave: a client that starts from scratch
        // simply never hears of a room it has left.
        return SyncResult{build_initial_sync(user_id, shown_key), {}};
    }

    // Every response this function DELIVERS restates m.direct; the ones it
    // discards inside the long poll below do not.
    //
    // It used to be attached only on an initial sync and on the one
    // incremental sync where the user newly joined a direct room. That is
    // enough for a DM opened from now on, and nothing at all for a DM that
    // already exists: a client resumes from a persisted sync token, so it
    // never asks for an initial sync again, and it joined its existing DMs
    // long ago. Upgrading the server therefore changed nothing for the rooms
    // the complaint is actually about — they stay filed under channels until
    // the client is reinstalled. Restating it fixes that within one poll.
    //
    // Safe for the long poll, and structurally so: the decision to keep
    // waiting is `response.rooms.join.empty()`, taken on the response BEFORE
    // deliver() ever sees it. m.direct can therefore never make an empty
    // response look non-empty, and the wait's own re-scans never call this at
    // all — so the cost is one indexed lookup per response actually returned
    // (once per poll cycle), not one per spurious wake.
    //
    // Safe for the client, too: m.direct is a full replacement, the client's
    // merge is idempotent and reports only what changed, and next_batch is
    // untouched — so a restatement on an idle timeout cannot be mistaken for
    // progress, and cannot churn the sidebar.
    //
    // Pending invites ride along for the same reasons, argued in full at
    // attach_pending_invites: they are read from current membership, so the
    // set on a delivered response is the complete one, and an invite that was
    // already outstanding when the client's token was minted is learned within
    // one poll instead of never.
    auto deliver = [this, &user_id, &shown_key](SyncResult&& r) {
        if (!r.response.direct_rooms) attach_direct_rooms(store_, user_id, r.response);
        attach_pending_invites(store_, config_, user_id, r.response);
        if (r.shown_views) record_shown(shown_key, r.shown_pos, r.shown_views);
        return std::move(r);
    };
    // A response returned because something happened — the fan-out path,
    // once per parked poll per message — restates only presence that changed
    // since the caller's token. The idle and timeout=0 replies below keep the
    // full restatement, which bounds how long anything the delta cannot see
    // (a peer who became one without changing) stays unsaid.
    auto deliver_woken = [&](SyncResult&& r, int64_t from_pos) {
        r.presence_since = from_pos;
        return deliver(std::move(r));
    };

    // What counts as "something for this user", i.e. worth returning now
    // rather than parking on. An invite is content: the whole complaint is
    // that an invitee learned nothing until they were told out of band.
    //
    // This deliberately reads the response BUILT BY build_incremental_sync,
    // never one that deliver() has touched — see attach_pending_invites.
    //
    // Global account data counts too, and has to: a block list written on
    // another device belongs to no room, so it puts nothing in rooms.join, and
    // a response carrying only that would otherwise be judged empty, discarded
    // by the wait, and the change held back until the poll timed out. Room
    // account data needs no clause of its own — a read marker is attached to
    // its room, so the room is in rooms.join by the time this is asked.
    //
    // It cannot spin: the delta is bounded above by the same position
    // next_batch is built from, so the very token this response hands back
    // puts those documents below the next poll's range.
    //
    // A departure (rooms.leave) counts for the same reason: it belongs to no
    // room the reader is still in, so it puts nothing in rooms.join either,
    // and a poll parked when a channel is deleted must return with it rather
    // than sit out its timeout. It cannot spin by the same argument — the
    // departure's position is at or below the next_batch handed back.
    auto has_payload = [](const SyncResult& r) {
        return !r.response.rooms.join.empty() || !r.response.rooms.invite.empty() ||
               !r.response.account_data.empty() || !r.leave.empty();
    };

    // Opaque on the way out, opaque or legacy-numeric on the way in — see
    // sync/SyncToken.h. Anything unrecognised is position 0, which is a full
    // replay of what THIS caller may see and never anyone else's events: the
    // scan below is membership-joined to `user_id` in SQL and re-filtered
    // through VIEW_CHANNEL per event. That is also why the token only has to be
    // opaque and not unforgeable — a forged position buys nothing.
    //
    // A malformed token used to throw std::invalid_argument / std::out_of_range
    // straight out of the handler; the parser is strict and total instead.
    const int64_t since_pos = parse_token(user_id, since_token);

    // Snapshot the ephemeral counters BEFORE building, so typing/presence
    // changes that land while we're querying still count as "something
    // happened" and don't get swallowed by the wait.
    //
    // Two of them: the broadcast counter, and this account's own scoped one
    // (notify_ephemeral_for). Only a change in one of THESE wakes this poll —
    // a read marker set by somebody else used to return every parked poll on
    // the server (audit 2026-11-15, R-2). Both are read under wait_mutex_, so
    // the pair is one consistent snapshot.
    uint64_t edu_at_entry = 0;
    uint64_t user_edu_at_entry = 0;
    {
        std::lock_guard lock(wait_mutex_);
        edu_at_entry = ephemeral_seq_.load();
        user_edu_at_entry = user_ephemeral_seq_locked(user_id);
    }
    // Caller must hold wait_mutex_.
    auto edu_changed_locked = [&] {
        return ephemeral_seq_.load() != edu_at_entry ||
               user_ephemeral_seq_locked(user_id) != user_edu_at_entry;
    };
    auto edu_changed = [&] {
        std::lock_guard lock(wait_mutex_);
        return edu_changed_locked();
    };

    // The position this scan covered — NOT the head as it stands now. An event
    // persisted while the scan was running has a position above this, so the
    // wait below still treats it as unseen and wakes on it at once.
    int64_t covered_pos = since_pos;
    bool truncated = false;
    auto response =
        build_incremental_sync(user_id, since_pos, shown_key, &covered_pos, &truncated);
    if (has_payload(response)) {
        return deliver_woken(std::move(response), since_pos);
    }
    // A full page of rows this user may not see (audit 2026-11-15, R-3): a
    // thousand messages in channels they are denied, or an ignored sender's
    // flood. The scan advanced — covered_pos is past every one of them — but
    // found nothing to show, and parking here held the client at since_pos
    // for a whole timeout per thousand hidden rows, DMs and all, because the
    // re-scans inside the wait start from since_pos again and stop at the
    // same limit. Return the advanced token now instead; the next poll scans
    // the next page, and parks normally once a page comes back short.
    //
    // It cannot spin: next_batch is covered_pos, strictly above since_pos,
    // and the rows below it are never scanned again.
    if (truncated && covered_pos > since_pos) {
        return deliver_woken(std::move(response), since_pos);
    }

    if (timeout_ms > 0) {
        timeout_ms = std::min(timeout_ms, limits::kMaxSyncTimeoutMs);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

        // The condition variable is global: notify_new_event() wakes every
        // waiter on the server, whatever room the event landed in. Returning
        // straight after the first wake therefore ended a client's poll because
        // somebody else posted in a channel it cannot even see.
        //
        // That is not just wasted work. Such a reply carries no timeline events
        // AND no advance in next_batch, and the desktop client reads a fast
        // reply that did not move next_batch as a broken endpoint: it answers
        // with SyncBackoff's escalating no-progress delay, 1s then 2s, 4s, 8s,
        // up to a minute. So a busy unrelated channel could walk an idle
        // client's poll interval out to 60s, and the next message genuinely
        // addressed to it then waited that long with no request even in flight.
        //
        // Re-check instead, and go back to sleep on a wake that turned out to
        // hold nothing for this user. `checked_pos` is what makes that
        // terminate: the raw predicate stays true forever once the global head
        // has passed since_pos, so it has to advance past what we have already
        // looked at.
        //
        // It advances to the position each SCAN COVERED, never to the head as
        // read afterwards. Sampling the head here instead marked an event that
        // landed between the scan and this line as already examined: the
        // predicate was false for it, and the client sat out the whole 30s
        // timeout — or until some unrelated event happened along — holding a
        // message that was committed and readable the entire time.
        int64_t checked_pos = covered_pos;
        for (;;) {
            bool signalled = false;
            {
                std::unique_lock lock(wait_mutex_);
                signalled = new_event_cv_.wait_until(lock, deadline, [&] {
                    return shutting_down_ || current_position_.load() > checked_pos ||
                           edu_changed_locked();
                });
                if (shutting_down_) signalled = false;
            }
            if (!signalled) break; // deadline passed with nothing for us, or shutdown

            // Sampled BEFORE the re-scan, for the livelock fallback at the
            // bottom of this loop. Sampling it after would be the same
            // mistake this whole block was rewritten to remove: an event
            // that commits while the re-scan runs would raise the head, the
            // fallback would mark that head as examined, and the poll would
            // sleep out its deadline holding an event it never looked at.
            // Taken here, the value can only describe rows that already
            // existed when the scan started.
            const int64_t head_before_rescan = current_position_.load();

            response = build_incremental_sync(user_id, since_pos, shown_key, &covered_pos,
                                              &truncated);
            // Real events, or an ephemeral change the caller injects typing and
            // presence from — either is worth returning immediately. A
            // truncated re-scan is returned too, for the reason given above
            // the wait: the woken scan has filled a page of hidden rows.
            if (has_payload(response) || (truncated && covered_pos > since_pos) ||
                edu_changed()) {
                return deliver_woken(std::move(response), since_pos);
            }
            // Woken for an event this user cannot see. Keep the poll parked,
            // now against the position that re-scan reached.
            if (covered_pos > checked_pos) {
                checked_pos = covered_pos;
                continue;
            }
            // The re-scan covered no new ground. That used to mean it was cut
            // short by its limit on rows this user cannot read; a truncated
            // scan now returns above (R-3), so this is a backstop that keeps
            // the loop from spinning should some other path leave covered_pos
            // where it was. Park
            // against the head AS IT WAS WHEN THIS PASS BEGAN rather than
            // spinning until the deadline; next_batch carries the client past
            // those rows on its next poll.
            //
            // `head_before_rescan`, never a fresh load. Re-reading the head
            // here would let an event that committed DURING the re-scan be
            // written off as examined — the exact defect that
            // EventDuringTheInitialScanWakesThePollAtOnce and
            // AnEphemeralWakeDoesNotHandBackATokenPastAnUnscannedEvent exist
            // for, surviving in the one branch neither of them reaches.
            checked_pos = std::max(checked_pos, head_before_rescan);
        }

        response = build_incremental_sync(user_id, since_pos, shown_key, &covered_pos);
    }

    // The idle-timeout reply, and the timeout_ms == 0 poll. Both are delivered
    // responses, so both restate it — which is what lets a client whose server
    // is completely quiet still learn its existing DMs are DMs, within one
    // poll rather than never.
    return deliver(std::move(response));
}

SyncResponse SyncEngine::build_initial_sync(const std::string& user_id,
                                            const std::string& shown_key) {
    SyncResponse response;
    PermissionsEngine perms(store_, config_);

    // Sampled BEFORE a single room is read, and next_batch is built from it
    // below. Reading it at the end instead skips every event that landed while
    // this sync was walking the room list: such an event is not in any
    // timeline here, yet sits at or below the token the client goes on to poll
    // with, so nothing ever asks for it again. Taken first, the worst case is
    // that the client is offered an event twice — which it deduplicates by
    // event_id — instead of never.
    const int64_t head_before_scan = store_.get_current_stream_position();

    // The visible joined rooms, through the same per-account record the
    // incremental path diffs against — and recorded under this response's
    // token, so the first poll after it can tell what it gained.
    const ShownViews views = current_views(user_id, perms);
    record_shown(shown_key, head_before_scan, views);

    // Stands in for an event committing while the walk below is in progress.
    if (post_scan_hook_for_test_) post_scan_hook_for_test_();
    // Rooms present in the response as a sidebar node only. Tracked so the
    // counts pass below skips them: it walks response.rooms.join, so a stub
    // left in that map would be handed an unread and a highlight count for a
    // channel its viewer is not allowed to read.
    std::set<std::string> stubbed;

    for (const auto& [room_id, view_int] : *views) {
        const RoomView view = static_cast<RoomView>(view_int);
        if (view == RoomView::kCategoryStub) {
            response.rooms.join[room_id] = category_stub(store_, room_id);
            stubbed.insert(room_id);
            continue;
        }

        JoinedRoom joined;
        joined.state.events = store_.get_state_events(room_id);
        // Use the paginated variant so we can set `prev_batch` to the
        // token the client needs for back-pagination. `next_pos` here is
        // the stream_position of the oldest row in the returned batch; the
        // client passes it back as `from` to /rooms/{id}/messages to fetch
        // events strictly older than this batch.
        // `user_id` as the viewer: an initial sync is a DELIVERY path, not a
        // history one. Without it a client that restarts mid-call — or that
        // reconnects after a network blip — silently loses the invite or
        // candidate batch addressed to it, and the call never establishes. With
        // it, this user sees their own signalling and no one else's; /messages
        // passes no viewer and so shows none of it to anybody. See
        // store/CallSignalling.h.
        //
        // `user_id` twice, for two unrelated rules that happen to take the same
        // argument: as the VIEWER, which admits this account's own addressed
        // call signalling (see store/CallSignalling.h), and as the IGNORING
        // USER, which drops non-state events sent by anyone they have blocked.
        // Both belong here rather than in a filter over the result — see
        // SqliteStore::get_room_events_paginated.
        auto [timeline_events, next_pos] = store_.get_room_events_paginated(
            room_id, limits::kDefaultTimelineLimit, "b", std::nullopt, user_id, user_id);
        joined.timeline.events = std::move(timeline_events);
        std::reverse(joined.timeline.events.begin(), joined.timeline.events.end());
        // `limited` is true when more history exists beyond this batch; the
        // probe-row trick in get_room_events_paginated sets next_pos iff so.
        joined.timeline.limited = next_pos.has_value();
        if (next_pos) {
            joined.timeline.prev_batch = "s" + std::to_string(*next_pos);
        }

        response.rooms.join[room_id] = std::move(joined);
    }

    apply_server_wide_state(
        store_, response, -1, head_before_scan,
        [&](const std::string& room_id) {
            return response.rooms.join.count(room_id) && !stubbed.count(room_id);
        },
        [] { return std::optional<std::string>(); });

    // One grouped query for mentions across every room, rather than one per
    // room inside the loop — each store call serialises behind the store's
    // single global mutex, and an initial sync visits every joined channel.
    auto mentions = store_.get_unread_mention_counts(user_id);
    for (auto& [room_id, joined] : response.rooms.join) {
        if (stubbed.count(room_id)) continue;
        joined.unread_count = store_.count_unread(user_id, room_id);
        auto it = mentions.find(room_id);
        joined.highlight_count = it == mentions.end() ? 0 : it->second;
    }

    // Account data, complete rather than a delta: this caller has no token, so
    // there is nothing to take a delta against, and everything they have is
    // new to them.
    for (auto& doc : store_.get_all_account_data(user_id)) {
        if (auto event = account_data_event(doc.type, doc.content_json)) {
            response.account_data.push_back(std::move(*event));
        }
    }
    // Read markers, for the rooms this response actually contains — which is
    // the visibility gate, already applied above. A marker for a room that is
    // absent from rooms.join is DROPPED rather than attached: the account may
    // have read a channel it can no longer view, and hanging its room id off
    // the response would say the channel exists to somebody the rest of this
    // function has just decided must not be told. `stubbed` is excluded for
    // the same reason it is excluded from the counts: a category stub is a
    // name and an ordering, and a read position inside it is contents.
    for (const auto& marker : store_.get_read_markers(user_id)) {
        auto it = response.rooms.join.find(marker.room_id);
        if (it == response.rooms.join.end()) continue;
        if (stubbed.count(marker.room_id)) continue;
        if (auto event = fully_read_event(store_, marker)) {
            it->second.account_data.push_back(std::move(*event));
        }
    }

    attach_direct_rooms(store_, user_id, response);
    // A fresh client learns its pending invites here; an established one is
    // told again on every delivered incremental response (see deliver()).
    attach_pending_invites(store_, config_, user_id, response);

    response.next_batch = mint_token(user_id, head_before_scan);
    return response;
}

SyncResult SyncEngine::build_incremental_sync(const std::string& user_id, int64_t since_pos,
                                              const std::string& shown_key,
                                              int64_t* out_covered_pos, bool* out_truncated) {
    SyncResult result;
    SyncResponse& response = result.response;
    PermissionsEngine perms(store_, config_);

    // `delivered_max` is the highest stream position actually scanned. It is
    // what next_batch must be built from: the old code fetched at most `limit`
    // events and then set next_batch to the GLOBAL stream head, so anything
    // past the limit — or anything inserted between the fetch and the head
    // read — was skipped permanently.
    int64_t delivered_max = since_pos;
    constexpr int kScanLimit = 1000;
    // `scan_head` is the stream head as of the scan's own snapshot, taken under
    // the store lock that serialises writes. Reading the head separately after
    // the scan — as this did — leaves a window in which an insert commits with
    // a position at or below the head we then read but above anything the scan
    // returned. next_batch jumped over it and no later sync ever asked for it:
    // that event was lost to this client for good.
    int64_t scan_head = since_pos;
    auto events =
        store_.get_events_since(user_id, since_pos, delivered_max, scan_head, kScanLimit);

    if (post_scan_hook_for_test_) post_scan_hook_for_test_();

    // When the scan was not cut short by the limit, this user has been offered
    // everything on the stream, so their token can jump to the global head even
    // though most of those rows were other people's rooms. Leaving it pinned to
    // the highest VISIBLE row meant a client in a quiet channel re-scanned the
    // same widening range on every poll, and — worse — came back from any
    // spurious wake with next_batch unchanged, which the desktop client treats
    // as a no-progress reply and punishes with an escalating backoff.
    //
    // Only safe when the scan was complete: if it hit the limit there are
    // certainly rows past `delivered_max` this user still needs, and skipping
    // to the head would drop them permanently.
    const bool truncated = static_cast<int>(events.size()) >= kScanLimit;
    if (!truncated) {
        delivered_max = std::max(delivered_max, scan_head);
    }
    if (out_truncated) *out_truncated = truncated;

    std::set<std::string> newly_joined_rooms;
    std::set<std::string> invited_rooms;
    // Cache visibility decisions so we don't recompute for every event in
    // the same room (hot path during bursts).
    std::unordered_map<std::string, RoomView> view_cache;
    auto view_of = [&](const std::string& room_id) -> RoomView {
        auto it = view_cache.find(room_id);
        if (it != view_cache.end()) return it->second;
        RoomView view = cached_room_view(view_cache_, store_, perms, user_id, room_id);
        view_cache.emplace(room_id, view);
        return view;
    };
    // "May this user be told the room exists" — the LISTING rule, used by the
    // invite trigger below. Equal to the free can_view_room() above
    // (is_category_room || VIEW_CHANNEL) and therefore to `!= kNone`; if you
    // ever change one, change both, or invites and the sidebar will disagree
    // about which rooms are namable.
    auto can_view = [&](const std::string& room_id) {
        return view_of(room_id) != RoomView::kNone;
    };
    // Same caching, for the same reason: the scan can return many rows per
    // room and this is one query each.
    std::unordered_map<std::string, std::string> membership_cache;
    auto membership_of = [&](const std::string& room_id) -> const std::string& {
        auto it = membership_cache.find(room_id);
        if (it == membership_cache.end()) {
            it = membership_cache.emplace(room_id, store_.get_membership(room_id, user_id))
                     .first;
        }
        return it->second;
    };

    // Joined rooms in which a channel-permission override changed inside this
    // range and which the reader can no longer view at all. Candidates for a
    // rooms.leave "no_access" entry — see the departures pass below.
    std::set<std::string> lost_view_rooms;

    for (auto& event : events) {
        // feat/sync-invites' invite trigger, kept AHEAD of the view switch: a
        // room this user has only been invited to contributes no timeline and
        // no state, so it must not fall through to the join-section handling
        // below.
        //
        // can_view() is `view_of() != kNone`, deliberately not `== kFull`. The
        // old predicate this replaced was `VIEW_CHANNEL || is_category`, and
        // `!= kNone` is exactly that set — so invite delivery is unchanged by
        // the category work. Requiring kFull would silently drop an invite into
        // a category the invitee cannot view yet, which is precisely the case
        // an invite exists to resolve.
        const bool own_member_event =
            event.type == std::string(event_type::kRoomMember) &&
            event.state_key.has_value() && *event.state_key == user_id;
        if (own_member_event &&
            membership_of(event.room_id) == std::string(membership::kInvite)) {
            // The ignore filter in get_events_since exempts STATE events, and
            // an invite IS one — this user's own m.room.member — so the scan
            // hands it over however the invite arrived. That exemption is right
            // (dropping member events empties the reader's member list) and it
            // is why the block has to be applied here, on the sender of the
            // invite rather than on the sender of the row.
            //
            // `event.sender` rather than a fresh get_invite_sender() lookup:
            // this IS the invite event, so its sender is the inviter by
            // definition, and a second read would only introduce a way for the
            // delta path and the restatement path to disagree about the same
            // invite. attach_pending_invites has no event in hand and so has to
            // ask the store; both end up on the same answer.
            if (store_.is_ignoring(user_id, event.sender)) continue;
            if (can_view(event.room_id)) invited_rooms.insert(event.room_id);
            continue;
        }

        const RoomView view = view_of(event.room_id);
        if (view == RoomView::kNone) {
            if (event.type == event_type::kChannelPermissions) {
                lost_view_rooms.insert(event.room_id);
            }
            continue;
        }

        if (view == RoomView::kCategoryStub) {
            // Name and ordering changes keep the sidebar node correct. Nothing
            // else: in particular the event never reaches `timeline`, so a
            // message sent into a category — which EventHandler permits, it
            // has no notion of categories at all — is not delivered to anyone
            // who lacks VIEW_CHANNEL on it. That is the incremental half of
            // the same rule build_initial_sync applies with category_stub().
            if (!is_category_stub_state(event)) continue;
            auto& joined = response.rooms.join[event.room_id];
            joined.state.events.push_back(std::move(event));
            continue;
        }

        if (event.type == std::string(event_type::kRoomMember)
            && event.state_key.has_value()
            && *event.state_key == user_id) {
            auto membership = event.content.data.value("membership", "");
            if (membership == "join") {
                newly_joined_rooms.insert(event.room_id);
            }
        }

        auto& joined = response.rooms.join[event.room_id];
        if (event.state_key.has_value()) {
            joined.state.events.push_back(event);
        }
        joined.timeline.events.push_back(std::move(event));
    }

    for (const auto& room_id : invited_rooms) {
        attach_invite(store_, user_id, room_id, response);
    }

    // ── rooms.leave: rooms this reader must drop (audit 2026-11-15, R-1) ──
    //
    // The scan above cannot see these by construction: it joins on CURRENT
    // membership, and a departure is the thing that ends it. So they come from
    // room_departures (schema v31), which the store writes on every join ->
    // leave/ban and for every joined member of a deleted room, numbered on
    // the event stream. Bounded by `delivered_max` exactly as account data is
    // below, so next_batch covers what this response says and nothing more.
    for (const auto& departure : store_.get_room_departures(user_id, since_pos, delivered_max)) {
        LeftRoom left;
        left.reason = departure.reason;
        if (departure.reason != SqliteStore::kDepartureDeleted) {
            // Re-joined since: the room is the reader's again, and the join
            // (with full state) is what they are told — or, if it sits above
            // this range, what the next poll tells them. Saying "drop it"
            // here would remove a room they are in.
            if (membership_of(departure.room_id) == membership::kJoin) continue;
            // The reader's own member event, as the Matrix leave section
            // carries it. Also what separates a kick from a leave, which the
            // store cannot: both are a 'leave' row, and only the event knows
            // who wrote it. Skipped when the current member event is not a
            // leave or ban — the handler writes the membership row a moment
            // before it emits the event, and a poll in that window sends the
            // departure with no event rather than the stale join.
            auto own = store_.get_state_event(departure.room_id,
                                              std::string(event_type::kRoomMember), user_id);
            if (own) {
                const auto m = own->content.data.value("membership", "");
                if (m == membership::kBan) {
                    left.reason = "ban";
                    left.timeline.push_back(std::move(*own));
                } else if (m == membership::kLeave) {
                    left.reason = own->sender == user_id ? "leave" : "kick";
                    left.timeline.push_back(std::move(*own));
                }
            }
        }
        response.rooms.join.erase(departure.room_id);
        result.leave[departure.room_id] = std::move(left);
    }

    // Lost VIEW_CHANNEL through a channel override that landed in this range.
    // The reader is still joined (every account is, see auth/AutoJoin.cpp), so
    // there is no departure row; what changed is that they may no longer be
    // shown the room at all.
    //
    // ONLY WHEN THE READER IS KNOWN TO HAVE SEEN THE ROOM, which is what the
    // read-marker test is for: a marker can only be written by a member who
    // held VIEW_CHANNEL (EventHandler::handle_read_marker). Without that gate
    // this would name, to every member, each private channel they have never
    // been able to see whenever someone edited its overrides — the room-id
    // disclosure /joined_rooms was fixed to stop. A room the reader could see
    // but never opened is not covered here; the client reconciles that case,
    // and every role change (which writes no room event), against
    // GET /joined_rooms, which applies the same visibility rule as this sync.
    for (const auto& room_id : lost_view_rooms) {
        if (result.leave.count(room_id)) continue;
        if (membership_of(room_id) != membership::kJoin) continue;
        if (store_.get_read_marker(user_id, room_id) <= 0) continue;
        response.rooms.join.erase(room_id);
        result.leave[room_id] = LeftRoom{"no_access", {}};
    }

    // ── Rooms gained or lost without a membership change (audit 3) ──────
    //
    // See SyncEngine::shown_at(). Diffed against what the response that
    // minted `since` left this device able to see. A gained room is restated
    // like a newly joined one — full state for kFull, the sidebar stub for a
    // category — so the client can name it; a lost one the reader is still
    // joined to is dropped as "no_access", which also covers what the
    // override pass below cannot see: role changes, and rooms the reader
    // could see but never opened. (A lost room the reader LEFT is the
    // departures pass's, above.)
    //
    // Recorded (by deliver()) under delivered_max, the position next_batch
    // is built from.
    // It cannot spin: the next poll's `since` is that position, and its
    // record is the set this response has just restated.
    std::map<std::string, RoomView> gained_rooms;
    {
        const ShownViews now_views = current_views(user_id, perms);
        const ShownViews before = shown_at(shown_key, since_pos);
        if (before && before != now_views) {
            for (const auto& [room_id, view_int] : *now_views) {
                const auto view = static_cast<RoomView>(view_int);
                auto it = before->find(room_id);
                const auto was =
                    it == before->end() ? RoomView::kNone : static_cast<RoomView>(it->second);
                // Gains only: none -> stub/full, stub -> full.
                if (view == was || was == RoomView::kFull) continue;
                if (result.leave.count(room_id)) continue;
                gained_rooms.emplace(room_id, view);
            }
            for (const auto& [room_id, was] : *before) {
                (void)was;
                if (now_views->count(room_id) || result.leave.count(room_id)) continue;
                if (membership_of(room_id) != membership::kJoin) continue;
                response.rooms.join.erase(room_id);
                result.leave[room_id] = LeftRoom{"no_access", {}};
            }
        }
        result.shown_views = now_views;
        result.shown_pos = delivered_max;
    }
    for (const auto& [room_id, view] : gained_rooms) {
        auto& joined = response.rooms.join[room_id];
        if (view == RoomView::kFull) {
            joined.state.events = store_.get_state_events(room_id);
        } else {
            joined.state.events = category_stub(store_, room_id).state.events;
        }
    }

    bool joined_direct_room = false;
    for (const auto& room_id : newly_joined_rooms) {
        // Re-checked rather than assumed: only kFull gets the whole state
        // dump. `newly_joined_rooms` is only populated on the kFull path, so
        // this cannot currently be a stub — the guard is here so that stays
        // true if the population above ever moves.
        if (view_of(room_id) != RoomView::kFull) continue;
        auto state = store_.get_state_events(room_id);
        auto& joined = response.rooms.join[room_id];
        joined.state.events = std::move(state);
        joined_direct_room = joined_direct_room || store_.is_direct_room(room_id);
    }
    // The DM set only changes when this user lands in a direct room, so that is
    // the only incremental sync that needs to restate it.
    if (joined_direct_room) attach_direct_rooms(store_, user_id, response);

    // ── Account data, as a delta ─────────────────────────────────────────
    //
    // Bounded by `delivered_max`, the same position next_batch is built from,
    // and not by the head: a document written after this scan sits above the
    // token this response hands back, so it is picked up by the next poll —
    // which its own wake has already scheduled — instead of being delivered
    // under a token that does not cover it. That is the identical rule the
    // event scan follows two screens up, and for the identical reason.
    //
    // AHEAD of the counts pass below, deliberately. A read marker set on
    // another device puts its room into rooms.join with nothing else in it,
    // and that room's unread count is the number the other device's badge is
    // wrong about. Attaching after the counts would deliver the marker and
    // leave the count stale for another poll.
    for (auto& doc : store_.get_account_data_changed(user_id, since_pos, delivered_max)) {
        if (auto event = account_data_event(doc.type, doc.content_json)) {
            response.account_data.push_back(std::move(*event));
        }
    }
    for (const auto& marker : store_.get_read_markers_changed(user_id, since_pos, delivered_max)) {
        // kFull, not `!= kNone`. The listing exemption that lets a category
        // appear in the sidebar is not permission to see what happens inside
        // one, and a read position is inside one. A marker for a room this
        // account can no longer view is dropped entirely — it is their own
        // row, but delivering it would name a room the visibility rules have
        // stopped naming, which is how a "per-user" section becomes a channel
        // oracle. See docs/membership-vs-visibility.md.
        if (view_of(marker.room_id) != RoomView::kFull) continue;
        // And a member, which the initial-sync path gets for free by walking
        // get_joined_rooms(). A marker is only writable by a member — the
        // handler checks — but a membership can END after one is written, and
        // a room this account has left must not reappear in its sidebar
        // because a row about it moved.
        if (membership_of(marker.room_id) != std::string(membership::kJoin)) continue;
        if (auto event = fully_read_event(store_, marker)) {
            response.rooms.join[marker.room_id].account_data.push_back(std::move(*event));
        }
    }

    // A server name/icon or screen-share write in a room this reader cannot
    // see still reaches them; and a gained room's state dump does not carry
    // that room's stale copy. Before the counts pass, so a room added here
    // carries its counts.
    apply_server_wide_state(
        store_, response, since_pos, delivered_max,
        [&](const std::string& room_id) {
            return view_of(room_id) == RoomView::kFull &&
                   membership_of(room_id) == std::string(membership::kJoin);
        },
        [&]() -> std::optional<std::string> {
            for (const auto& room_id : store_.get_joined_rooms(user_id)) {
                if (view_of(room_id) == RoomView::kFull) return room_id;
            }
            return std::nullopt;
        });

    auto mentions = store_.get_unread_mention_counts(user_id);
    for (auto& [room_id, joined] : response.rooms.join) {
        // A sidebar stub carries no counts — see category_stub().
        if (view_of(room_id) != RoomView::kFull) continue;
        joined.unread_count = store_.count_unread(user_id, room_id);
        auto it = mentions.find(room_id);
        joined.highlight_count = it == mentions.end() ? 0 : it->second;
    }

    response.next_batch = mint_token(user_id, delivered_max);
    // Same POSITION as next_batch by construction, and that is the point: what
    // the client is told it has seen and what a wait treats as seen must be the
    // one number, or one of the two is wrong. next_batch is now that number put
    // through a keyed permutation — the wait keeps the raw value, because it is
    // internal and is compared as an ordering, which the token deliberately is
    // not.
    if (out_covered_pos) *out_covered_pos = delivered_max;
    return result;
}

} // namespace bsfchat
