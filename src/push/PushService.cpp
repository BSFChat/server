#include "push/PushService.h"
#include "push/GatewayPolicy.h"

#include "auth/Permissions.h"
#include "core/Logger.h"

#include <bsfchat/Constants.h>

#include <httplib.h>

#include <algorithm>
#include <chrono>
#include <optional>
#include <set>

namespace bsfchat {

using json = nlohmann::json;

namespace {

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// Splits "https://host:port/path" into a client origin and a request path, the
// way httplib::Client wants it. Mirrors the parsing OidcAuth already does for
// the JWKS URI.
bool split_url(const std::string& url, std::string& origin, std::string& path) {
    auto scheme_end = url.find("://");
    if (scheme_end == std::string::npos) return false;
    auto host_start = scheme_end + 3;
    if (host_start >= url.size()) return false;
    auto path_start = url.find('/', host_start);
    if (path_start == std::string::npos) {
        origin = url;
        path = "/";
    } else {
        origin = url.substr(0, path_start);
        path = url.substr(path_start);
    }
    return !origin.empty();
}

} // namespace

bool PushService::is_valid_level(const std::string& level) {
    return level == kLevelAll || level == kLevelMentions || level == kLevelNone;
}

PushService::PushService(SqliteStore& store, const Config& config)
    : store_(store), config_(config) {
    transport_ = [this](const std::string& url, const std::string& body) {
        return post_to_gateway(url, body);
    };
}

PushService::~PushService() {
    stop();
}

void PushService::set_transport(Transport transport) {
    if (transport) transport_ = std::move(transport);
}

// ── Evaluation (request thread; no network I/O) ────────────────────────────

int PushService::evaluate_message(const MessageNotification& n, PermissionsEngine& perms) {
    if (!config_.push.enabled) return 0;
    if (n.event_type != std::string(event_type::kRoomMessage)) return 0;

    // One query, bounded by "members of this room who registered a pusher"
    // rather than by room size, and already excluding the sender — nobody should
    // be notified about their own message.
    auto candidates = store_.list_room_pusher_candidates(n.room_id, n.sender);
    if (candidates.empty()) return 0;

    const bool is_dm = store_.is_direct_room(n.room_id);
    auto levels = store_.get_room_notify_levels(n.room_id);

    std::set<std::string> mentioned(n.mentioned.begin(), n.mentioned.end());
    mentioned.erase(kRoomMentionSentinel); // room-wide is tracked separately
    // Role sentinels are not user ids and must never be matched against one.
    // They cannot appear here — evaluate_message is handed role IDS in their own
    // field — but `mentioned` comes from the send path's flattened list in some
    // call shapes, so the same defence @room gets is worth having.
    for (auto it = mentioned.begin(); it != mentioned.end();) {
        it = (it->rfind(kRoleMentionPrefix, 0) == 0) ? mentioned.erase(it) : std::next(it);
    }

    // "Was this user named by the message?" — directly, by @room, or by a role
    // they hold. Cached per user because a user may have several pushers and
    // the answer is asked three times per pusher (notify decision, sound tweak,
    // priority).
    //
    // THE ROLE FAN-OUT LIVES HERE, and it is a loop over the room's pusher
    // candidates rather than over the role's members. That ordering is what
    // keeps a 500-member role cheap: the work is bounded by "people in this
    // room with a registered pusher", which is the set this function already
    // had to walk, and never by the size of the role. perms.roles_of() is a
    // memoised read — the VIEW_CHANNEL check just above it, for the same user,
    // has already populated that cache — so a role check costs a small vector
    // comparison and no query.
    std::map<std::string, bool> mention_cache;
    auto is_mentioned = [&](const std::string& user_id) -> bool {
        auto cached = mention_cache.find(user_id);
        if (cached != mention_cache.end()) return cached->second;
        bool hit = n.room_wide_mention || mentioned.count(user_id) > 0;
        if (!hit && !n.mentioned_role_ids.empty()) {
            const auto& held = perms.roles_of(user_id);
            hit = std::any_of(n.mentioned_role_ids.begin(), n.mentioned_role_ids.end(),
                              [&](const std::string& role_id) {
                                  return std::find(held.begin(), held.end(), role_id)
                                         != held.end();
                              });
        }
        mention_cache.emplace(user_id, hit);
        return hit;
    };

    // Cached per user because a user may have several pushers.
    std::map<std::string, bool> notify_cache;
    auto should_notify = [&](const std::string& user_id) -> bool {
        auto cached = notify_cache.find(user_id);
        if (cached != notify_cache.end()) return cached->second;

        bool decision = [&] {
            // A user who cannot see the channel must never be told about its
            // messages, whatever their notification level says. This is the same
            // gate /sync applies, so push can't become a side channel that leaks
            // the existence or content of a hidden channel.
            //
            // It is the ONLY visibility gate a role mention gets, and it has to
            // be: a direct mention is filtered when it is written (the send path
            // drops a target without VIEW_CHANNEL), but a role mention is one
            // row that names nobody, so nothing can be filtered at write time.
            // A member who holds @Moderators but is denied VIEW_CHANNEL on this
            // channel reaches exactly this line and stops here — being told
            // "there is a message in #leadership" is the disclosure, whether or
            // not the payload carries any text.
            if (!perms.can(user_id, n.room_id, permission::kViewChannel)) return false;

            // The ignore list (schema v29), and this is the delivery path where
            // it matters most. /sync filters a blocked account's messages out
            // of the timeline, so without this the reader gets a phone
            // notification naming a person whose messages they have blocked,
            // opens the app, and finds nothing there — the harassment arrives
            // and the evidence does not.
            //
            // Above the mention test on purpose. A DIRECT mention by a blocked
            // account is the exact case a block is bought for, and the level
            // logic below would let it through at every setting except "none".
            //
            // Checked per candidate, like the VIEW_CHANNEL gate it sits under,
            // and cached with it by the same notify_cache — one primary-key
            // probe per recipient who has a pusher registered, on a path that
            // has already done a permission evaluation for each of them.
            if (store_.is_ignoring(user_id, n.sender)) return false;

            const bool is_mentioned_here = is_mentioned(user_id);

            // Default: everything in a DM (there is no such thing as an
            // uninteresting message in a two-person conversation), mentions only
            // in a channel (so joining a busy server doesn't mean a phone
            // buzzing all day).
            std::string level = is_dm ? kLevelAll : kLevelMentions;
            auto it = levels.find(user_id);
            if (it != levels.end() && is_valid_level(it->second)) level = it->second;

            if (level == kLevelNone) return false;
            if (level == kLevelAll) return true;
            // kLevelMentions. A role mention IS a mention, so "mentions only"
            // lets it through — that setting means "interrupt me when somebody
            // is addressing me", and being one of the @Moderators a message
            // called for is exactly that. "none" still silences it, because
            // that setting means "never interrupt me here" and a role mention
            // is not an escalation that outranks the reader's own choice.
            return is_mentioned_here;
        }();

        notify_cache.emplace(user_id, decision);
        return decision;
    };

    // Looked up at most once per message, and only if some recipient's pusher
    // is at a level that carries them.
    std::optional<std::optional<std::string>> sender_display_name_cache;
    auto sender_display_name = [&]() -> const std::optional<std::string>& {
        if (!sender_display_name_cache) {
            sender_display_name_cache = store_.get_display_name(n.sender);
        }
        return *sender_display_name_cache;
    };
    // A DM has no name of its own — it is titled by who is in it, and the
    // client never reads m.room.name for one — so the sender fields are the
    // whole of its title and there is nothing to add.
    std::optional<std::optional<std::string>> room_name_cache;
    auto room_name = [&]() -> const std::optional<std::string>& {
        if (!room_name_cache) {
            room_name_cache.emplace();
            if (!is_dm) {
                auto ev = store_.get_state_event(n.room_id,
                                                 std::string(event_type::kRoomName), "");
                if (ev) {
                    const auto& c = ev->content.data;
                    if (c.is_object() && c.contains("name") && c["name"].is_string() &&
                        !c["name"].get_ref<const std::string&>().empty()) {
                        *room_name_cache = c["name"].get<std::string>();
                    }
                }
            }
        }
        return *room_name_cache;
    };

    std::vector<SqliteStore::QueuedPush> queue;
    queue.reserve(candidates.size());
    for (const auto& pusher : candidates) {
        if (!should_notify(pusher.user_id)) continue;

        // Matrix push-gateway notify shape. One device per row: retry and
        // rejection accounting are per-pushkey, and a single failing device
        // must not hold up or duplicate delivery to the others.
        json device = {
            {"app_id", pusher.app_id},
            {"pushkey", pusher.pushkey},
        };
        auto data = json::parse(pusher.data_json, nullptr, false);
        if (!data.is_discarded() && data.is_object()) device["data"] = std::move(data);
        // A role mention gets the same sound and the same priority a direct
        // mention does. This is the whole of the "must produce the same
        // notification behaviour" requirement on the wire: nothing downstream
        // can tell the two apart, so a device cannot rank one below the other.
        const bool named = is_mentioned(pusher.user_id);
        if (named) {
            device["tweaks"] = {{"sound", "default"}};
        }

        json notification = {
            {"event_id", n.event_id},
            {"room_id", n.room_id},
            {"prio", (named || is_dm) ? "high" : "low"},
            {"counts", {{"unread", store_.count_unread(pusher.user_id, n.room_id)}}},
            {"devices", json::array({std::move(device)})},
        };
        // What leaves this server, to a third party.
        //
        // `event_id_only` is the spec's privacy mode: the gateway — and
        // whatever provider sits behind it — is told that something happened in
        // a room, never what was said or by whom. It is the DEFAULT here, not
        // an opt-in, because a pusher that simply omits `format` has expressed
        // no consent to shipping message bodies to a third party, and because
        // the payload is also stored in push_queue in the clear until delivery.
        // An operator who runs their own gateway and wants rich notifications
        // raises push.default_payload deliberately.
        //
        // An explicit request replaces the default in either direction, so a
        // client asking for privacy always outranks the deployment. It never
        // gets more than push.max_payload — refused at /pushers/set, and
        // clamped again here for a pusher stored before the operator lowered
        // the ceiling. A stored format this build does not recognise is read
        // as event_id_only, never as the default.
        //
        // `sender` and `type` are withheld in the privacy mode too. They used to
        // be sent unconditionally, which handed a gateway operator a per-message
        // social graph while the mode's whole claim was that it discloses
        // nothing about the message. `prio` and `counts.unread` do remain: they
        // are what the device needs to rank the alert and draw a badge, and
        // dropping them would break the feature rather than tighten it. They
        // still tell a gateway "this one was a mention or a DM" — there is no
        // mode here that discloses nothing at all.
        std::string_view level = pusher.format.empty()
                                     ? std::string_view(config_.push.default_payload)
                                     : push_payload::level_for_format(pusher.format);
        if (level.empty()) level = push_payload::kEventIdOnly;
        const auto ceiling = config_.push.effective_max_payload();
        if (push_payload::rank(level) > push_payload::rank(ceiling)) level = ceiling;
        const int rank = push_payload::rank(level);

        if (rank >= push_payload::rank(push_payload::kNames)) {
            notification["type"] = n.event_type;
            notification["sender"] = n.sender;
            if (const auto& name = sender_display_name()) {
                notification["sender_display_name"] = *name;
            }
            if (const auto& name = room_name()) notification["room_name"] = *name;
        }
        // The one line that separates "names" from "full". Nothing else in
        // this function may copy from n.content.
        if (rank >= push_payload::rank(push_payload::kFull)) {
            notification["content"] = n.content;
        }

        SqliteStore::QueuedPush q;
        // What this notification is about, kept alongside the frozen payload so
        // a redaction can find and destroy the row before it is dispatched.
        q.event_id = n.event_id;
        q.user_id = pusher.user_id;
        q.app_id = pusher.app_id;
        q.pushkey = pusher.pushkey;
        q.url = pusher.url;
        q.payload = json{{"notification", std::move(notification)}}.dump();
        queue.push_back(std::move(q));
    }

    if (queue.empty()) return 0;
    // A local INSERT and nothing more. Delivery happens on the worker thread.
    store_.enqueue_pushes(queue);
    {
        // These devices now show a count for this room; notify_read() owes
        // them a clear once it is read.
        std::lock_guard lock(badged_mutex_);
        if (badged_.size() >= kMaxBadged) badged_.clear();
        for (const auto& q : queue) badged_.emplace(q.user_id, n.room_id);
    }
    wake_worker();
    return static_cast<int>(queue.size());
}

void PushService::wake_worker() {
    {
        std::lock_guard lock(wake_mutex_);
        ++wake_seq_;
    }
    wake_cv_.notify_all();
}

int PushService::notify_read(const std::string& user_id, const std::string& room_id) {
    if (!config_.push.enabled) return 0;
    {
        // Nothing was pushed for this room since the last clear: there is no
        // badge to clear, and this is the common case — one set lookup.
        std::lock_guard lock(badged_mutex_);
        if (!badged_.count({user_id, room_id})) return 0;
    }
    // Still unread (a marker short of the end): the badge is still right.
    if (store_.count_unread(user_id, room_id) != 0) return 0;
    {
        std::lock_guard lock(badged_mutex_);
        // Re-checked: two racing markers must not both send the clear.
        if (!badged_.erase({user_id, room_id})) return 0;
    }

    std::vector<SqliteStore::QueuedPush> queue;
    for (const auto& pusher : store_.get_pushers(user_id)) {
        json device = {
            {"app_id", pusher.app_id},
            {"pushkey", pusher.pushkey},
        };
        auto data = json::parse(pusher.data_json, nullptr, false);
        if (!data.is_discarded() && data.is_object()) device["data"] = std::move(data);
        // No event_id, type, sender or content at any payload level: this says
        // only what event_id_only already says (a room and a count).
        json notification = {
            {"room_id", room_id},
            {"prio", "low"},
            {"counts", {{"unread", 0}}},
            {"devices", json::array({std::move(device)})},
        };
        SqliteStore::QueuedPush q;
        q.user_id = pusher.user_id;
        q.app_id = pusher.app_id;
        q.pushkey = pusher.pushkey;
        q.url = pusher.url;
        q.payload = json{{"notification", std::move(notification)}}.dump();
        queue.push_back(std::move(q));
    }
    if (queue.empty()) return 0;
    store_.enqueue_pushes(queue);
    wake_worker();
    return static_cast<int>(queue.size());
}

// ── Delivery (worker thread) ───────────────────────────────────────────────

int64_t PushService::backoff_for(int attempts) const {
    int64_t delay = config_.push.base_backoff_ms;
    // Shift rather than pow, and stop doubling well before overflow.
    for (int i = 0; i < attempts && i < 20; ++i) {
        delay *= 2;
        if (delay >= config_.push.max_backoff_ms) break;
    }
    return std::min(delay, config_.push.max_backoff_ms);
}

PushService::GatewayResponse PushService::post_to_gateway(const std::string& url,
                                                          const std::string& body) const {
    GatewayResponse out;
    std::string origin;
    std::string path;
    if (!split_url(url, origin, path)) {
        // log_safe: rows written by an older build predate the URL validation
        // in PushHandler, so this string has never been checked.
        get_logger()->warn("Push: pusher URL is not a valid absolute URL, dropping: {}",
                           log_safe(url));
        // Treat as a permanent failure by reporting a 4xx: retrying a malformed
        // URL forever accomplishes nothing.
        out.transport_ok = true;
        out.status = 400;
        return out;
    }

    httplib::Client client(origin);
    client.set_connection_timeout(config_.push.connect_timeout_s);
    client.set_read_timeout(config_.push.request_timeout_s);
    client.set_write_timeout(config_.push.request_timeout_s);
    client.set_follow_location(false);

    auto res = client.Post(path, body, "application/json");
    if (!res) return out; // transport failure — retryable

    out.transport_ok = true;
    out.status = res->status;

    // The gateway reports devices it could not deliver to. A rejected pushkey
    // means the device is gone for good (app uninstalled, token revoked), so the
    // pusher is removed rather than retried.
    auto parsed = json::parse(res->body, nullptr, false);
    if (!parsed.is_discarded() && parsed.is_object()) {
        auto it = parsed.find("rejected");
        if (it != parsed.end() && it->is_array()) {
            for (const auto& entry : *it) {
                if (entry.is_string()) out.rejected.push_back(entry.get<std::string>());
            }
        }
    }
    return out;
}

PushService::DrainResult PushService::drain_once() {
    DrainResult result;

    // Claim under the store lock, then release it. Everything below this line
    // runs with NO store mutex held — the whole reason the queue exists is that
    // the server serialises all DB access, so holding that lock across an
    // outbound HTTP request would stall every other request in the process.
    auto batch = store_.claim_due_pushes(now_ms(), config_.push.batch_size,
                                         config_.push.lease_ms);
    if (batch.empty()) return result;

    for (const auto& item : batch) {
        // Shutting down: each item can cost a full gateway timeout and stop()
        // waits for this thread. What is left keeps its row and goes out when
        // the lease runs out, like after a crash.
        if (stopping_.load()) break;
        // The allowlist is re-checked at delivery, not only at /pushers/set. A
        // pusher registered while the allowlist was default-open (audit-data
        // finding 6), or before the operator removed a gateway or turned off
        // allow_internal_gateway, is otherwise an egress feed that outlives the
        // policy that should have ended it. Such a pusher is deleted with its
        // row: re-registering under the current policy is the only way back.
        if (std::string why; !gateway_url_allowed(item.url, config_.push, why)) {
            get_logger()->warn("Push: dropping pusher for {} — gateway {} is no longer allowed ({})",
                               log_safe(item.user_id), log_safe(item.url), why);
            store_.delete_pusher(item.user_id, item.app_id, item.pushkey);
            store_.delete_queued_push(item.id);
            ++result.failed;
            continue;
        }

        auto response = transport_(item.url, item.payload);

        // The gateway is a third-party HTTP endpoint, so its response is
        // untrusted input and may only affect the pusher this request was
        // actually about.
        //
        // This used to honour the whole `rejected` list with
        // DELETE FROM pushers WHERE pushkey = ? — unscoped by user and never
        // checked against the pushkeys the request carried. Any gateway could
        // therefore answer one notification with a list of pushkeys and delete
        // those rows for every account on the server. One notify carries
        // exactly one device, so exactly one pushkey can be rejected by it, and
        // the row it belongs to is the one named by the queue entry rather than
        // the one named by the gateway.
        const bool rejected_this =
            std::find(response.rejected.begin(), response.rejected.end(), item.pushkey) !=
            response.rejected.end();

        if (rejected_this) {
            // A rejection means the device is gone for good (app uninstalled,
            // token revoked), so the pusher is removed rather than retried.
            store_.delete_pusher(item.user_id, item.app_id, item.pushkey);
        }
        if (response.rejected.size() > (rejected_this ? 1u : 0u)) {
            // Not fatal, but a gateway naming devices it was never given is
            // either broken or probing, and an operator should see it.
            get_logger()->warn(
                "Push: gateway at {} rejected {} pushkey(s) for a notification that carried "
                "one; ignoring the ones it was not sent",
                log_safe(item.url), response.rejected.size());
        }

        // A 2xx (or an explicit rejection, which is a definitive answer) retires
        // the row. Anything else is retried with backoff: 5xx and transport
        // failures because the gateway may recover, 4xx because retrying a
        // handful of times before giving up is cheaper than losing a
        // notification to a transient misconfiguration.
        const bool done = rejected_this || (response.transport_ok && response.status >= 200 &&
                                            response.status < 300);
        if (done) {
            store_.delete_queued_push(item.id);
            ++result.delivered;
            continue;
        }

        ++result.failed;
        const int64_t next_at = now_ms() + backoff_for(item.attempts);
        if (!store_.reschedule_queued_push(item.id, config_.push.max_attempts, next_at)) {
            get_logger()->warn(
                "Push: giving up on notification for {} after {} attempts (last status {})",
                log_safe(item.user_id), config_.push.max_attempts, response.status);
        }
    }
    return result;
}

void PushService::worker_loop() {
    while (running_.load()) {
        DrainResult result;
        // Sampled BEFORE the drain: a push queued while it runs (after its
        // claim) must not be mistaken for one it already saw, or it sits out a
        // whole poll interval.
        const uint64_t seen = wake_seq_.load();
        try {
            result = drain_once();
        } catch (const std::exception& e) {
            // Never let the worker die: a dead worker means notifications stop
            // silently and the queue grows without bound.
            get_logger()->error("Push: delivery pass failed: {}", e.what());
        }

        // Something was delivered this pass, so there may be more due right now.
        if (result.delivered > 0 || result.failed > 0) continue;

        std::unique_lock lock(wake_mutex_);
        wake_cv_.wait_for(lock, std::chrono::milliseconds(config_.push.worker_poll_ms),
                          [&] { return !running_.load() || wake_seq_.load() != seen; });
    }
}

void PushService::start() {
    if (!config_.push.enabled) {
        get_logger()->info("Push notifications disabled (push.enabled = false)");
        return;
    }
    if (running_.exchange(true)) return;
    stopping_ = false;
    worker_ = std::thread([this] { worker_loop(); });
    get_logger()->info(
        "Push delivery worker started (gateway-agnostic; {} queued notification(s) pending)",
        store_.count_queued_pushes());
}

void PushService::stop() {
    {
        // Under the worker's wait lock, or the notify can land between its
        // predicate check and its block and be lost.
        std::lock_guard lock(wake_mutex_);
        if (!running_.exchange(false)) return;
        stopping_ = true;
    }
    wake_cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

} // namespace bsfchat
