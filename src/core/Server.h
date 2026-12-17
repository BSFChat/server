#pragma once

#include "auth/OidcAuth.h"
#include "core/Config.h"
#include "core/DatabaseLock.h"
#include "http/HttpServer.h"
#include "store/SqliteStore.h"
#include "sync/SyncEngine.h"

#include <memory>
#include <mutex>

namespace bsfchat {

class MediaReaper;
class MediaStorage;
class VoiceHandler;
class PushService;

class Server {
public:
    explicit Server(Config config);
    ~Server();

    // Blocks while serving. Returns without serving if stop() came first.
    void start();
    // Callable from any ordinary thread while start() runs, at any stage of
    // it. NOT from a signal handler: it locks and joins.
    void stop();

    Config& config() { return config_; }
    SqliteStore& store() { return *store_; }
    SyncEngine& sync_engine() { return *sync_engine_; }

private:
    void register_routes();

    std::mutex lifecycle_mutex_;
    bool stopping_ = false;  // under lifecycle_mutex_

    Config config_;
    // Declared before store_ so it is released after the store closes. See
    // core/DatabaseLock.h (audit 2-2026-11-18 S2-10).
    std::unique_ptr<DatabaseLock> db_lock_;
    std::unique_ptr<SqliteStore> store_;
    std::unique_ptr<SyncEngine> sync_engine_;
    // Owns the out-of-band push delivery worker; started/stopped with the
    // server, like the voice reaper.
    std::unique_ptr<PushService> push_service_;
    std::unique_ptr<OidcAuth> oidc_auth_;
    std::unique_ptr<HttpServer> http_server_;
    std::shared_ptr<MediaStorage> media_storage_;
    // Collects media nothing references any more. Like the voice reaper and
    // the push worker, it is a member so start()/stop() can own its thread.
    std::unique_ptr<MediaReaper> media_reaper_;
    std::shared_ptr<VoiceHandler> voice_handler_;
};

} // namespace bsfchat
