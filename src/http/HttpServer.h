#pragma once

#include <httplib.h>
#include <atomic>
#include <string>
#include <memory>
#include <mutex>

namespace bsfchat {

struct Config;

class HttpServer {
public:
    explicit HttpServer(const Config& config);
    ~HttpServer();

    httplib::Server& server() { return server_; }

    // Binds the listening socket (port 0: any free port, see port()). Throws
    // std::runtime_error naming the address when it is taken. start() calls
    // it; calling it first is for a caller that needs the port before
    // serving. Idempotent.
    void bind();
    int port() const { return port_; }

    // Serves until stop(). Returns at once if stop() was already called.
    void start();
    // Safe from any thread and at any time, including before start(). Final:
    // a stopped server does not start again.
    void stop();

private:
    httplib::Server server_;
    std::string bind_address_;
    int port_;
    bool bound_ = false;
    std::atomic<bool> stop_requested_{false};
    std::mutex stop_mutex_;
    bool stopped_ = false;
    int workers_;
    int max_workers_;
};

} // namespace bsfchat
