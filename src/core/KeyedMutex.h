#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace bsfchat {

// One mutex per string key, created on first use and dropped when nobody holds
// or waits for it. For serialising requests that must not run concurrently
// with ANOTHER request for the same key (a client retry of one transaction id)
// without serialising everything else.
class KeyedMutex {
public:
    class Guard {
    public:
        Guard(KeyedMutex& owner, std::string key) : owner_(&owner), key_(std::move(key)) {
            {
                std::lock_guard lock(owner_->mutex_);
                auto& slot = owner_->held_[key_];
                if (!slot.mutex) slot.mutex = std::make_shared<std::mutex>();
                ++slot.users;
                mutex_ = slot.mutex;
            }
            mutex_->lock();
        }
        ~Guard() {
            mutex_->unlock();
            std::lock_guard lock(owner_->mutex_);
            auto it = owner_->held_.find(key_);
            if (it != owner_->held_.end() && --it->second.users == 0) owner_->held_.erase(it);
        }
        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;

    private:
        KeyedMutex* owner_;
        std::string key_;
        std::shared_ptr<std::mutex> mutex_;
    };

private:
    struct Slot {
        std::shared_ptr<std::mutex> mutex;
        int users = 0;
    };
    std::mutex mutex_;
    std::map<std::string, Slot> held_;
};

} // namespace bsfchat
