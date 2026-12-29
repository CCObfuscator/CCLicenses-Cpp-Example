#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <json.hpp>

namespace cclicenses {

// The server answered, and the answer is no: wrong key, expired, banned, other computer...
struct LicenseError : std::runtime_error { using runtime_error::runtime_error; };
// The answer cannot be trusted. Treat it as an attack, never as a network problem.
struct UntrustedServerError : std::runtime_error { using runtime_error::runtime_error; };
// The server could not be reached.
struct NetworkError : std::runtime_error { using runtime_error::runtime_error; };

std::string sha256_hex(const void* data, size_t size);

// Client for the CCLicenses API v1. Each session creates its own Ed25519 key pair and signs every
// request; every answer must be signed with the key of your application.
class Client {
public:
    Client(std::string api_url, std::string app_name, std::string owner_id, const std::string& public_key_hex, std::vector<std::string> tls_pins = {});
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // Opens a session. It does not grant access by itself: sign in afterwards.
    void hello(const std::string& version, const std::string& program_hash = "");
    // Signs in with a license key. The first time, the key is activated for this computer.
    nlohmann::json license(const std::string& key, const std::string& hwid, const std::string& code = "");
    // Creates a user with a password, using a key nobody has used.
    nlohmann::json register_user(const std::string& username, const std::string& password, const std::string& key, const std::string& hwid);
    nlohmann::json login(const std::string& username, const std::string& password, const std::string& hwid, const std::string& code = "");
    // Asks again if the license is still valid.
    nlohmann::json check();
    // Counts this computer against "Devices per user".
    nlohmann::json register_device();
    // Reads a value you created in console > Variables.
    std::string variable(const std::string& id);
    // Link to a file you added in console > Files. It works once and lasts 60 seconds.
    std::string file_url(const std::string& id);
    void logout();

private:
    using Fields = std::vector<std::pair<std::string, std::string>>;
    struct Response { unsigned long status = 0; std::string timestamp, signature, body; };

    nlohmann::json call(const std::string& type, const Fields& fields = {});
    nlohmann::json post(Fields form);
    Response send(const std::string& body);
    void verify(const Response& response) const;
    void check_pins(void* request) const;

    std::string app_name_, owner_id_;
    std::vector<std::string> pins_;
    std::array<uint8_t, 32> server_key_{}, session_public_{};
    std::array<uint8_t, 64> session_secret_{};
    std::string session_id_, nonce_;
    uint64_t counter_ = 0;
    std::mutex one_at_a_time_; // each request uses the nonce of the previous answer
    std::wstring path_;
    bool https_ = true;
    void* http_ = nullptr;
    void* connection_ = nullptr;
};

// Signs in and keeps checking while the program runs, so a ban, a pause or the end of the license
// takes effect in about a minute and not at the next start.
class Guard {
public:
    // on_lost is called once, from another thread, when the program must stop working.
    Guard(Client& client, std::string key, std::string hwid, std::string version, std::string program_hash, std::function<void(std::string)> on_lost);
    ~Guard();

    // Throws if the license is not valid or the server cannot be reached. Do not start without it.
    void start(std::chrono::seconds check_every);
    void stop();
    std::time_t expires_at() const { return expires_at_; }

private:
    void sign_in();
    void watch(std::chrono::seconds check_every);
    void read_expiry(const nlohmann::json& data);

    Client& client_;
    std::string key_, hwid_, version_, program_hash_;
    std::function<void(std::string)> on_lost_;
    std::atomic<std::time_t> expires_at_{0};
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_ = false;
};

} // namespace cclicenses
