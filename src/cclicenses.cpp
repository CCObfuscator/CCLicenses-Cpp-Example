#include "cclicenses.hpp"

#include <algorithm>
#include <cstdlib>
#include <ctime>

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>

extern "C" {
#include <monocypher-ed25519.h>
#include <monocypher.h>
}

namespace cclicenses {
namespace {

std::string hex(const uint8_t* data, size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) { out += digits[data[i] >> 4]; out += digits[data[i] & 15]; }
    return out;
}

bool unhex(const std::string& text, uint8_t* out, size_t size) {
    if (text.size() != size * 2) return false;
    auto nibble = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (size_t i = 0; i < size; ++i) {
        const int high = nibble(text[i * 2]), low = nibble(text[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<uint8_t>(high << 4 | low);
    }
    return true;
}

std::array<uint8_t, 32> sha256(const void* data, size_t size) {
    std::array<uint8_t, 32> out{};
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, static_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(size), out.data(), 32) != 0)
        throw std::runtime_error("SHA-256 is not available.");
    return out;
}

std::string url_encode(const std::string& text) {
    std::string out;
    for (const unsigned char c : text) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out += static_cast<char>(c);
        else { out += '%'; out += "0123456789ABCDEF"[c >> 4]; out += "0123456789ABCDEF"[c & 15]; }
    }
    return out;
}

std::string form_encode(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::string out;
    for (const auto& [name, value] : fields) out += (out.empty() ? "" : "&") + url_encode(name) + "=" + url_encode(value);
    return out;
}

std::wstring widen(const std::string& text) {
    std::wstring out(MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), static_cast<int>(out.size()));
    return out;
}

[[noreturn]] void network_error(const char* step) {
    throw NetworkError(std::string(step) + " (Windows error " + std::to_string(GetLastError()) + ")");
}

struct Request {
    HINTERNET handle;
    ~Request() { if (handle) WinHttpCloseHandle(handle); }
};

std::string header(HINTERNET request, const wchar_t* name) {
    wchar_t value[256];
    DWORD size = sizeof(value);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, name, value, &size, WINHTTP_NO_HEADER_INDEX)) return {};
    std::string out;
    for (DWORD i = 0; i < size / sizeof(wchar_t); ++i) out += static_cast<char>(value[i]);
    return out;
}

// Same value as: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
std::string pin_of(PCCERT_CONTEXT certificate) {
    BYTE* der = nullptr;
    DWORD size = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &certificate->pCertInfo->SubjectPublicKeyInfo, CRYPT_ENCODE_ALLOC_FLAG, nullptr, &der, &size)) return {};
    const auto digest = sha256(der, size);
    LocalFree(der);
    char text[64];
    DWORD length = sizeof(text);
    if (!CryptBinaryToStringA(digest.data(), 32, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, text, &length)) return {};
    return {text, length};
}

} // namespace

std::string sha256_hex(const void* data, size_t size) { return hex(sha256(data, size).data(), 32); }

Client::Client(std::string api_url, std::string app_name, std::string owner_id, const std::string& public_key_hex, std::vector<std::string> tls_pins)
    : app_name_(std::move(app_name)), owner_id_(std::move(owner_id)), pins_(std::move(tls_pins)) {
    if (!unhex(public_key_hex, server_key_.data(), 32)) throw std::invalid_argument("Set the 64-character public key of your application.");

    const std::wstring url = widen(api_url);
    wchar_t host[256];
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.lpszHostName = host;
    parts.dwHostNameLength = ARRAYSIZE(host);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) throw std::invalid_argument("The API address is not valid.");
    https_ = parts.nScheme == INTERNET_SCHEME_HTTPS;
    if (!https_ && std::wstring(host) != L"127.0.0.1" && std::wstring(host) != L"localhost") throw std::invalid_argument("The API address must use https.");
    path_.assign(parts.lpszUrlPath, parts.dwUrlPathLength);

    http_ = WinHttpOpen(L"CCLicenses-Cpp/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!http_) network_error("WinHTTP is not available");
    WinHttpSetTimeouts(http_, 15000, 15000, 15000, 15000);
    connection_ = WinHttpConnect(http_, host, parts.nPort, 0);
    if (!connection_) network_error("The connection could not be created");
}

Client::~Client() {
    crypto_wipe(session_secret_.data(), session_secret_.size());
    if (connection_) WinHttpCloseHandle(connection_);
    if (http_) WinHttpCloseHandle(http_);
}

void Client::hello(const std::string& version, const std::string& program_hash) {
    std::lock_guard lock(one_at_a_time_);
    std::array<uint8_t, 32> seed;
    if (BCryptGenRandom(nullptr, seed.data(), 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) throw std::runtime_error("Secure random numbers are not available.");
    crypto_ed25519_key_pair(session_secret_.data(), session_public_.data(), seed.data()); // also wipes the seed
    counter_ = 0;
    session_id_ = post({{"type", "hello"}, {"cver", version}, {"chash", program_hash}}).at("sid").get<std::string>();
}

nlohmann::json Client::license(const std::string& key, const std::string& hwid, const std::string& code) {
    return call("license", {{"key", key}, {"hwid", hwid}, {"code", code}});
}
nlohmann::json Client::register_user(const std::string& username, const std::string& password, const std::string& key, const std::string& hwid) {
    return call("register", {{"username", username}, {"pass", password}, {"key", key}, {"hwid", hwid}});
}
nlohmann::json Client::login(const std::string& username, const std::string& password, const std::string& hwid, const std::string& code) {
    return call("login", {{"username", username}, {"pass", password}, {"hwid", hwid}, {"code", code}});
}
nlohmann::json Client::check() { return call("check"); }
nlohmann::json Client::register_device() { return call("device"); }
std::string Client::variable(const std::string& id) { return call("var", {{"varid", id}}).at("message").get<std::string>(); }
std::string Client::file_url(const std::string& id) { return call("file", {{"fileid", id}}).at("url").get<std::string>(); }
void Client::logout() { call("logout"); }

nlohmann::json Client::call(const std::string& type, const Fields& fields) {
    std::lock_guard lock(one_at_a_time_);
    if (session_id_.empty()) throw std::logic_error("Call hello() first.");
    const std::string body = form_encode(fields);
    const std::string counter = std::to_string(++counter_);
    // These six lines, in this order, are what the server verifies.
    const std::string message = "CCL1\n" + type + "\n" + session_id_ + "\n" + counter + "\n" + nonce_ + "\n" + sha256_hex(body.data(), body.size());
    std::array<uint8_t, 64> signature;
    crypto_ed25519_sign(signature.data(), session_secret_.data(), reinterpret_cast<const uint8_t*>(message.data()), message.size());
    return post({{"type", type}, {"sid", session_id_}, {"ctr", counter}, {"n", nonce_}, {"sig", hex(signature.data(), 64)}, {"p", body}});
}

nlohmann::json Client::post(Fields form) {
    form.insert(form.end(), {{"app", app_name_}, {"ownerid", owner_id_}, {"cpub", hex(session_public_.data(), 32)}});
    const Response response = send(form_encode(form));
    // An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
    if (response.status >= 500 && response.signature.empty()) throw NetworkError("The license server is not available (" + std::to_string(response.status) + ").");
    if (response.body == "CC_INVALID_APP") throw LicenseError("Application not found. Check app_name and owner_id.");

    // Verify the exact bytes received, before reading anything from them.
    verify(response);
    const auto data = nlohmann::json::parse(response.body);
    if (data.value("ownerid", "") != owner_id_) throw UntrustedServerError("The answer belongs to another application.");
    if (const auto next = data.value("n", ""); !next.empty()) nonce_ = next;
    if (!data.value("success", false)) throw LicenseError(data.value("message", "Request rejected."));
    return data;
}

void Client::verify(const Response& response) const {
    std::array<uint8_t, 64> signature;
    if (response.timestamp.size() != 10 || !unhex(response.signature, signature.data(), 64)) throw UntrustedServerError("The answer is not signed.");
    // An old answer could have been recorded while the license was still valid.
    if (std::llabs(std::time(nullptr) - std::atoll(response.timestamp.c_str())) > 60) throw UntrustedServerError("The answer is too old. Check the date and time of this computer.");
    const std::string message = response.timestamp + response.body;
    if (crypto_ed25519_check(signature.data(), server_key_.data(), reinterpret_cast<const uint8_t*>(message.data()), message.size()) != 0)
        throw UntrustedServerError("The signature of the answer is not valid.");
}

Client::Response Client::send(const std::string& body) {
    const Request request{WinHttpOpenRequest(connection_, L"POST", path_.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, https_ ? WINHTTP_FLAG_SECURE : 0)};
    if (!request.handle) network_error("The request could not be created");
    DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.handle, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof(never));

    const DWORD size = static_cast<DWORD>(body.size());
    if (!WinHttpSendRequest(request.handle, L"Content-Type: application/x-www-form-urlencoded\r\n", static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, size, 0))
        network_error("The license server could not be reached");
    // The certificate is checked before sending the license key.
    if (!pins_.empty()) check_pins(request.handle);
    DWORD written = 0;
    if (!WinHttpWriteData(request.handle, body.data(), size, &written) || written != size) network_error("The request could not be sent");
    if (!WinHttpReceiveResponse(request.handle, nullptr)) network_error("The license server did not answer");

    Response response;
    DWORD length = sizeof(response.status);
    WinHttpQueryHeaders(request.handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &response.status, &length, WINHTTP_NO_HEADER_INDEX);
    response.timestamp = header(request.handle, L"x-signature-timestamp");
    response.signature = header(request.handle, L"x-signature-ed25519");
    char buffer[8192];
    for (DWORD read = 0;;) {
        if (!WinHttpReadData(request.handle, buffer, sizeof(buffer), &read)) network_error("The answer was interrupted");
        if (read == 0) break;
        response.body.append(buffer, read);
        if (response.body.size() > 1024 * 1024) throw UntrustedServerError("The answer is too large.");
    }
    return response;
}

void Client::check_pins(void* request) const {
    PCCERT_CONTEXT certificate = nullptr;
    DWORD size = sizeof(certificate);
    if (!https_ || !WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate, &size)) throw UntrustedServerError("TLS pins need an https address.");
    CERT_CHAIN_PARA parameters{};
    parameters.cbSize = sizeof(parameters);
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    bool matches = false;
    if (CertGetCertificateChain(nullptr, certificate, nullptr, certificate->hCertStore, &parameters, 0, nullptr, &chain)) {
        for (DWORD i = 0; !matches && chain->cChain > 0 && i < chain->rgpChain[0]->cElement; ++i)
            matches = std::find(pins_.begin(), pins_.end(), pin_of(chain->rgpChain[0]->rgpElement[i]->pCertContext)) != pins_.end();
        CertFreeCertificateChain(chain);
    }
    CertFreeCertificateContext(certificate);
    if (!matches) throw UntrustedServerError("The certificate of the server does not match the pinned keys.");
}

// ---- Guard -------------------------------------------------------------------------------------

Guard::Guard(Client& client, std::string key, std::string hwid, std::string version, std::string program_hash, std::function<void(std::string)> on_lost)
    : client_(client), key_(std::move(key)), hwid_(std::move(hwid)), version_(std::move(version)), program_hash_(std::move(program_hash)), on_lost_(std::move(on_lost)) {}

Guard::~Guard() { stop(); }

void Guard::start(std::chrono::seconds check_every) {
    sign_in();
    thread_ = std::thread([this, check_every] { watch(check_every); });
}

void Guard::stop() {
    { std::lock_guard lock(mutex_); stopping_ = true; }
    wake_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void Guard::sign_in() {
    client_.hello(version_, program_hash_);
    read_expiry(client_.license(key_, hwid_));
    client_.register_device();
}

void Guard::watch(std::chrono::seconds check_every) {
    constexpr int allowed_network_failures = 5;
    int failures = 0;
    for (;;) {
        {
            std::unique_lock lock(mutex_);
            if (wake_.wait_for(lock, check_every, [this] { return stopping_; })) return;
        }
        try {
            bool sign_in_again = false;
            try { read_expiry(client_.check()); }
            // The session may just have ended. A new sign-in tells whether the license is still good.
            catch (const LicenseError&) { sign_in_again = true; }
            catch (const NetworkError&) { sign_in_again = true; }
            if (sign_in_again) sign_in();
            failures = 0;
        } catch (const NetworkError& error) {
            if (++failures >= allowed_network_failures) return on_lost_(error.what());
        } catch (const std::exception& error) {
            return on_lost_(error.what());
        }
    }
}

void Guard::read_expiry(const nlohmann::json& data) {
    std::time_t last = 0;
    for (const auto& subscription : data.at("info").at("subscriptions")) last = std::max<std::time_t>(last, std::stoll(subscription.at("expiry").get<std::string>()));
    expires_at_ = last;
}

} // namespace cclicenses
