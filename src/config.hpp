#pragma once

#include <chrono>
#include <string>
#include <vector>

// Values of YOUR application: console > Applications > Integration.
//
// Keep them compiled into the program. In an editable file (json, ini...) anyone could replace the
// address and the public key, and point the program to a fake server.
// None of them is secret. Never add your seller key here.
namespace config {

inline const std::string api_url = "https://YOUR-LICENSES-HOST/api/v1/";
inline const std::string app_name = "YOUR_APP_NAME";
inline const std::string owner_id = "YOUR_OWNER_ID";
inline const std::string public_key = "YOUR_PUBLIC_KEY"; // 64 hex characters

// Sent when connecting. "Minimum client build" in App settings can reject old versions.
inline const std::string version = "1.0.0";

// Optional TLS pins: base64 SHA-256 of a public key in the certificate chain. Leave it empty to use
// normal certificate checks. If you use it, always add a second backup pin (see README).
inline const std::vector<std::string> tls_pins = {};

// How often the license is checked again. Must stay below 120 seconds.
inline constexpr std::chrono::seconds check_every{60};

} // namespace config
