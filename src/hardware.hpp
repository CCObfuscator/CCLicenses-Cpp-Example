#pragma once

#include <string>

namespace hardware {

// CC-HWID: identifies this computer by several independent parts instead of a single value.
//
// Each part is hashed together with the application name, so serial numbers never leave the
// computer. The server recognises the computer while most of its parts are the same: a new disk,
// more memory or a reinstalled Windows do not need a reset. Nothing is stored on the computer, so
// there is nothing to delete to look like a new one. It does not need administrator rights.
std::string id(const std::string& app_name);

} // namespace hardware
