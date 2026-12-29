#include "hardware.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <vector>

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include "cclicenses.hpp"

namespace {

// code => values. The codes and how many values each one keeps are fixed by the server.
using Parts = std::map<std::string, std::vector<std::string>>;

std::string upper(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return static_cast<char>(c < 128 ? std::toupper(c) : c); });
    return text;
}

std::string hex(const uint8_t* data, size_t size) {
    std::string out;
    for (size_t i = 0; i < size; ++i) { out += "0123456789ABCDEF"[data[i] >> 4]; out += "0123456789ABCDEF"[data[i] & 15]; }
    return out;
}

// Many boards leave texts such as "Default string": they would be equal on thousands of computers.
bool is_real(const std::string& value) {
    std::string serial;
    const size_t bar = value.rfind('|');
    for (const char c : value.substr(bar == std::string::npos ? 0 : bar + 1))
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) serial += c;
    if (serial.size() < 4 || serial.find_first_not_of(serial[0]) == std::string::npos) return false;
    for (const char* start : {"TOBEFILLED", "BASEBOARDSERIAL", "MOTHERBOARDSERIAL", "BOARDSERIAL", "123456789", "0123456789"})
        if (serial.starts_with(start)) return false;
    static const std::set<std::string> placeholders = {"DEFAULTSTRING", "SYSTEMSERIALNUMBER", "SERIALNUMBER", "NONE", "NOTSPECIFIED", "NOTAPPLICABLE", "NOTAVAILABLE",
        "NOTPROVIDED", "UNKNOWN", "INVALID", "EMPTY", "03000200040005000006000700080009"};
    return !placeholders.contains(serial);
}

void add(Parts& parts, const std::string& code, const std::string& value) {
    std::string clean;
    for (const char c : upper(value)) {
        const bool space = c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\0';
        if (!space) clean += c;
        else if (!clean.empty() && clean.back() != ' ') clean += ' ';
    }
    while (!clean.empty() && clean.back() == ' ') clean.pop_back();
    if (is_real(clean)) parts[code].push_back(clean);
}

std::string read_text(HKEY key, const char* path, const char* name, DWORD flags = 0) {
    char value[512];
    DWORD size = sizeof(value);
    return RegGetValueA(key, path, name, RRF_RT_REG_SZ | flags, nullptr, value, &size) == ERROR_SUCCESS ? std::string(value) : std::string();
}

std::vector<std::string> subkeys(HKEY key) {
    std::vector<std::string> names;
    char name[256];
    for (DWORD i = 0, size = sizeof(name); RegEnumKeyExA(key, i, name, &size, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS; ++i, size = sizeof(name)) names.emplace_back(name);
    return names;
}

void read_disks(Parts& parts, HKEY parent, const std::string& path) {
    HKEY key;
    if (RegOpenKeyExA(parent, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    const bool is_disk = read_text(key, nullptr, "DeviceType") == "DiskPeripheral" || read_text(key, nullptr, "Type") == "DiskPeripheral";
    if (is_disk && !upper(read_text(key, nullptr, "Identifier")).starts_with("USB")) add(parts, "dk", read_text(key, nullptr, "SerialNumber"));
    for (const auto& name : subkeys(key)) read_disks(parts, key, name);
    RegCloseKey(key);
}

void read_displays(Parts& parts) {
    const std::string path = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    for (const auto& name : subkeys(key)) {
        const std::string device = read_text(key, name.c_str(), "MatchingDeviceId");
        if (upper(device).starts_with("PCI")) add(parts, "gp", device);
    }
    RegCloseKey(key);
}

// Goes through the SMBIOS structures: 1 = system, 2 = motherboard, 4 = processor, 17 = memory module.
// The table is asked to Windows directly: the copy in the registry has the serial numbers removed.
void read_firmware(Parts& parts) {
    std::vector<uint8_t> data(GetSystemFirmwareTable('RSMB', 0, nullptr, 0));
    if (data.empty() || GetSystemFirmwareTable('RSMB', 0, data.data(), static_cast<DWORD>(data.size())) != data.size()) return;
    for (size_t start = 8; start + 4 <= data.size();) {
        const uint8_t type = data[start], length = data[start + 1];
        if (length < 4 || start + length > data.size()) return;
        std::vector<std::string> texts;
        size_t next = start + length;
        while (next < data.size() && data[next] != 0) {
            const auto stop = std::find(data.begin() + static_cast<std::ptrdiff_t>(next), data.end(), uint8_t{0});
            if (stop == data.end()) return;
            texts.emplace_back(data.begin() + static_cast<std::ptrdiff_t>(next), stop);
            next = static_cast<size_t>(stop - data.begin()) + 1;
        }
        const auto text = [&](size_t offset) { return offset < length && data[start + offset] > 0 && data[start + offset] <= texts.size() ? texts[data[start + offset] - 1] : std::string(); };
        if (type == 1 && length >= 24) add(parts, "sm", hex(&data[start + 8], 16));
        if (type == 2) add(parts, "bb", text(5) + "|" + text(7));
        if (type == 4 && length >= 17) add(parts, "cp", hex(&data[start + 8], 8) + "|" + text(16));
        if (type == 17) add(parts, "rm", text(0x1A) + "|" + text(0x18));
        if (type == 127) return;
        start = next + (texts.empty() ? 2 : 1);
    }
}

void read_network_cards(Parts& parts) {
    ULONG size = 0;
    const ULONG flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
    GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
    std::vector<uint8_t> buffer(size);
    auto* card = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    if (buffer.empty() || GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, card, &size) != ERROR_SUCCESS) return;
    for (; card; card = card->Next) {
        if ((card->IfType != IF_TYPE_ETHERNET_CSMACD && card->IfType != IF_TYPE_IEEE80211) || card->PhysicalAddressLength != 6) continue;
        // Random addresses (second bit of the first byte) and virtual machine or VPN adapters change too often.
        const std::string address = hex(card->PhysicalAddress, 6);
        static const std::set<std::string> virtual_makers = {"005056", "000C29", "000569", "080027", "00155D", "001C42"};
        if ((card->PhysicalAddress[0] & 3) == 0 && !virtual_makers.contains(address.substr(0, 6))) add(parts, "mc", address);
    }
}

} // namespace

std::string hardware::id(const std::string& app_name) {
    Parts parts;
    read_firmware(parts);
    read_disks(parts, HKEY_LOCAL_MACHINE, "HARDWARE\\DEVICEMAP\\Scsi");
    read_displays(parts);
    read_network_cards(parts);
    add(parts, "os", read_text(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", RRF_SUBKEY_WOW6464KEY));

    std::string out = "cch1";
    for (const auto& [code, values] : parts) {
        std::set<std::string> hashes; // sorted and without repeated values
        for (const auto& value : values) {
            const std::string text = "cchwid1\n" + app_name + "\n" + code + "\n" + value;
            hashes.insert(cclicenses::sha256_hex(text.data(), text.size()).substr(0, 20));
        }
        size_t left = code == "rm" ? 4 : code == "dk" || code == "mc" ? 3 : code == "gp" ? 2 : 1;
        for (auto hash = hashes.begin(); hash != hashes.end() && left > 0; ++hash, --left) out += "." + code + *hash;
    }
    return out;
}
