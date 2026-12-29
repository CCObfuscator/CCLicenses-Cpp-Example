#include "program_file.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <vector>

#include <windows.h>

#include "cclicenses.hpp"

std::string program_file::hash() {
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
    std::ifstream file(std::filesystem::path(path), std::ios::binary);
    const std::vector<char> data((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    return cclicenses::sha256_hex(data.data(), data.size());
}
