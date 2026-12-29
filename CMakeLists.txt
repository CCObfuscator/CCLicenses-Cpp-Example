cmake_minimum_required(VERSION 3.24)
project(LicensedApp LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Static runtime: the program is a single .exe that needs nothing else installed.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(NOT WIN32)
  message(FATAL_ERROR "This example uses WinHTTP and only builds on Windows.")
endif()

include(FetchContent)
# Both downloads are checked against a fixed hash.
FetchContent_Declare(monocypher
  URL https://monocypher.org/download/monocypher-4.0.2.tar.gz
  URL_HASH SHA256=38d07179738c0c90677dba3ceb7a7b8496bcfea758ba1a53e803fed30ae0879c
  SOURCE_SUBDIR none)
FetchContent_Declare(json
  URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.hpp
  URL_HASH SHA256=aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63
  DOWNLOAD_NO_EXTRACT TRUE
  SOURCE_SUBDIR none)
FetchContent_MakeAvailable(monocypher json)

add_executable(LicensedApp
  src/main.cpp
  src/cclicenses.cpp
  src/hardware.cpp
  src/program_file.cpp
  ${monocypher_SOURCE_DIR}/src/monocypher.c
  ${monocypher_SOURCE_DIR}/src/optional/monocypher-ed25519.c)
target_include_directories(LicensedApp PRIVATE
  ${monocypher_SOURCE_DIR}/src ${monocypher_SOURCE_DIR}/src/optional ${json_SOURCE_DIR})
target_compile_definitions(LicensedApp PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(LicensedApp PRIVATE winhttp bcrypt crypt32 advapi32 iphlpapi)
if(MSVC)
  target_compile_options(LicensedApp PRIVATE /W4 /utf-8 $<$<CONFIG:Release>:/guard:cf>)
  target_link_options(LicensedApp PRIVATE $<$<CONFIG:Release>:/guard:cf>)
endif()
