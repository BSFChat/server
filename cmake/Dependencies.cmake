include(FetchContent)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)

# Protocol library (local path for development, GitHub for CI/Docker)
if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/../protocol/CMakeLists.txt)
    FetchContent_Declare(bsfchat_protocol SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../protocol)
else()
    FetchContent_Declare(bsfchat_protocol GIT_REPOSITORY https://github.com/BSFChat/protocol.git GIT_TAG main GIT_SHALLOW TRUE)
endif()

FetchContent_Declare(
    spdlog
    GIT_REPOSITORY https://github.com/gabime/spdlog.git
    # v1.14.1's bundled fmt trips a consteval check in Xcode 26's clang;
    # v1.15.x updates fmt past the break.
    GIT_TAG        v1.15.2
    GIT_SHALLOW    TRUE
)

FetchContent_Declare(
    httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG        v0.47.0
    GIT_SHALLOW    TRUE
)

FetchContent_Declare(
    tomlplusplus
    GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
    GIT_TAG        v3.4.0
    GIT_SHALLOW    TRUE
)

set(HTTPLIB_COMPILE ON CACHE BOOL "" FORCE)
# Response compression: gzip and nothing else, decided here rather than by
# whatever happens to be installed on the build machine.
#
# httplib turns each codec on only if it finds the library at configure time.
# The Docker builder had no zlib headers, so every release image served every
# response uncompressed (a 100-event history page left the origin at ~5 MB),
# while a developer build with libbrotli-dev installed negotiated brotli at the
# encoder's default quality 11, which took ~2 s of CPU per 4.6 MB page against
# ~0.25 s for gzip. gzip is what every client and Cloudflare accept, and its
# default level costs little next to building the JSON in the first place.
# The Dockerfile installs zlib1g-dev; REQUIRE makes a builder without it a
# configure error instead of another silently uncompressed image.
set(HTTPLIB_REQUIRE_ZLIB ON CACHE BOOL "" FORCE)
set(HTTPLIB_USE_BROTLI_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZSTD_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(SPDLOG_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(bsfchat_protocol spdlog httplib tomlplusplus)
