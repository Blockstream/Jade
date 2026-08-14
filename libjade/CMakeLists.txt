cmake_minimum_required(VERSION 3.16) # same we use in idf
project(libjade C CXX)

execute_process(COMMAND git -C "${CMAKE_CURRENT_SOURCE_DIR}/.." describe --tags
    OUTPUT_VARIABLE LIBJADE_GIT_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
set(LIBJADE_FIRMWARE_VERSION "${LIBJADE_GIT_VERSION}" CACHE STRING "Firmware version")
string(LENGTH "${LIBJADE_FIRMWARE_VERSION}" LIBJADE_VERSION_LENGTH)
if(NOT LIBJADE_FIRMWARE_VERSION MATCHES "^[0-9]+(\\.[0-9]+)+(.*)?$" OR LIBJADE_VERSION_LENGTH GREATER_EQUAL 32)
    message(WARNING "Invalid firmware version '${LIBJADE_FIRMWARE_VERSION}'; using 0.0.0")
    set(LIBJADE_FIRMWARE_VERSION "0.0.0" CACHE STRING "Firmware version" FORCE)
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Choose the type of build (Debug|Release|RelWithDebInfo|MinSizeRel|Sanitize)" FORCE)
  message(STATUS "Building in ${CMAKE_BUILD_TYPE} mode (default)")
else()
  message(STATUS "Building in ${CMAKE_BUILD_TYPE} mode (user provided or cached)")
endif()

if(DEFINED ENV{IDF_PATH})
    set(IDF_PATH $ENV{IDF_PATH})
    message(STATUS "Using IDF_PATH from environment: ${IDF_PATH}")
else()
    message(FATAL_ERROR "IDF_PATH is not defined. Please set the IDF_PATH environment variable.")
endif()

find_package(Threads REQUIRED)
set(CMAKE_POSITION_INDEPENDENT_CODE ON CACHE BOOL "Build position-independent code" FORCE)

set(mbedtls_targets mbedtls mbedcrypto mbedx509 everest p256m)
set(ENABLE_TESTING CACHE BOOL OFF)
set(ENABLE_PROGRAMS CACHE BOOL OFF)
set(GEN_FILES CACHE BOOL OFF)
add_subdirectory(${IDF_PATH}/components/mbedtls/mbedtls
                 ${CMAKE_CURRENT_BINARY_DIR}/mbedtls)

set(CBOR_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../managed_components/espressif__cbor/tinycbor/src")
set(CBOR_MAX_RECURSIONS 20)
file(GLOB CBOR_SOURCES "${CBOR_SOURCE_DIR}/*.c")
add_library(cbor_target STATIC ${CBOR_SOURCES})
target_include_directories(cbor_target PUBLIC "${CBOR_SOURCE_DIR}")
target_compile_definitions(cbor_target PRIVATE CBOR_PARSER_MAX_RECURSIONS=${CBOR_MAX_RECURSIONS})
set(CBOR_INCLUDE_DIR "${CBOR_SOURCE_DIR}")
set(ESP_MOCKED "${CMAKE_CURRENT_SOURCE_DIR}/include")

set(OTPAUTH_MIGRATE_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../components/google-otpauth-migrate")
file(GLOB OTPAUTH_MIGRATE_SOURCES "${OTPAUTH_MIGRATE_SOURCE_DIR}/*.c")
add_library(otpauth_migrate_target STATIC "${OTPAUTH_MIGRATE_SOURCES}")
target_include_directories(otpauth_migrate_target PUBLIC "${OTPAUTH_MIGRATE_SOURCE_DIR}")
set(OTPAUTH_MIGRATE_INCLUDE_DIR "${OTPAUTH_MIGRATE_SOURCE_DIR}")

# Note -DVERIFY enables (expensive) libsecp256k1 verification
set(CMAKE_C_FLAGS_DEBUG "-O0 -ggdb3 -DVERIFY -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-protector-strong")
# TODO: remove this when Clang gets a stable support for stack clash protection on MacOS
if(NOT APPLE)
    string(APPEND CMAKE_C_FLAGS_DEBUG " -fstack-clash-protection")
endif()

# FIXME: revisit what flags we want in release/production
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")

if(CMAKE_BUILD_TYPE STREQUAL "Sanitize")
    add_compile_options(-O1 -ggdb -fsanitize=address -fsanitize=undefined -fsanitize=alignment -fsanitize-address-use-after-scope -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address -fsanitize=undefined -fsanitize=alignment -fsanitize-address-use-after-scope -fno-sanitize-recover=all)
endif()

option(LOG "Enable libjade logging" OFF)
if (NOT LOG)
    add_compile_options(-DCONFIG_LOG_DEFAULT_LEVEL_NONE)
endif()

option(COVERAGE "Enable libjade profile coverage" OFF)
if (COVERAGE)
    add_compile_options(-fprofile-arcs -ftest-coverage)
    add_link_options(-lgcov --coverage)
endif()

# CI mode defaults to ON since libjade is typically used for testing
option(CI "Enable CI (auto-click) mode" ON)
if (CI)
    add_compile_options(-DCONFIG_DEBUG_UNATTENDED_CI)
endif()

option(CAMERA "Enable libjade camera support" OFF)
if (CAMERA)
    add_compile_options(-DCONFIG_LIBJADE_CAMERA)
endif()

set(JADE_DISPLAY "v2" CACHE STRING "Jade display to emulate (v1 or v2)")
set_property(CACHE JADE_DISPLAY PROPERTY STRINGS v1 v2)
if(JADE_DISPLAY STREQUAL "v1")
    set(JADE_DISPLAY_WIDTH 240)
    set(JADE_DISPLAY_HEIGHT 135)
else()
    set(JADE_DISPLAY_WIDTH 320)
    set(JADE_DISPLAY_HEIGHT 170)
endif()
message(STATUS "Emulating Jade display ${JADE_DISPLAY}: ${JADE_DISPLAY_WIDTH}x${JADE_DISPLAY_HEIGHT}")

set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN YES)

# for consistency with the Jade build - we can change if needed
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-exceptions")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fno-rtti")

set(COMMON_INCLUDES
  ${CBOR_INCLUDE_DIR}
  ${OTPAUTH_MIGRATE_INCLUDE_DIR}
  ${CMAKE_CURRENT_BINARY_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/..
  ${CMAKE_CURRENT_SOURCE_DIR}/../main
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core/upstream/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/assets
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/esp32_bsdiff
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/include
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core/upstream
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core/upstream/src
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core/upstream/src/ccan
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core
  ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core/upstream/src/secp256k1/include
  ${IDF_PATH}/components/http_parser
)

set(COMMON_SRC
  libjade.c
  ${IDF_PATH}/components/http_parser/http_parser.c
)

# Jade does its own payload CBOR (TinyCBOR) - only the UR transport
# layer of the cUR component is needed
set(UR_ENVELOPE_ONLY ON CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../components/cUR
                 ${CMAKE_CURRENT_BINARY_DIR}/cur)

# libjade.so
add_library(jade SHARED ${COMMON_SRC})
target_link_libraries(jade PRIVATE m z ur cbor_target otpauth_migrate_target mbedtls mbedcrypto mbedx509)
target_include_directories(jade PRIVATE ${COMMON_INCLUDES})

# libjade.c textually #includes the k_quirc sources, so the QR decoder is
# configured here rather than by components/k_quirc/CMakeLists.txt (which only
# applies to the ESP-IDF component build). These must stay in step with the
# definitions that file and the top-level CMakeLists.txt set for the firmware:
# without them the qr_qvga_* fixtures exercised a materially different
# recognition path from the one that actually ships. Attached to the source
# file, not a target, so any future target compiling libjade.c inherits them.
set_source_files_properties(libjade.c PROPERTIES COMPILE_OPTIONS
  "-Wall;-W;-Wno-format;-Wno-unused-function;-Wno-unused-parameter;-Wno-sign-compare;-Wno-missing-field-initializers;-Wno-narrowing")
set_source_files_properties(libjade.c PROPERTIES COMPILE_DEFINITIONS
  "K_QUIRC_ADAPTIVE_THRESHOLD;K_QUIRC_BILINEAR_THRESHOLD;K_QUIRC_THRESHOLD_GRID=6;QUIRC_FLOOD_FILL_STACK=1024")
target_compile_definitions(jade PRIVATE LIBJADE_BUILD LIBJADE_FIRMWARE_VERSION=\"${LIBJADE_FIRMWARE_VERSION}\" CBOR_PARSER_MAX_RECURSIONS=${CBOR_MAX_RECURSIONS})

# libjade selfcheck overrides - used for internal firmware unit tests.
# build with -DSELFCHECK=<test> to link libjade/selfcheck/<test>.c
# Note SELFCHECK is ignored for daemon builds.
set(SELFCHECK "" CACHE STRING "Link a given debug_selfcheck implementation for testing")
if(NOT "${SELFCHECK}" STREQUAL "")
    target_compile_definitions(jade PRIVATE SELFCHECK=${SELFCHECK})
endif()

# libjade.a
add_library(jade_static STATIC ${COMMON_SRC})
target_link_libraries(jade_static PRIVATE m z mbedtls mbedcrypto mbedx509 ur)
target_include_directories(jade_static PRIVATE ${COMMON_INCLUDES})
target_compile_definitions(jade_static PRIVATE LIBJADE_BUILD LIBJADE_FIRMWARE_VERSION=\"${LIBJADE_FIRMWARE_VERSION}\" CBOR_PARSER_MAX_RECURSIONS=${CBOR_MAX_RECURSIONS})
target_compile_definitions(jade PRIVATE CONFIG_DISPLAY_WIDTH=${JADE_DISPLAY_WIDTH} CONFIG_DISPLAY_HEIGHT=${JADE_DISPLAY_HEIGHT})
target_compile_definitions(jade_static PRIVATE CONFIG_DISPLAY_WIDTH=${JADE_DISPLAY_WIDTH} CONFIG_DISPLAY_HEIGHT=${JADE_DISPLAY_HEIGHT})

add_executable(libjade_daemon daemon.c)
target_link_libraries(libjade_daemon PRIVATE jade_static ur cbor_target otpauth_migrate_target m z mbedtls mbedcrypto mbedx509 Threads::Threads)
target_include_directories(libjade_daemon PRIVATE ${COMMON_INCLUDES})

# Assets
set(ASSETS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../components/assets)

add_custom_command(OUTPUT asset_data.inc
    COMMAND python3 ${ASSETS_DIR}/gen_assets.py ${ASSETS_DIR}/asset_data.json ${CMAKE_CURRENT_BINARY_DIR}/asset_data.inc
    DEPENDS ${ASSETS_DIR}/gen_assets.py ${ASSETS_DIR}/asset_data.json
    VERBATIM)

add_custom_command(OUTPUT asset_data_testnet.inc
    COMMAND python3 ${ASSETS_DIR}/gen_assets.py ${ASSETS_DIR}/asset_data_testnet.json ${CMAKE_CURRENT_BINARY_DIR}/asset_data_testnet.inc
    DEPENDS ${ASSETS_DIR}/gen_assets.py ${ASSETS_DIR}/asset_data_testnet.json
    VERBATIM)

add_custom_target(asset_data DEPENDS asset_data.inc asset_data_testnet.inc)
add_dependencies(jade asset_data)
add_dependencies(jade_static asset_data)

target_compile_options(jade PRIVATE -Werror=unused-result)
target_compile_options(jade_static PRIVATE -Werror=unused-result)
target_compile_options(libjade_daemon PRIVATE -Werror=unused-result)
