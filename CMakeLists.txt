cmake_minimum_required(VERSION 3.20)
project(holt VERSION 0.1.0 LANGUAGES C)

option(HOLT_WERROR "Treat compiler warnings as errors" ON)
option(HOLT_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(HOLT_BUILD_TESTS "Build C11 unit and e2e tests" ON)
option(HOLT_USE_LIBPQ "Link system libpq for native Postgres connection pooling" ON)
set(HOLYWISP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../holyWisp" CACHE PATH "Path to holyWisp repository for holywisp/app.h")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

add_library(holt_flags INTERFACE)
target_compile_definitions(holt_flags INTERFACE _GNU_SOURCE)
target_compile_options(holt_flags INTERFACE
  -Wall -Wextra -Wpedantic
  -Wshadow -Wvla -Wstrict-prototypes -Wmissing-prototypes
  -Wpointer-arith -Wwrite-strings -Wundef
  -Wno-unused-parameter
  -fno-common
)
if(HOLT_WERROR)
  target_compile_options(holt_flags INTERFACE -Werror)
endif()
if(HOLT_SANITIZE)
  target_compile_options(holt_flags INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(holt_flags INTERFACE -fsanitize=address,undefined)
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Release")
  target_compile_options(holt_flags INTERFACE -O3)
endif()

set(HOLT_PG_LIBS "")
set(HOLT_PG_INCS "")
if(HOLT_USE_LIBPQ)
  find_package(PostgreSQL QUIET)
  if(PostgreSQL_FOUND)
    set(HOLT_PG_LIBS ${PostgreSQL_LIBRARIES})
    set(HOLT_PG_INCS ${PostgreSQL_INCLUDE_DIRS})
    target_compile_definitions(holt_flags INTERFACE HOLT_HAVE_LIBPQ=1)
    message(STATUS "holt: libpq enabled (${PostgreSQL_LIBRARIES})")
  else()
    message(STATUS "holt: libpq not found; building without native libpq backend")
  endif()
endif()

set(HOLT_CURL_LIBS "")
set(HOLT_CURL_INCS "")
find_package(CURL QUIET)
if(CURL_FOUND)
  set(HOLT_CURL_LIBS ${CURL_LIBRARIES})
  set(HOLT_CURL_INCS ${CURL_INCLUDE_DIRS})
  target_compile_definitions(holt_flags INTERFACE HOLT_HAVE_CURL=1)
  message(STATUS "holt: libcurl enabled (${CURL_LIBRARIES})")
else()
  message(STATUS "holt: libcurl not found; HTTP vendor probes disabled")
endif()

# OpenSSL crypto powers the ContentKeeper sync probe (MD5 key derivation, AES-256-CBC).
# The existing HOLT_HAVE_OPENSSL macro stays undefined on purpose: it guards the
# Lightspeed Ed25519 signature check, which has never been live and would turn a
# signature mismatch into a hard probe failure if it were enabled here.
find_package(OpenSSL QUIET)
set(HOLT_SSL_LIBS "")
set(HOLT_SSL_INCS "")
if(OPENSSL_FOUND)
  set(HOLT_SSL_LIBS OpenSSL::Crypto)
  set(HOLT_SSL_INCS ${OPENSSL_INCLUDE_DIR})
  target_compile_definitions(holt_flags INTERFACE HOLT_HAVE_OPENSSL_CRYPTO=1)
  message(STATUS "holt: OpenSSL crypto enabled (${OPENSSL_VERSION})")
else()
  message(STATUS "holt: OpenSSL not found; ContentKeeper sync probe disabled")
endif()

set(HOLT_CORE_SOURCES
  src/c/auth.c
  src/c/bridge_db.c
  src/c/byod_route.c
  src/c/chat_service.c
  src/c/client_guard.c
  src/c/crypto.c
  src/c/domain_gate.c
  src/c/embed_policy.c
  src/c/filter_check.c
  src/c/filter_probes.c
  src/c/filter_vendor_probes.c
  src/c/filter_block_detect.c
  src/c/filter_settle.c
  src/c/giveaway_panel.c
  src/c/guard_ip_allow.c
  src/c/guard_routes.c
  src/c/holt.c
  src/c/identity_token.c
  src/c/lab_service.c
  src/c/pg_pool.c
  src/c/redis_client.c
  src/c/room.c
)

set(HOLT_HAS_HW_APP FALSE)
if(EXISTS "${HOLYWISP_DIR}/include/holywisp/app.h")
  set(HOLT_HAS_HW_APP TRUE)
  list(APPEND HOLT_CORE_SOURCES src/c/hw_module.c)
  message(STATUS "holt: holyWisp App ABI enabled (${HOLYWISP_DIR}/include/holywisp/app.h)")
endif()

add_library(holt STATIC ${HOLT_CORE_SOURCES})
set_target_properties(holt PROPERTIES OUTPUT_NAME holt)
target_include_directories(holt
  PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c ${HOLT_PG_INCS} ${HOLT_CURL_INCS} ${HOLT_SSL_INCS}
)
if(HOLT_HAS_HW_APP)
  target_include_directories(holt PUBLIC "${HOLYWISP_DIR}/include")
endif()
target_link_libraries(holt PUBLIC holt_flags Threads::Threads ${HOLT_PG_LIBS} ${HOLT_CURL_LIBS} ${HOLT_SSL_LIBS} ${CMAKE_DL_LIBS})

# Dynamic module target (`libhw_holt.so`) loaded by holyWisp's `use holt;` via dlopen().
if(HOLT_HAS_HW_APP)
  add_library(hw_holt SHARED ${HOLT_CORE_SOURCES})
  set_target_properties(hw_holt PROPERTIES OUTPUT_NAME hw_holt)
  target_include_directories(hw_holt
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/include "${HOLYWISP_DIR}/include"
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/c ${HOLT_PG_INCS} ${HOLT_CURL_INCS} ${HOLT_SSL_INCS}
  )
  target_link_libraries(hw_holt PRIVATE holt_flags Threads::Threads ${HOLT_PG_LIBS} ${HOLT_CURL_LIBS} ${HOLT_SSL_LIBS} ${CMAKE_DL_LIBS})
endif()

add_executable(holt-standalone src/c/main.c)
target_link_libraries(holt-standalone PRIVATE holt)

if(HOLT_BUILD_TESTS)
  enable_testing()

  set(HOLT_TESTS
    test_byod_route
    test_domain_gate
    test_auth_license
    test_room_ws_e2e
    test_identity_token
    test_bridge_db
    test_embed_policy
    test_filter_check
    test_filter_settle
    test_chat_service
    test_client_guard
    test_giveaway_panel
    test_lab_service
  )

  foreach(t ${HOLT_TESTS})
    add_executable(${t} tests/c/${t}.c)
    target_include_directories(${t} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/c
      ${CMAKE_CURRENT_SOURCE_DIR}/src/c
    )
    target_link_libraries(${t} PRIVATE holt)
    add_test(NAME ${t} COMMAND ${t})
  endforeach()

  add_executable(bench_filter_check tests/c/bench_filter_check.c)
  target_include_directories(bench_filter_check PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/c
  )
  target_link_libraries(bench_filter_check PRIVATE holt)

  if(HOLT_HAS_HW_APP AND EXISTS "${HOLYWISP_DIR}/src/server/app_registry.c")
    add_executable(test_hw_app_module
      tests/c/test_hw_app_module.c
      "${HOLYWISP_DIR}/src/server/app_registry.c"
    )
    target_include_directories(test_hw_app_module PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/c
      ${CMAKE_CURRENT_SOURCE_DIR}/src/c
      "${HOLYWISP_DIR}/include"
    )
    target_compile_definitions(test_hw_app_module PRIVATE
      HOLT_BUILD_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    )
    target_link_libraries(test_hw_app_module PRIVATE holt ${CMAKE_DL_LIBS})
    add_dependencies(test_hw_app_module hw_holt)
    add_test(NAME test_hw_app_module COMMAND test_hw_app_module)
  endif()
endif()
