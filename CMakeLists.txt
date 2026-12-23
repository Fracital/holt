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

# OpenSSL crypto powers ContentKeeper sync (MD5 key derivation, AES-256-CBC) and
# Lightspeed Relay Ed25519 reply signature verification.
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
  src/c/filter_creds.c
  src/c/filter_feed_index.c
  src/c/filter_probes.c
  src/c/filter_probe_avast.c
  src/c/filter_probe_barracuda.c
  src/c/filter_probe_bitdefender.c
  src/c/filter_probe_blockp.c
  src/c/filter_probe_classlink.c
  src/c/filter_probe_deledao.c
  src/c/filter_probe_dns.c
  src/c/filter_http_ratelimit.c
  src/c/filter_probe_dnsfilter.c
  src/c/filter_probe_doh.c
  src/c/filter_probe_drewcotech.c
  src/c/filter_probe_dyknow.c
  src/c/filter_probe_emsisoft.c
  src/c/filter_probe_extruntime.c
  src/c/filter_probe_goguardian.c
  src/c/filter_probe_hapara.c
  src/c/filter_probe_impero.c
  src/c/filter_probe_imtlazarus.c
  src/c/filter_probe_interclass.c
  src/c/filter_probe_kiddoware.c
  src/c/filter_probe_loilo.c
  src/c/filter_probe_lstenant.c
  src/c/filter_probe_lswire.c
  src/c/filter_probe_malwarebytes.c
  src/c/filter_probe_mobileguardian.c
  src/c/filter_probe_netcraft.c
  src/c/filter_probe_netsupport.c
  src/c/filter_probe_nsw.c
  src/c/filter_probe_phishdestroy.c
  src/c/filter_probe_phishstats.c
  src/c/filter_probe_googlesb.c
  src/c/filter_probe_sinkingyachts.c
  src/c/filter_probe_walshy.c
  src/c/filter_probe_securly_non_cipa.c
  src/c/filter_probe_securly_iwf.c
  src/c/filter_probe_smoothwall_iwf_ctiru.c
  src/c/filter_probe_gaggle_rules.c
  src/c/filter_probe_sophos_sxl4_t14.c
  src/c/filter_probe_ut1_toulouse.c
  src/c/filter_probe_dnsbl_feeds.c
  src/c/filter_probe_forcepoint.c
  src/c/filter_probe_akamai_sia.c
  src/c/filter_probe_netspark.c
  src/c/filter_probe_securly_pmatch.c
  src/c/filter_probe_gaggle_easylist.c
  src/c/filter_probe_dnsfilter_doh.c
  src/c/filter_probe_cisco_umbrella_doh.c
  src/c/filter_probe_fortiguard_vrquery.c
  src/c/shm_region.c
  src/c/c_backend_v2.c
  src/c/filter_probe_prisma.c
  src/c/filter_probe_scamadviser.c
  src/c/filter_probe_secondtenant.c
  src/c/filter_probe_smartscreen.c
  src/c/filter_probe_sucuri.c
  src/c/filter_probe_surbl.c
  src/c/filter_probe_talos.c
  src/c/filter_probe_trendmicro.c
  src/c/filter_probe_urlguard.c
  src/c/filter_probe_urlvoid.c
  src/c/filter_probe_vionika.c
  src/c/filter_probe_vocab.c
  src/c/filter_probe_wot.c
  src/c/filter_probe_zeroroute.c
  src/c/filter_probe_zscaler.c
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
  target_compile_definitions(holt_flags INTERFACE HOLT_HAVE_HOLYWISP_APP=1)
  message(STATUS "holt: holyWisp App ABI enabled (${HOLYWISP_DIR}/include/holywisp/app.h)")
endif()
if(EXISTS "${HOLYWISP_DIR}/include/holywisp/shm_arena.h")
  target_compile_definitions(holt_flags INTERFACE HOLT_HAVE_HOLYWISP_SHM_ARENA=1)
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
    test_filter_amp
    test_filter_classify
    test_filter_canon
    test_filter_allowpath
    test_filter_avast
    test_filter_barracuda
    test_filter_barracuda_fp
    test_filter_bitdefender
    test_filter_blockp
    test_filter_blocksi
    test_filter_classlink
    test_filter_deledao_unknown
    test_filter_dns_nxdomain
    test_filter_dnsfilter
    test_filter_doh
    test_filter_doh_sources
    test_filter_drewcotech
    test_filter_dyknow
    test_filter_emsisoft
    test_filter_extruntime
    test_filter_feed_index
    test_filter_falseblock
    test_filter_goguardian
    test_filter_hapara
    test_filter_impero
    test_filter_imtlazarus
    test_filter_interclass
    test_filter_jsonescape
    test_filter_kiddoware
    test_filter_loilo
    test_filter_lstenant
    test_filter_lswire
    test_filter_malwarebytes
    test_filter_mobileguardian
    test_filter_netcraft
    test_filter_netsupport
    test_filter_nsw
    test_filter_phishdestroy
    test_filter_phishstats
    test_filter_prisma
    test_filter_scamadviser
    test_filter_secondtenant
    test_filter_senso
    test_filter_sinkingyachts
    test_filter_smartscreen
    test_filter_sucuri
    test_filter_surbl
    test_filter_symantec
    test_filter_talos
    test_filter_trendmicro
    test_filter_urlguard
    test_filter_urlvoid
    test_filter_vionika
    test_filter_googlesb
    test_filter_walshy
    test_filter_vocab
    test_filter_wot
    test_filter_zeroroute
    test_filter_zscaler
    test_filter_securly_non_cipa
    test_filter_securly_iwf
    test_filter_smoothwall_iwf_ctiru
    test_filter_gaggle_rules
    test_filter_sophos_sxl4_t14
    test_filter_ut1_toulouse
    test_filter_dnsbl_feeds
    test_filter_forcepoint
    test_filter_akamai_sia
    test_filter_netspark
    test_filter_securly_pmatch
    test_filter_gaggle_easylist
    test_filter_dnsfilter_doh
    test_filter_cisco_umbrella_doh
    test_filter_fortiguard_vrquery
    test_c_backend_v2
    test_filter_creds
    test_filter_dyknow_local_lane
    test_filter_impero_local_lane
    test_filter_netspark_bugfix
    test_filter_akamai_edgegrid
    test_filter_netsupport_bugfix
    test_filter_offline_registration
    test_filter_secondary_fallback
    test_filter_shm_cache
    test_filter_catalog_consistency
    test_hw_shm_contract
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

  add_executable(test_filter_bench tests/c/test_filter_bench.c)
  target_include_directories(test_filter_bench PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/c
  )
  target_link_libraries(test_filter_bench PRIVATE holt)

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
