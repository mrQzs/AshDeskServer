cmake_minimum_required(VERSION 3.24)
project(AshDeskServer VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
  set(ASH_WARN /utf-8 /W4 /WX /fp:precise /GS /D_CRT_SECURE_NO_WARNINGS)
else()
  set(ASH_WARN -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror)
endif()

set(ASH_SANITIZE "" CACHE STRING "Sanitizer mode: address | address,undefined | thread")
if(ASH_SANITIZE)
  if(MSVC)
    if(NOT ASH_SANITIZE STREQUAL "address")
      message(FATAL_ERROR "MSVC only supports AddressSanitizer: -DASH_SANITIZE=address")
    endif()
    add_compile_options($<$<COMPILE_LANGUAGE:C,CXX>:/fsanitize=address>)
    add_compile_definitions(
      $<$<COMPILE_LANGUAGE:CXX>:_DISABLE_VECTOR_ANNOTATION>
      $<$<COMPILE_LANGUAGE:CXX>:_DISABLE_STRING_ANNOTATION>
    )
    add_link_options(/INCREMENTAL:NO)
  else()
    add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:-fsanitize=${ASH_SANITIZE};-fno-omit-frame-pointer;-fno-sanitize-recover=all;-g>")
    add_link_options(-fsanitize=${ASH_SANITIZE})
  endif()
endif()

option(ASH_FUZZ "Build tests/fuzz_http_account.c with libFuzzer (clang on Linux; instruments every target)" OFF)
if(ASH_FUZZ)
  if(NOT UNIX OR NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ASH_FUZZ needs clang on Linux: cmake -DCMAKE_C_COMPILER=clang -DASH_FUZZ=ON")
  endif()
  if(ASH_SANITIZE)
    message(FATAL_ERROR "ASH_FUZZ already enables address,undefined; do not combine it with ASH_SANITIZE")
  endif()
  add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:-fsanitize=fuzzer-no-link,address,undefined;-fno-sanitize-recover=undefined;-fno-omit-frame-pointer;-g>")
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(ash_core STATIC
  src/ash_cfg.c
  src/ash_platform.c
  src/ash_crypto.c
  src/ash_wire.c
  src/ash_audit.c
  src/ash_ratelimit.c
  src/ash_registry.c
  src/ash_relay.c
  src/ash_account.c
  src/ash_smtp.c
  src/ash_http_account.c
  src/ash_server.c
)
target_include_directories(ash_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(ash_core PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")

if(WIN32)
  target_compile_definitions(ash_core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
  target_link_libraries(ash_core PUBLIC ws2_32 bcrypt advapi32 secur32 crypt32)
else()
  find_package(Threads REQUIRED)
  find_package(OpenSSL REQUIRED)
  target_compile_definitions(ash_core PUBLIC _GNU_SOURCE _POSIX_C_SOURCE=200809L)
  target_link_libraries(ash_core PUBLIC Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
endif()

add_executable(ash_server src/main_server.c)
target_link_libraries(ash_server PRIVATE ash_core)
target_compile_options(ash_server PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")

add_executable(ash_ctl src/main_ctl.c)
target_link_libraries(ash_ctl PRIVATE ash_core)
target_compile_options(ash_ctl PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")

add_executable(ash_bench tools/bench_relay.c)
target_link_libraries(ash_bench PRIVATE ash_core)
target_compile_options(ash_bench PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")

enable_testing()

add_executable(test_ash_skey tests/test_ash_skey.c)
target_link_libraries(test_ash_skey PRIVATE ash_core)
target_compile_options(test_ash_skey PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")
add_test(NAME test_ash_skey COMMAND test_ash_skey)

if(ASH_FUZZ)
  add_executable(fuzz_http_account tests/fuzz_http_account.c)
  target_link_libraries(fuzz_http_account PRIVATE ash_core)
  target_compile_options(fuzz_http_account PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")
  target_link_options(fuzz_http_account PRIVATE -fsanitize=fuzzer)
endif()

add_executable(test_ashcfg_golden tests/test_ashcfg_golden.c)
target_link_libraries(test_ashcfg_golden PRIVATE ash_core)
target_compile_options(test_ashcfg_golden PRIVATE "$<$<COMPILE_LANGUAGE:C>:${ASH_WARN}>")
target_compile_definitions(test_ashcfg_golden PRIVATE "ASHCFG_GOLDEN_PATH=\"${CMAKE_CURRENT_SOURCE_DIR}/tests/golden/ashcfg1.golden\"")
add_test(NAME test_ashcfg_golden COMMAND test_ashcfg_golden)
add_test(NAME test_ashctl_export_config
  COMMAND ${CMAKE_COMMAND}
    "-DASH_CTL=$<TARGET_FILE:ash_ctl>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ashctl_export_config.cmake")

set(ASH_HAVE_GTEST OFF)
if(WIN32)
  set(ASH_GTEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/googletest")
  if(NOT EXISTS "${ASH_GTEST_DIR}/lib/gtest.lib" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../AshDesk/third_party/googletest/lib/gtest.lib")
    set(ASH_GTEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../AshDesk/third_party/googletest")
  elseif(NOT EXISTS "${ASH_GTEST_DIR}/lib/gtest.lib" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../AshDesk/third_party/googletest/lib/gtest.lib")
    set(ASH_GTEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../AshDesk/third_party/googletest")
  endif()
  if(EXISTS "${ASH_GTEST_DIR}/lib/gtest.lib" AND EXISTS "${ASH_GTEST_DIR}/lib/gtest_main.lib")
    add_library(GTest::gtest STATIC IMPORTED)
    set_target_properties(GTest::gtest PROPERTIES
      IMPORTED_LOCATION "${ASH_GTEST_DIR}/lib/gtest.lib"
      INTERFACE_INCLUDE_DIRECTORIES "${ASH_GTEST_DIR}/include"
    )
    add_library(GTest::gtest_main STATIC IMPORTED)
    set_target_properties(GTest::gtest_main PROPERTIES
      IMPORTED_LOCATION "${ASH_GTEST_DIR}/lib/gtest_main.lib"
      INTERFACE_LINK_LIBRARIES GTest::gtest
    )
    set(ASH_HAVE_GTEST ON)
  endif()
else()
  enable_language(CXX)
  find_package(GTest QUIET)
  set(ASH_HAVE_GTEST ${GTest_FOUND})
endif()

if(ASH_HAVE_GTEST)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 17)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  include(GoogleTest)

  add_executable(ash_gtest
    tests/gtest_crypto_wire.cpp
    tests/gtest_registry_relay.cpp
    tests/gtest_account.cpp
    tests/gtest_account_http.cpp
    tests/gtest_sync_devices.cpp
    tests/gtest_sync_secrets.cpp
    tests/gtest_sync_settings.cpp
    tests/gtest_smtp.cpp
    tests/gtest_e2e_server.cpp
    tests/gtest_audit_log.cpp
  )
  add_dependencies(ash_gtest ash_server)
  target_link_libraries(ash_gtest PRIVATE GTest::gtest_main ash_core)
  target_compile_options(ash_gtest PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:${ASH_WARN}>")
  target_compile_definitions(ash_gtest PRIVATE "ASH_SERVER_BIN=\"$<TARGET_FILE:ash_server>\"")
  gtest_discover_tests(ash_gtest DISCOVERY_MODE PRE_TEST)
else()
  message(WARNING "GoogleTest not found: ash_gtest will not be built")
endif()
