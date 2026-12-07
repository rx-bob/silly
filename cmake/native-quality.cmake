find_program(SILLY_CLANG_FORMAT NAMES clang-format HINTS /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin)
find_program(SILLY_CLANG_TIDY NAMES clang-tidy HINTS /opt/homebrew/opt/llvm/bin /usr/local/opt/llvm/bin)

file(GLOB_RECURSE native_format_sources CONFIGURE_DEPENDS
  "${PROJECT_SOURCE_DIR}/native/*.c"
  "${PROJECT_SOURCE_DIR}/native/*.h"
  "${PROJECT_SOURCE_DIR}/packages/*.c"
  "${PROJECT_SOURCE_DIR}/packages/*.h"
  "${PROJECT_SOURCE_DIR}/tests/*.c"
  "${PROJECT_SOURCE_DIR}/tests/*.h")
list(FILTER native_format_sources EXCLUDE REGEX "/(vendor|vendors)/")
set(native_lint_sources ${native_format_sources})
list(FILTER native_lint_sources INCLUDE REGEX "\\.c$")

list(FILTER native_lint_sources EXCLUDE REGEX "/tests/saul/(http/fixed-body/driver\\.c|suites/http-framing/driver\\.c|suites/backpressure/proof/)")

find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

add_library(silly-native-check OBJECT EXCLUDE_FROM_ALL ${native_lint_sources})
set_target_properties(silly-native-check PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED YES)
target_link_libraries(silly-native-check PRIVATE OpenSSL::SSL OpenSSL::Crypto CURL::libcurl ZLIB::ZLIB Threads::Threads)

option(SILLY_NATIVE_WARNINGS "Enable additional compiler warnings on native C targets" ON)
if(SILLY_NATIVE_WARNINGS AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(silly-native-check PRIVATE -Wall -Wextra -Wpedantic -Wstrict-prototypes -Wshadow)
endif()

if(SILLY_CLANG_FORMAT)
  add_custom_target(native-format
    COMMAND "${SILLY_CLANG_FORMAT}" -i ${native_format_sources} VERBATIM)
  add_custom_target(native-format-check
    COMMAND "${SILLY_CLANG_FORMAT}" --dry-run --Werror ${native_format_sources} VERBATIM)
else()
  foreach(target native-format native-format-check)
    add_custom_target(${target}
      COMMAND "${CMAKE_COMMAND}" -E echo "clang-format not found; set SILLY_CLANG_FORMAT to its executable."
      COMMAND "${CMAKE_COMMAND}" -E false VERBATIM)
  endforeach()
endif()

if(SILLY_CLANG_TIDY AND CMAKE_EXPORT_COMPILE_COMMANDS AND CMAKE_GENERATOR MATCHES "Makefiles|Ninja")
  add_custom_target(native-lint
    COMMAND "${SILLY_CLANG_TIDY}" -p "${CMAKE_BINARY_DIR}" ${native_lint_sources} VERBATIM)
  add_custom_target(native-analyze
    COMMAND "${SILLY_CLANG_TIDY}" -p "${CMAKE_BINARY_DIR}" --checks=-*,clang-analyzer-* ${native_lint_sources} VERBATIM)
else()
  foreach(target native-lint native-analyze)
    add_custom_target(${target}
      COMMAND "${CMAKE_COMMAND}" -E echo "Requires clang-tidy and a Makefiles/Ninja build configured with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON."
      COMMAND "${CMAKE_COMMAND}" -E false VERBATIM)
  endforeach()
endif()
