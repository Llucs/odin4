# Version of the tree being built.
#
# The single source of the version number is ODIN4_VERSION in src/odin4.cpp. The short git SHA of
# the commit being built is appended here, so a git checkout reports "<version>-<sha>" and a
# source tarball (no .git, or no git installed) reports "<version>".
#
# Used in two places:
#   - included by the top-level CMakeLists.txt during a normal configure;
#   - run standalone by .github/workflows/build.yml: cmake -P cmake/odin4_version.cmake
#
# Keep the "<number>-<sha>" composition in sync with ODIN4_VERSION_STRING in src/odin4.cpp, which
# builds the same string for odin4_get_version() from the ODIN4_GIT_SHA compile definition.

if(NOT DEFINED ODIN4_SOURCE_DIR)
    set(ODIN4_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/..")
endif()

file(STRINGS "${ODIN4_SOURCE_DIR}/src/odin4.cpp" ODIN4_VERSION_LINE
     REGEX "^#define ODIN4_VERSION \"")
string(REGEX MATCH "\"([^\"]*)\"" _odin4_version_quoted "${ODIN4_VERSION_LINE}")
set(ODIN4_VERSION_NUMBER "${CMAKE_MATCH_1}")

if(NOT ODIN4_VERSION_NUMBER)
    message(FATAL_ERROR
            "Could not read ODIN4_VERSION from ${ODIN4_SOURCE_DIR}/src/odin4.cpp")
endif()

set(ODIN4_GIT_SHA "")
if(EXISTS "${ODIN4_SOURCE_DIR}/.git")
    find_package(Git QUIET)
    if(GIT_FOUND)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${ODIN4_SOURCE_DIR}" rev-parse --short=7 HEAD
            OUTPUT_VARIABLE ODIN4_GIT_SHA
            OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE ODIN4_GIT_RESULT
            ERROR_QUIET
        )
        if(NOT ODIN4_GIT_RESULT EQUAL 0)
            set(ODIN4_GIT_SHA "")
        endif()
    endif()
endif()

set(ODIN4_VERSION_FULL "${ODIN4_VERSION_NUMBER}")
if(ODIN4_GIT_SHA)
    set(ODIN4_VERSION_FULL "${ODIN4_VERSION_NUMBER}-${ODIN4_GIT_SHA}")
endif()

# Library major version: the first component of the version number.
string(REGEX MATCH "^[0-9]+" ODIN4_SOVERSION "${ODIN4_VERSION_NUMBER}")

# Script mode (cmake -P): print the version on stdout for the build workflow. message() writes to
# stderr, so echo through cmake -E to keep the output capturable.
if(CMAKE_SCRIPT_MODE_FILE)
    execute_process(COMMAND "${CMAKE_COMMAND}" -E echo "${ODIN4_VERSION_FULL}")
endif()
