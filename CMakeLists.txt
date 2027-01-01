cmake_minimum_required(VERSION 3.22)
project(odin4 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBUSB REQUIRED libusb-1.0)

find_path(CRYPTOPP_INCLUDE_DIR cryptlib.h
    PATHS /usr/local/include /usr/include
    PATH_SUFFIXES cryptopp crypto++
)

set(_OLD_CMAKE_FIND_LIBRARY_SUFFIXES ${CMAKE_FIND_LIBRARY_SUFFIXES})
set(CMAKE_FIND_LIBRARY_SUFFIXES .a)

find_library(CRYPTOPP_STATIC_LIB
    NAMES cryptopp libcryptopp
    PATHS /usr/local/lib /usr/local/lib64 /usr/lib /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu
)

set(CMAKE_FIND_LIBRARY_SUFFIXES ${_OLD_CMAKE_FIND_LIBRARY_SUFFIXES})

if (CRYPTOPP_INCLUDE_DIR AND CRYPTOPP_STATIC_LIB AND CRYPTOPP_STATIC_LIB MATCHES "\\.a$")
    set(CRYPTOPP_USE_STATIC ON)
else()
    set(CRYPTOPP_USE_STATIC OFF)
    find_package(PkgConfig REQUIRED)
    pkg_search_module(CRYPTOPP REQUIRED libcrypto++ libcryptopp)
endif()

# The version number lives in src/odin4.cpp; the git SHA is appended at configure time.
include(cmake/odin4_version.cmake)

# LZ4 is vendored and built as an object library, so its objects end up inside both the shared
# library and libodin4.a: a program linking the static library needs no separate LZ4 dependency.
add_library(lz4_lib OBJECT
    lib/lz4/lz4.c
    lib/lz4/lz4hc.c
    lib/lz4/lz4frame.c
    lib/lz4/xxhash.c
)
target_include_directories(lz4_lib PUBLIC lib/lz4)

# The lz4 objects end up inside libodin4.so, and CMake does not make an object library
# position independent just because a shared library links it. Without this the build only
# works on toolchains that compile position independent by default (Ubuntu's gcc does).
set_target_properties(lz4_lib PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_subdirectory(src)

add_library(odin4_static STATIC ${ODIN4_CORE_SOURCES})
set_target_properties(odin4_static PROPERTIES OUTPUT_NAME "odin4")
target_include_directories(odin4_static PUBLIC $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>)
target_include_directories(odin4_static PRIVATE ${CMAKE_SOURCE_DIR}/src ${LIBUSB_INCLUDE_DIRS})

# Consumers may link libodin4.a into their own shared library, which needs position
# independent objects. Off by default: Debian policy asks for a non-PIC static archive,
# Fedora's guidance asks for PIC, so the packager chooses. A build that already set
# CMAKE_POSITION_INDEPENDENT_CODE=ON keeps that setting unless this option overrides it.
if(CMAKE_POSITION_INDEPENDENT_CODE)
    set(_ODIN4_STATIC_PIC_DEFAULT ON)
else()
    set(_ODIN4_STATIC_PIC_DEFAULT OFF)
endif()
option(ODIN4_STATIC_PIC "Build libodin4.a with position-independent code" ${_ODIN4_STATIC_PIC_DEFAULT})
set_target_properties(odin4_static PROPERTIES POSITION_INDEPENDENT_CODE ${ODIN4_STATIC_PIC})

add_library(odin4_shared SHARED ${ODIN4_CORE_SOURCES})
# VERSION is the plain number so the installed file name only changes with a release, not on
# every commit; the SHA stays in `odin4 -v` through the ODIN4_GIT_SHA compile definition.
set_target_properties(odin4_shared PROPERTIES
    OUTPUT_NAME "odin4"
    VERSION "${ODIN4_VERSION_NUMBER}"
    SOVERSION "${ODIN4_SOVERSION}"
)
target_include_directories(odin4_shared PUBLIC $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_include_directories(odin4_shared PRIVATE ${CMAKE_SOURCE_DIR}/src ${LIBUSB_INCLUDE_DIRS})

# odin4_get_version() composes the reported version from these two definitions.
if(ODIN4_GIT_SHA)
    set(ODIN4_VERSION_COMPILE_DEFINITIONS "ODIN4_GIT_SHA=\"${ODIN4_GIT_SHA}\"")
endif()

foreach(target odin4_static odin4_shared)
    if(ODIN4_VERSION_COMPILE_DEFINITIONS)
        target_compile_definitions(${target} PRIVATE ${ODIN4_VERSION_COMPILE_DEFINITIONS})
    endif()
    if (CRYPTOPP_USE_STATIC)
        target_include_directories(${target} PRIVATE ${CRYPTOPP_INCLUDE_DIR})
        target_link_libraries(${target} PRIVATE ${CRYPTOPP_STATIC_LIB})
    else()
        # The library directories have to be passed explicitly: the CRYPTOPP_LIBRARIES list only
        # carries the library names, so a Crypto++ installed outside the default libdir would
        # not link. pkg_search_module does not create an imported target on every CMake version
        # this project supports, so the variables stay.
        target_include_directories(${target} PRIVATE ${CRYPTOPP_INCLUDE_DIRS})
        # PUBLIC, because a static library propagates its link libraries to whoever links
        # it but not a PRIVATE link directory, so the CLI and the GUI would lose the -L
        # path when Crypto++ lives outside the default linker directories.
        target_link_directories(${target} PUBLIC ${CRYPTOPP_LIBRARY_DIRS})
        target_link_libraries(${target} PRIVATE ${CRYPTOPP_LIBRARIES})
    endif()
    target_link_libraries(${target} PRIVATE ${LIBUSB_LIBRARIES} lz4_lib)
endforeach()

add_executable(odin4 src/cli/main.cpp)
set_target_properties(odin4 PROPERTIES OUTPUT_NAME "odin4")
target_include_directories(odin4 PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(odin4 PRIVATE odin4_static -static-libgcc -static-libstdc++)

# Optional GUI build
option(ODIN4_BUILD_GUI "Build Qt6 GUI target" ON)
set(ODIN4_ALL_TARGETS odin4_static odin4_shared odin4)

# GUI Target
if(ODIN4_BUILD_GUI)
    find_package(Qt6 COMPONENTS Widgets REQUIRED)
    add_executable(odin4-gui src/gui/main.cpp)
    set_target_properties(odin4-gui PROPERTIES
        OUTPUT_NAME "odin4-gui"
        AUTOMOC ON
    )
    target_include_directories(odin4-gui PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(odin4-gui PRIVATE odin4_static Qt6::Widgets)
    if(NOT MSVC)
        target_link_options(odin4-gui PRIVATE "-static-libgcc" "-static-libstdc++")
    endif()
    list(APPEND ODIN4_ALL_TARGETS odin4-gui)
endif()

# Tests
option(ODIN4_BUILD_TESTS "Build test suite" ON)

if(ODIN4_BUILD_TESTS)
    enable_testing()
    
    set(ODIN4_TEST_SOURCES
        tests/main.cpp
        tests/test_framework.h
        tests/test_thor_protocol.cpp
        tests/test_odin_types.cpp
        tests/test_logger.cpp
        tests/test_tar_md5_trailer.cpp
        tests/test_pit_match.cpp
        tests/test_pit_parse.cpp
        tests/test_tar_parse.cpp
        tests/test_lz4_sequences.cpp
        src/protocol/pit_parse.cpp
        src/usb/lz4_sequences.cpp
        src/firmware/tar_parse.cpp
        src/core/logger.cpp
    )
    
    add_executable(odin4_tests ${ODIN4_TEST_SOURCES})
    set_target_properties(odin4_tests PROPERTIES OUTPUT_NAME "odin4_tests")
    target_include_directories(odin4_tests PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_include_directories(odin4_tests PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_include_directories(odin4_tests PRIVATE ${LIBUSB_INCLUDE_DIRS})
    target_link_libraries(odin4_tests PRIVATE ${LIBUSB_LIBRARIES} lz4_lib)
    target_compile_options(odin4_tests PRIVATE -Wall -Wextra -Wno-cast-function-type)
    
    add_test(NAME odin4_tests COMMAND $<TARGET_FILE:odin4_tests>)
    list(APPEND ODIN4_ALL_TARGETS odin4_tests)

    # Firmware validation tests link the whole core library (process_tar_file
    # pulls in USB and Crypto++), so they live in their own binary.
    add_executable(odin4_firmware_tests
        tests/main.cpp
        tests/test_framework.h
        tests/test_firmware_package.cpp
        tests/test_fake_bootloader.cpp
        tests/test_flash_logging.cpp
    )
    target_include_directories(odin4_firmware_tests PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_include_directories(odin4_firmware_tests PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_include_directories(odin4_firmware_tests PRIVATE ${CMAKE_SOURCE_DIR}/lib/lz4)
    target_include_directories(odin4_firmware_tests PRIVATE ${LIBUSB_INCLUDE_DIRS})
    target_link_libraries(odin4_firmware_tests PRIVATE odin4_static)
    target_compile_options(odin4_firmware_tests PRIVATE -Wall -Wextra -Wno-cast-function-type)
    add_test(NAME odin4_firmware_tests COMMAND $<TARGET_FILE:odin4_firmware_tests>)
    list(APPEND ODIN4_ALL_TARGETS odin4_firmware_tests)
endif()

# Fuzz targets are built in .clusterfuzzlite/build.sh from these same sources:
# the real PIT/TAR parsers production uses, not copies. This target keeps them
# compiling in a normal build; build.sh compiles them again with the
# ClusterFuzzLite sanitizer flags.
set(ODIN4_FUZZ_SOURCES
    src/protocol/pit_parse.cpp
    src/firmware/tar_parse.cpp
    src/core/logger.cpp
    lib/lz4/lz4.c
    lib/lz4/lz4hc.c
    lib/lz4/lz4frame.c
    lib/lz4/xxhash.c
)

add_library(odin4_fuzz STATIC ${ODIN4_FUZZ_SOURCES})
target_include_directories(odin4_fuzz PUBLIC ${CMAKE_SOURCE_DIR}/src)
target_include_directories(odin4_fuzz PUBLIC ${CMAKE_SOURCE_DIR}/lib)
target_include_directories(odin4_fuzz PRIVATE ${LIBUSB_INCLUDE_DIRS})
target_link_libraries(odin4_fuzz PUBLIC ${LIBUSB_LIBRARIES})

foreach(target ${ODIN4_ALL_TARGETS})
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wno-cast-function-type)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(${target} PRIVATE -fstack-protector-strong -D_FORTIFY_SOURCE=2)
        target_link_options(${target} PRIVATE "SHELL:-z relro" "SHELL:-z now")
        if(target STREQUAL "odin4")
            target_compile_options(${target} PRIVATE -fPIE)
            target_link_options(${target} PRIVATE "-pie")
        endif()
    endif()
endforeach()

# Installation
#
# GNUInstallDirs provides the standard layout (bin, lib, include, share/doc) and the usual
# CMAKE_INSTALL_* overrides for packagers.
include(GNUInstallDirs)

# udev reads its rule directories from the prefix, never from a multiarch or lib64 directory: on
# Debian-style systems with CMAKE_INSTALL_LIBDIR=lib/x86_64-linux-gnu, a rule installed under
# <libdir>/udev/rules.d is silently ignored. "lib/udev/rules.d" resolves to /usr/lib/udev/rules.d for
# prefix /usr and to /usr/local/lib/udev/rules.d for prefix /usr/local, both searched by udev. Relative
# by default so it follows the install prefix and DESTDIR; a STRING cache entry, because a PATH entry
# would be made absolute against the build directory at configure time.
set(ODIN4_UDEV_RULES_DIR "lib/udev/rules.d"
    CACHE STRING "Directory for the udev rule, relative to the install prefix by default")

install(TARGETS odin4 odin4_shared odin4_static
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    INCLUDES DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

if(ODIN4_BUILD_GUI)
    install(TARGETS odin4-gui
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
endif()

install(FILES include/odin4/odin4.h
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/odin4"
)

install(FILES udev/60-odin4.rules
    DESTINATION "${ODIN4_UDEV_RULES_DIR}"
)

install(FILES README.md LICENSE NOTICE
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
)

# pkg-config file, so a consumer can do pkg-config --cflags --libs odin4 instead of guessing
# the header and library locations. The private dependencies are the ones libodin4 itself needs.
configure_file(cmake/odin4.pc.in "${CMAKE_CURRENT_BINARY_DIR}/odin4.pc" @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/odin4.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
