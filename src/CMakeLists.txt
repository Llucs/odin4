# Core library sources
set(ODIN4_CORE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/odin4.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/logger.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/usb/usb_device.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/usb/odin_protocol.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/usb/lz4_sequences.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/firmware/firmware_package.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/firmware/tar_parse.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/protocol/pit_parse.cpp
    PARENT_SCOPE)