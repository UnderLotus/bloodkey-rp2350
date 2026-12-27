cmake_minimum_required(VERSION 3.13)

# Default to RP2350 Hazard3 RISC-V and Waveshare RP2350-Zero (conservative CLKDIV=3, works on One too)
set(PICO_PLATFORM "rp2350-riscv" CACHE STRING "Pico platform")
set(PICO_BOARD "waveshare_rp2350_zero" CACHE STRING "Pico board")
set(BLOODKEY_BUILD_ID "phase1-A" CACHE STRING "Firmware build identifier for A/B OTA proof")
set(BLOOD_CORE_ARCHIVE "" CACHE FILEPATH "Path to retargeted libblood_core.a")

include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(bloodkey_phase1 C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

if(NOT BLOOD_CORE_ARCHIVE OR NOT EXISTS "${BLOOD_CORE_ARCHIVE}")
    message(FATAL_ERROR "BLOOD_CORE_ARCHIVE must point to an existing libblood_core.a (got: '${BLOOD_CORE_ARCHIVE}')")
endif()

add_executable(bloodkey_phase1
    src/main.c
    ${CMAKE_CURRENT_LIST_DIR}/../toolchain/blood_rt_rp2350.c
)

target_include_directories(bloodkey_phase1 PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/../toolchain
)

target_compile_definitions(bloodkey_phase1 PRIVATE
    BLOODKEY_BUILD_ID="${BLOODKEY_BUILD_ID}"
    # Explicit SDK vendor reset interface (never blocks waiting for CDC host)
    PICO_ENABLE_USB_RESET_VIA_VENDOR_INTERFACE=1
    PICO_STDIO_USB_CONNECT_WAIT_TIMEOUT_MS=0
)

# Enable SDK default USB CDC + vendor reset interface; disable UART stdio
pico_enable_stdio_usb(bloodkey_phase1 1)
pico_enable_stdio_uart(bloodkey_phase1 0)

# Standard libraries only (strictly NO OTP writes or Secure Boot locks)
target_link_libraries(bloodkey_phase1
    pico_stdlib
    "${BLOOD_CORE_ARCHIVE}"
)

pico_add_extra_outputs(bloodkey_phase1)
