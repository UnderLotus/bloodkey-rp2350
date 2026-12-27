cmake_minimum_required(VERSION 3.13)

set(PICO_PLATFORM "rp2350-riscv" CACHE STRING "Pico platform")
set(PICO_BOARD "waveshare_rp2350_zero" CACHE STRING "Pico board")
set(BLOODKEY_BUILD_ID "phase3-stub" CACHE STRING "Firmware build identifier")
set(BLOOD_CORE_ARCHIVE "" CACHE FILEPATH "Optional path to retargeted libblood_core.a / libblood_ctap.a")
option(BLOODKEY_CDC_SIM_TOUCH "Allow CDC 't' to simulate a user-presence touch edge (lab testing only)" OFF)

include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(bloodkey_fido C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

set(BLOODKEY_SOURCES
    src/main.c
    src/usb_descriptors.c
    src/ctaphid.c
    src/hal_crypto.c
    src/hal_flash.c
    src/hal_led.c
    src/hal_presence.c
    ${CMAKE_CURRENT_LIST_DIR}/../toolchain/blood_rt_rp2350.c
)

if(BLOOD_CORE_ARCHIVE)
    if(NOT EXISTS "${BLOOD_CORE_ARCHIVE}")
        message(FATAL_ERROR "BLOOD_CORE_ARCHIVE does not exist: '${BLOOD_CORE_ARCHIVE}'")
    endif()
    message(STATUS "Using Blood core archive: ${BLOOD_CORE_ARCHIVE}")
    list(APPEND BLOODKEY_SOURCES src/blood_ctap_bridge.c)
    set(BLOODKEY_USING_STUB 0)
else()
    message(STATUS "BLOOD_CORE_ARCHIVE not set; building with src/blood_ctap_stub.c fallback")
    list(APPEND BLOODKEY_SOURCES src/blood_ctap_stub.c)
    set(BLOODKEY_USING_STUB 1)
endif()

add_executable(bloodkey_fido ${BLOODKEY_SOURCES})

# NOTE: Do NOT call pico_override_flash_size(0x3FE000) because that also shrinks
# PICO_FLASH_SIZE_BYTES to 0x3FE000, causing hardware_flash's hard_assert to panic
# when writing the reserved A/B sectors at [0x3FE000, 0x400000).
# Instead, keep PICO_FLASH_SIZE_BYTES = 4 MiB and enforce the < 0x103FE000 ceiling
# in tools/build_fido.sh via ELF/UF2 binary-end verification.

target_include_directories(bloodkey_fido PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/src
    ${CMAKE_CURRENT_LIST_DIR}/../toolchain
    ${PICO_SDK_PATH}/lib/mbedtls/include
    ${PICO_SDK_PATH}/lib/mbedtls/library
)

target_compile_definitions(bloodkey_fido PRIVATE
    BLOODKEY_BUILD_ID="${BLOODKEY_BUILD_ID}"
    BLOODKEY_USING_STUB=${BLOODKEY_USING_STUB}
    BLOODKEY_CDC_SIM_TOUCH=$<IF:$<BOOL:${BLOODKEY_CDC_SIM_TOUCH}>,1,0>

    # Explicit stack budget for mbedTLS P-256 ECDH/ECDSA + BKY2 + CBOR + TinyUSB (24 KiB)
    PICO_STACK_SIZE=0x6000

    # Custom 4-interface composite TinyUSB device:
    #   ITF 0 & 1 : CDC ACM
    #   ITF 2     : pico_usb_reset Vendor Reset
    #   ITF 3     : FIDO2 HID (64B IN/OUT, no Report ID)
    PICO_ENABLE_USB_RESET_VIA_VENDOR_INTERFACE=1
    PICO_ENABLE_USB_RESET_VIA_BAUD_RATE=0
    PICO_USB_RESET_SUPPORT_MS_OS_20_DESCRIPTOR=1
    PICO_USB_RESET_MS_OS_20_DESCRIPTOR_ITF=2
    PICO_USB_RESET_INCLUDE_DEFAULT_APP_DRIVER_CB=0
    PICO_USB_RESET_SUPPORT_RESET_TO_BOOTSEL=1
    PICO_USB_RESET_SUPPORT_RESET_TO_FLASH_BOOT=1

    # Custom minimal mbedTLS config (no buggy pico_mbedtls.c hardware_poll)
    MBEDTLS_CONFIG_FILE="bloodkey_mbedtls_config.h"

    # Never invoke pico_unique_id / OTP serial lookup
    PICO_RAND_SEED_ENTROPY_SRC_BOARD_ID=0
)

# Link pico_mbedtls_crypto directly (NOT pico_mbedtls) so we supply our own
# bounds-safe mbedtls_hardware_poll() backed by RP2350 hardware entropy.
suppress_mbedtls_warnings()

target_link_libraries(bloodkey_fido
    pico_stdlib
    pico_unique_id
    tinyusb_device
    pico_usb_reset
    pico_mbedtls_crypto
    pico_rand
    pico_flash
    hardware_flash
    hardware_pio
    hardware_sync
)

if(BLOOD_CORE_ARCHIVE)
    target_link_libraries(bloodkey_fido "${BLOOD_CORE_ARCHIVE}")
endif()

# Explicitly disable stdio USB/UART so TinyUSB has a single tud_task() owner in main().
pico_enable_stdio_usb(bloodkey_fido 0)
pico_enable_stdio_uart(bloodkey_fido 0)

pico_add_extra_outputs(bloodkey_fido)
