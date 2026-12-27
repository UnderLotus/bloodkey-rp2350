cmake_minimum_required(VERSION 3.13)

set(PICO_PLATFORM "rp2350-riscv" CACHE STRING "Pico platform")
set(PICO_BOARD "waveshare_rp2350_zero" CACHE STRING "Pico board")

include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(clear_pt C CXX ASM)
set(CMAKE_C_STANDARD 11)

pico_sdk_init()

add_executable(clear_pt main.c)

# SRAM-only binary: runs from 0x20000000 so erasing Flash sector 0 is 100% safe.
pico_set_binary_type(clear_pt no_flash)

target_link_libraries(clear_pt
    pico_stdlib
    hardware_flash
    pico_bootrom
)

pico_add_extra_outputs(clear_pt)
