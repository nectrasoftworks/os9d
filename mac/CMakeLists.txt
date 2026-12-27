cmake_minimum_required(VERSION 3.16)
project(os9d C)

set(OS9D_SRCS
    src/main.c
    src/ui.c
    src/transport_ot.c
    src/handlers_core.c
    src/handlers_fs.c
    src/handlers_proc.c
    src/handlers_exec.c
    src/handlers_input.c
    src/handlers_screen.c
    src/shell.c
)

add_application(os9d
    ${OS9D_SRCS}
    os9d.r
    TYPE "APPL"
    CREATOR "OS9D"
)

# Optimize shell.c for size (cold interactive path; keeps binary ultra-lean)
set_source_files_properties(src/shell.c PROPERTIES COMPILE_OPTIONS "-Os;-fno-unroll-loops")

target_include_directories(os9d PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_options(os9d PRIVATE
    -mcpu=750
    -O3
    -funroll-loops
    -Wall
    -Wextra
    -Wno-multichar
    -Wno-unused-parameter
    --param=min-pagesize=0
    -ffunction-sections
    -fdata-sections
)

target_link_options(os9d PRIVATE
    -Wl,-gc-sections
)

target_link_libraries(os9d
    OpenTransportAppPPC
    OpenTptInetPPC
    OpenTransportLib
    OpenTptInternetLib
    OpenTransportUtilLib
)
