cmake_minimum_required(VERSION 3.20)
project(dxgi_proxy LANGUAGES CXX ASM_MASM)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "x64 only (stubs and pattern scan assume 64-bit)")
endif()

add_library(dxgi SHARED proxy.cpp dxgi_stubs.asm dxgi.def)
set_target_properties(dxgi PROPERTIES OUTPUT_NAME dxgi MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_compile_definitions(dxgi PRIVATE WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
