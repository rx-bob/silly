cmake_minimum_required(VERSION 3.24)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL "Export compiler commands for native quality tools")
project(silly LANGUAGES C)

include(cmake/native-quality.cmake)
