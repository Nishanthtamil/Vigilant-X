# vigilant-facts: Clang LibTooling helper that turns one translation unit into
# AST facts (functions, normalised-AST hashes, calls, check sites) as JSON.
# This is the only C++ we write (CLAUDE.md, target layout).
cmake_minimum_required(VERSION 3.20)
project(vigilant_facts CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Clang's package config only accepts exact versions, so check the major here.
find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG HINTS "${LLVM_DIR}/../clang")
if(NOT LLVM_VERSION_MAJOR EQUAL 18)
  message(FATAL_ERROR "vigilant-facts is pinned to LLVM 18, found ${LLVM_PACKAGE_VERSION}")
endif()

# Builtin headers (stddef.h, stdarg.h, ...) live in the resource dir of the
# Clang we link against; bake it in so the helper does not depend on where its
# binary sits.
set(VIGILANT_CLANG_RESOURCE_DIR
    "${LLVM_LIBRARY_DIR}/clang/${LLVM_VERSION_MAJOR}"
    CACHE PATH "Clang resource directory")

add_executable(vigilant-facts facts.cpp)
target_include_directories(vigilant-facts SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS} ${CLANG_INCLUDE_DIRS})
target_compile_definitions(vigilant-facts PRIVATE
  ${LLVM_DEFINITIONS}
  VIGILANT_CLANG_RESOURCE_DIR="${VIGILANT_CLANG_RESOURCE_DIR}"
  VIGILANT_LLVM_VERSION="${LLVM_PACKAGE_VERSION}")
if(NOT LLVM_ENABLE_RTTI)
  target_compile_options(vigilant-facts PRIVATE -fno-rtti)
endif()
target_compile_options(vigilant-facts PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(vigilant-facts PRIVATE clang-cpp LLVM)
