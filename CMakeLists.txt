cmake_minimum_required(VERSION 3.20)

project(local_vault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(CPPHTTPLIB REQUIRED IMPORTED_TARGET cpp-httplib)

add_executable(local_vault
    src/main.cpp
    src/crypto.cpp
    src/vault.cpp
)

target_include_directories(local_vault PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(local_vault PRIVATE
    OpenSSL::Crypto
    Threads::Threads
    nlohmann_json::nlohmann_json
    PkgConfig::CPPHTTPLIB
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(local_vault PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )
endif()

