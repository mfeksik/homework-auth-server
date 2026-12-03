cmake_minimum_required(VERSION 3.14)
project(auth_server)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra -Wpedantic -fsanitize=address,undefined)
add_link_options(-fsanitize=address,undefined)

include(FetchContent)
FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.16.0.zip
)

FetchContent_MakeAvailable(googletest)

add_executable(auth_server)
target_sources(auth_server PRIVATE
        auth.cpp
        auth.hpp
        command.cpp
        command.hpp
        main.cpp
        server.cpp
        server.hpp
        udp_session.cpp
        udp_session.hpp
        udp_socket.cpp
        udp_socket.hpp
)

enable_testing()
add_executable(auth_tests)
target_sources(auth_tests PRIVATE
        tests/auth_tests.cpp
        auth.cpp
        auth.hpp
)

target_link_libraries(auth_tests PRIVATE
        GTest::gtest_main
)

include(GoogleTest)
gtest_discover_tests(auth_tests)
