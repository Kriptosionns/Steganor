cmake_minimum_required(VERSION 3.22.1)
project(steganor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(steganor SHARED
    jni_bridge.cpp
    engine/util.cpp
    engine/sha_kdf.cpp
    engine/chacha_poly.cpp
    engine/aes_gcm.cpp
    engine/stego.cpp
    engine/selftest.cpp)

target_include_directories(steganor PRIVATE engine)

target_compile_options(steganor PRIVATE
    -O2 -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra)

# 16 KB page-size alignment (required for Android 15+ devices), RELRO and dead-code stripping.
target_link_options(steganor PRIVATE
    -Wl,-z,max-page-size=16384 -Wl,-z,relro -Wl,-z,now -Wl,--gc-sections)

find_library(log-lib log)
target_link_libraries(steganor PRIVATE jnigraphics z ${log-lib})
