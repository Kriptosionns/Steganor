#!/usr/bin/env bash
# Builds the engine for the host machine and runs every test.
# Requires: g++, zlib headers, python3 with cryptography, numpy, scikit-learn, pillow.
set -euo pipefail
cd "$(dirname "$0")"
E=../app/src/main/cpp/engine
g++ -std=c++17 -O2 -Wall -Wextra -fPIC -shared -o libstg_test.so capi_test.cpp \
    $E/util.cpp $E/sha_kdf.cpp $E/chacha_poly.cpp $E/aes_gcm.cpp $E/stego.cpp $E/selftest.cpp -lz
python3 test_primitives.py
python3 test_stego.py | tail -3
g++ -std=c++17 -O2 -o run_selftest run_selftest.cpp \
    $E/util.cpp $E/sha_kdf.cpp $E/chacha_poly.cpp $E/aes_gcm.cpp $E/stego.cpp $E/selftest.cpp -lz
./run_selftest
rm -f run_selftest
