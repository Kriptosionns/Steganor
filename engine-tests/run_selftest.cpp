#include <cstdio>
#include "../app/src/main/cpp/engine/steganor.h"
int main() { int r = stg_self_test(); printf("%s selftest rc=%d\n", stg_version(), r); return r; }
