#include "util.hpp"

#include <fcntl.h>
#include <unistd.h>

namespace stg {

void secure_zero(void* p, size_t n) {
    volatile uint8_t* vp = reinterpret_cast<volatile uint8_t*>(p);
    while (n--) *vp++ = 0;
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

bool random_bytes(uint8_t* out, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, out + got, n - got);
        if (r <= 0) { close(fd); return false; }
        got += (size_t)r;
    }
    close(fd);
    return true;
}

}  // namespace stg
