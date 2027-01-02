#include <sys/random.h>
#include <stddef.h>

int generate_session_key(unsigned char *buf, size_t len) {
    return getrandom(buf, len, 0) == (ssize_t)len ? 0 : -1;
}
