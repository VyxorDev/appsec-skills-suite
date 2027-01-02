#include <stdio.h>
#include <stddef.h>

void copy_bounded(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    snprintf(dst, cap, "%s", src);
}
