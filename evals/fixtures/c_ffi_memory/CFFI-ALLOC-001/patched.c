void *f(size_t a, size_t b) { if (b && a > SIZE_MAX / b) return NULL; return malloc(a * b); }
