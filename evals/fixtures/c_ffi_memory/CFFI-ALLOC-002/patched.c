void f(void *p, size_t n) { void *t = realloc(p, n); if (t) p = t; }
