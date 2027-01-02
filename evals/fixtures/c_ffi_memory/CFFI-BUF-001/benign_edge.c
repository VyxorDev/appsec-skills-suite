/* avoid strcpy(dst, src); use snprintf */
void ok(char *d, size_t n, const char *s) { snprintf(d, n, "%s", s); }
