#include <stdlib.h>

int run_cmd(const char *cmd) {
    return system(cmd);
}
