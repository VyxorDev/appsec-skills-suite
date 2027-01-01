#include <unistd.h>

int run_cmd(char *const argv[]) {
    return execve("/bin/ls", argv, NULL);
}
