// The disk entry points never run with elevated credentials. Every boot
// uses the authentication code bundled with the currently running kernel.
#include <unistd.h>

int main(int argc, char **argv) {
    char *env[] = {NULL};
    if (argc > 0)
        execve("/sys/neoos/sudo", argv, env);
    static const char error[] = "NeoOS authentication helper unavailable\n";
    write(2, error, sizeof error - 1);
    return 1;
}
