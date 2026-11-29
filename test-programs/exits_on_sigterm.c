/*
 * Exits 0 on SIGTERM, writing "exit 0" to its second argument first. Its
 * first argument is created once it waits.
 */
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

static int exit_file;
static void finish(int signal) {
    (void)signal;
    write(exit_file, "exit 0", 6);
    _exit(0);
}

int main(int argc, char **argv) {
    (void)argc;
    exit_file = open(argv[2], O_CREAT | O_WRONLY, 0600);
    if (exit_file < 0 || signal(SIGTERM, finish) == SIG_ERR) return 1;
    int ready = open(argv[1], O_CREAT | O_WRONLY, 0600);
    if (ready < 0) return 1;
    close(ready);
    for (;;) pause();
}
