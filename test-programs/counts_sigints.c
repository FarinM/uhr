/*
 * Counts its SIGINTs, and once it has one, waits long enough for another
 * to arrive, then writes the count to its second argument and exits 0. Its
 * first argument is created once it waits.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t interrupts;
static void count(int signal) { (void)signal; interrupts++; }

int main(int argc, char **argv) {
    (void)argc;
    struct sigaction action = {0};
    action.sa_handler = count;
    if (sigaction(SIGINT, &action, NULL) != 0) return 1;
    int ready = open(argv[1], O_CREAT | O_WRONLY, 0600);
    if (ready < 0) return 1;
    close(ready);
    while (!interrupts) pause();
    struct timespec left = {0, 300000000};
    while (nanosleep(&left, &left) != 0) {}
    FILE *out = fopen(argv[2], "w");
    if (!out) return 1;
    fprintf(out, "%d", (int)interrupts);
    return fclose(out) != 0;
}
