// A program with a made-up secret in its memory. It says its number and where the secret is, then waits to be
// killed, two minutes at most.
//
//   victim plain|denied      denied: it asks the system to let no debugger in, as a worker does (hygiene.rs)
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>

#include "secret.h"

int main(int count, char **arguments) {
    alarm(120);
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none);
    if (count == 2 && !strcmp(arguments[1], "denied") && ptrace(PT_DENY_ATTACH, 0, NULL, 0)) return errno;
    unsigned char *secret = malloc(SECRET_BYTES);
    if (!secret) return 1;
    make_secret(secret);
    printf("%d 0x%llx\n", getpid(), (unsigned long long)(size_t)secret);
    fflush(stdout);
    for (;;) pause();
}
