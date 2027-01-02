// Another program of the same user that wants the secret. Ends with 0 when it read it, 1 when it did not, and
// prints one line.
//
//   reader task|read <pid> <address>     through task_for_pid, or task_read_for_pid, and the memory itself
//   reader attach <pid>                  as a debugger does (ptrace)
//   reader file <path>                   looks for it in a file that another program wrote
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_error.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "secret.h"

// mach_traps.h has the first; the second is there since macOS 11 and not in every SDK's headers.
typedef kern_return_t ask_for_port(mach_port_name_t, int, mach_port_name_t *);

static int say(int got, const char *what) {
    printf("%s\n", what);
    return got ? 0 : 1;
}

static int from_memory(const char *name, int pid, mach_vm_address_t address) {
    char text[256];
    ask_for_port *ask = (ask_for_port *)dlsym(RTLD_DEFAULT, name);
    if (!ask) return printf("this macOS has no %s\n", name), 2;
    mach_port_name_t port = MACH_PORT_NULL;
    kern_return_t error = ask(mach_task_self(), pid, &port);
    if (error) {
        snprintf(text, sizeof text, "%s: %d, %s", name, error, mach_error_string(error));
        return say(0, text);
    }
    unsigned char got[SECRET_BYTES] = {0}, secret[SECRET_BYTES];
    mach_vm_size_t size = 0;
    error = mach_vm_read_overwrite(port, address, sizeof got, (mach_vm_address_t)(size_t)got, &size);
    if (error) {
        snprintf(text, sizeof text, "%s came, but reading: %d, %s", name, error, mach_error_string(error));
        return say(0, text);
    }
    make_secret(secret);
    int same = size == sizeof got && !memcmp(got, secret, sizeof got);
    return say(same, same ? "READ" : "something else was read");
}

static int from_file(const char *path) {
    struct stat about;
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0 || fstat(file, &about)) return say(0, "it wrote no file");
    if (!about.st_size) return say(0, "the file is empty");
    void *all = mmap(NULL, (size_t)about.st_size, PROT_READ, MAP_PRIVATE, file, 0);
    if (all == MAP_FAILED) return printf("the file: %s\n", strerror(errno)), 2;
    unsigned char secret[SECRET_BYTES];
    make_secret(secret);
    char text[96];
    int found = memmem(all, (size_t)about.st_size, secret, sizeof secret) != NULL;
    snprintf(text, sizeof text, "%s in %lld MiB", found ? "READ" : "not", (long long)about.st_size >> 20);
    return say(found, text);
}

int main(int count, char **arguments) {
    alarm(60);
    if (count == 4 && !strcmp(arguments[1], "task"))
        return from_memory("task_for_pid", atoi(arguments[2]), strtoull(arguments[3], NULL, 16));
    if (count == 4 && !strcmp(arguments[1], "read"))
        return from_memory("task_read_for_pid", atoi(arguments[2]), strtoull(arguments[3], NULL, 16));
    if (count == 3 && !strcmp(arguments[1], "attach")) {
        // The victim is killed afterwards, so it is not let go.
        int failed = ptrace(PT_ATTACHEXC, atoi(arguments[2]), NULL, 0);
        return say(!failed, failed ? strerror(errno) : "READ: it got in, and a debugger sees everything");
    }
    if (count == 3 && !strcmp(arguments[1], "file")) return from_file(arguments[2]);
    return fprintf(stderr, "usage: see the head of reader.c\n"), 64;
}
