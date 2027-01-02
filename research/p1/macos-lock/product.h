// What the worker of Asya Connect does on macOS (crates/sandbox/src/macos), in C and to the letter: the text of
// the lock, the limit on memory and the list of open descriptors. Shared by folder.c and room.c; probe.c stays
// as it was measured.
#pragma once
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <unistd.h>

// profile.rs. The last line is apart, so that it can be said in another way if it is not taken.
#define NOTHING                                                                                              \
    "(version 1)\n"                                                                                          \
    "(deny default)\n"                                                                                       \
    "(allow sysctl-read (sysctl-name \"hw.ncpu\" \"hw.pagesize\"))\n"
#define NO_OPTIONS "(when (defined? 'socket-option-set) (deny socket-option-set))\n"
#define NO_OPTIONS_PLAIN "(deny socket-option-set)\n"

// The first one is the product's; the others are tried only when it is not taken, to learn which part it was.
static const char *const PUBLIC_PROFILES[] = {NOTHING NO_OPTIONS, NOTHING NO_OPTIONS_PLAIN, NOTHING};
#define PUBLIC_PROFILE_COUNT (sizeof PUBLIC_PROFILES / sizeof *PUBLIC_PROFILES)

// hygiene.rs: how closely the size of the address space is found, and more than any address space.
#define LIMIT_STEP (UINT64_C(1) << 20)
#define LIMIT_TOP (UINT64_C(1) << 62)

static int takes_limit(uint64_t most, rlim_t hard) {
    struct rlimit limit = {most, hard};
    return setrlimit(RLIMIT_AS, &limit) == 0;
}

// `smallest` of hygiene.rs: the smallest limit that the kernel takes is the size. 0: it takes none, or the
// limits cannot be read. `asked`: how many were tried.
static uint64_t smallest_limit(int *asked) {
    struct rlimit now;
    *asked = 0;
    if (getrlimit(RLIMIT_AS, &now)) return 0;
    uint64_t top = now.rlim_max < LIMIT_TOP ? now.rlim_max : LIMIT_TOP;
    *asked = 1;
    if (!takes_limit(top, now.rlim_max)) return 0;
    uint64_t refused = 0, found = top;
    while (found - refused > LIMIT_STEP) {
        uint64_t middle = refused + (found - refused) / 2;
        ++*asked;
        if (takes_limit(middle, now.rlim_max)) found = middle;
        else refused = middle;
    }
    return found;
}

// `m1_limit_memory` of hygiene.rs. Gives the size that was found, or 0 with errno.
static uint64_t limit_memory(uint64_t room, int *asked) {
    uint64_t size = smallest_limit(asked);
    if (!size) return 0;
    struct rlimit limit = {size + room, size + room};
    return setrlimit(RLIMIT_AS, &limit) ? 0 : size;
}

// `open_descriptors` of raw.rs, as text. Gives their number, or -1 with errno.
static int list_descriptors(char *text, size_t size) {
    struct proc_fdinfo list[1024];
    int written = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, list, sizeof list);
    if (written <= 0) return -1;
    int count = written / (int)sizeof *list;
    size_t used = 0;
    text[0] = 0;
    for (int one = 0; one < count && used + 16 < size; one++)
        used += snprintf(text + used, size - used, "%s%d", one ? " " : "", list[one].proc_fd);
    return count;
}
