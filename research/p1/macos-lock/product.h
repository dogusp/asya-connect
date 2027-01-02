// What the worker of Asya Connect does on macOS (crates/sandbox/src/macos), in C and to the letter: the text of
// the lock, the limit on memory and the list of open descriptors. Shared by folder.c, mark.c and room.c; probe.c
// stays as it was measured.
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

// MARK of profile.rs, and what quarantine.rs of the worker writes.
#define MARK "com.apple.quarantine"
#define NEW_MARK "0081;60000000;Asya Connect;"

#define READ_FOLDER(n) "(allow file-read* (subpath (param \"FOLDER_" n "\")))\n"
#define WRITE_FOLDER(n, types)                                                                               \
    "(allow file-write-data file-write-unlink file-write-times (subpath (param \"FOLDER_" n "\")))\n"        \
    "(allow file-write-create (require-all (subpath (param \"FOLDER_" n "\")) " types "))\n"
#define MARK_FILES(n, filter)                                                                                \
    "(allow file-write-xattr (require-all (subpath (param \"FOLDER_" n "\")) (" filter " \"" MARK "\")))\n"
#define TYPES "(vnode-type REGULAR-FILE DIRECTORY)"
#define TYPES_APART "(require-any (vnode-type REGULAR-FILE) (vnode-type DIRECTORY))"

// FOLDER_0 may be written, FOLDER_1 only read. The first text is the product's; the others are tried in turn
// only when it is not taken, to learn which part it was. `xattr-prefix` is how WebKit's profiles say it.
static const struct {
    const char *what, *text;
} FOLDER_PROFILES[] = {
    {"the product's own",
     NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", TYPES) MARK_FILES("0", "xattr") READ_FOLDER("1")},
    {"with xattr-prefix instead of xattr",
     NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", TYPES) MARK_FILES("0", "xattr-prefix") READ_FOLDER("1")},
    {"with the types apart",
     NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", TYPES_APART) MARK_FILES("0", "xattr") READ_FOLDER("1")},
    {"without a rule for the mark",
     NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", TYPES) READ_FOLDER("1")},
    {"without a rule for the mark, with the types apart",
     NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", TYPES_APART) READ_FOLDER("1")},
    {"without a rule for the mark, with the plain rule on socket options",
     NOTHING NO_OPTIONS_PLAIN READ_FOLDER("0") WRITE_FOLDER("0", TYPES) READ_FOLDER("1")},
    {"without the rules for the mark and the socket options",
     NOTHING READ_FOLDER("0") WRITE_FOLDER("0", TYPES) READ_FOLDER("1")},
    {"without those rules, with the types apart",
     NOTHING READ_FOLDER("0") WRITE_FOLDER("0", TYPES_APART) READ_FOLDER("1")},
};
#define FOLDER_PROFILE_COUNT (sizeof FOLDER_PROFILES / sizeof *FOLDER_PROFILES)

// hygiene.rs: how closely the size of the address space is found, and more than any address space.
#define LIMIT_STEP (UINT64_C(1) << 20)
#define LIMIT_TOP (UINT64_C(1) << 62)

static int takes_limit(uint64_t most, rlim_t hard) {
    struct rlimit limit = {most, hard};
    return setrlimit(RLIMIT_AS, &limit) == 0;
}

// `thread_count` of raw.rs, or -1 with errno.
static int count_threads(void) {
    struct proc_taskinfo info;
    int written = proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &info, sizeof info);
    return written == (int)sizeof info ? info.pti_threadnum : -1;
}

// `smallest` of hygiene.rs: the smallest limit that the kernel takes is the size. 0: it takes none, or every one
// (no process is as small as a step), or the limits cannot be read. `asked`: how many were tried.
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
    if (found <= LIMIT_STEP) return errno = ENOTSUP, 0;
    return found;
}

// `m1_limit_memory` of hygiene.rs. Gives the size that was found, or 0 with errno.
static uint64_t limit_memory(uint64_t room, int *asked) {
    *asked = 0;
    int threads = count_threads();
    if (threads != 1) return errno = threads < 0 ? errno : EBUSY, 0;
    struct rlimit own;
    uint64_t size = smallest_limit(asked);
    if (!size || getrlimit(RLIMIT_AS, &own)) return 0;
    // The user's own limit leaves too little.
    if (size + room > own.rlim_max) return errno = ERANGE, 0;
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
