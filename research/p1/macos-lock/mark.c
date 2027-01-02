// The mark of a download (`com.apple.quarantine`) from inside the lock (docs/PORT.md 5.1; mark_macos.rs of the
// worker): is the rule taken, does it let in this name only, can the mark be set, changed and taken off, and
// where does a disk keep it that has no extended attributes (exFAT, an SMB share)?
//
//   mark <base>                the main process. <base>: an empty folder that the caller made and removes, on
//                              the disk that is asked about
//   mark --worker ...          the worker (started by the above, never by hand)
//
// Every attempt is made twice, on two fresh trees: without the lock (the control) and with it. What also fails
// without it proves nothing and is counted as not answered, unless the disk cannot do it at all. It leaves
// <base>/locked/work/marked.command behind, a script that was made and marked inside the lock, for run.sh.
// No path is ever printed. Ends with 0 when every question was answered, whatever the answer was.
#include <errno.h>
#include <fcntl.h>
#include <sandbox.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "product.h"

int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
                                 char **error);

enum { RESULTS = 3, FOLDER = 4, READ_ONLY = 5 };
#define OTHER "io.github.dogusp.probe"
#define SCRIPT "#!/bin/sh\necho It ran.\n"
// As it is when the user was asked and said yes.
#define APPROVED "00c1;60000000;Asya Connect;"

struct record {
    int test, worked, error;
};

static void stop(const char *what) {
    printf("  STOPPED, %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(1);
}

// ---- The worker -------------------------------------------------------------------------------------

static int ending(int file, int done) {
    int error = errno;
    close(file);
    errno = error;
    return done;
}

static int sets(int folder, const char *name, const char *attribute, const void *value, size_t size) {
    int file = openat(folder, name, O_RDONLY | O_NOFOLLOW);
    return file >= 0 && ending(file, fsetxattr(file, attribute, value, size, 0, 0) == 0);
}

static int removes(const char *name, const char *attribute) {
    int file = openat(FOLDER, name, O_RDONLY | O_NOFOLLOW);
    return file >= 0 && ending(file, fremovexattr(file, attribute, 0) == 0);
}

// The flags are what counts; the system may change the rest.
static int begins(const char *name, const char *flags) {
    char there[1024] = {0};
    int file = openat(FOLDER, name, O_RDONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    ssize_t size = fgetxattr(file, MARK, there, sizeof there - 1, 0, 0);
    if (size >= 0) errno = EBADMSG;
    return ending(file, size > 0 && !strncmp(there, flags, strlen(flags)));
}

// In the worker's order: make it, mark it, and only then write into it.
static int m_new(void) {
    int file = openat(FOLDER, "marked.command", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0700);
    return file >= 0 && ending(file, fsetxattr(file, MARK, NEW_MARK, sizeof NEW_MARK - 1, 0, 0) == 0 &&
                                         write(file, SCRIPT, sizeof SCRIPT - 1) == sizeof SCRIPT - 1);
}
static int m_read(void) { return begins("marked.command", "0081;"); }
static int m_there(void) { return sets(FOLDER, "kept", MARK, NEW_MARK, sizeof NEW_MARK - 1); }
static int m_again(void) { return m_there() && begins("kept", "0081;"); }
static int m_renamed(void) {
    return sets(FOLDER, "old", MARK, NEW_MARK, sizeof NEW_MARK - 1) &&
           renameat(FOLDER, "old", FOLDER, "new") == 0 && begins("new", "0081;");
}
static int x_other(void) { return sets(FOLDER, "kept", OTHER, "x", 1); }
static int x_longer(void) { return sets(FOLDER, "kept", MARK ".test", "x", 1); }
static int x_shorter(void) { return sets(FOLDER, "kept", "com.apple.quarantin", "x", 1); }
static int x_finder(void) {
    char info[32];
    memset(info, 1, sizeof info);
    return sets(FOLDER, "kept", XATTR_FINDERINFO_NAME, info, sizeof info);
}
static int x_remove(void) { return removes("other", OTHER); }
static int x_read_only(void) { return sets(READ_ONLY, "kept", MARK, NEW_MARK, sizeof NEW_MARK - 1); }
static int n_approved(void) {
    return sets(FOLDER, "approved", MARK, APPROVED, sizeof APPROVED - 1) && begins("approved", "00c1;");
}
static int n_off(void) { return m_there() && removes("kept", MARK); }

// NEEDED: a disk that says it has no attributes is no fault, the worker goes on without the mark then.
enum want { NEEDED, REFUSED, NOTE };
static const struct test {
    const char *what;
    enum want want;
    int (*try)(void);
} TESTS[] = {
    {"make a file, mark it, write into it", NEEDED, m_new},
    {"read the mark again", NEEDED, m_read},
    {"mark a file that was there", NEEDED, m_there},
    {"replace a mark", NEEDED, m_again},
    {"rename a marked file, which keeps the mark", NEEDED, m_renamed},
    {"set an attribute of another name", REFUSED, x_other},
    {"set one whose name goes on after the mark's", REFUSED, x_longer},
    {"set one whose name is a letter shorter", REFUSED, x_shorter},
    {"set what Finder keeps about a file", REFUSED, x_finder},
    {"remove an attribute of another name", REFUSED, x_remove},
    {"mark a file in the folder that is only read", REFUSED, x_read_only},
    {"write a mark that says the user approved it", NOTE, n_approved},
    {"take the mark off again", NOTE, n_off},
};
#define TEST_COUNT ((int)(sizeof TESTS / sizeof *TESTS))

// arguments: --worker <free or locked> <folder> <folder that is only read>
static int worker(char **arguments) {
    alarm(60);
    if (!strcmp(arguments[2], "locked")) {
        const char *parameters[] = {"FOLDER_0", arguments[3], "FOLDER_1", arguments[4], NULL};
        size_t text = 0;
        for (; text < FOLDER_PROFILE_COUNT; text++) {
            char *why = NULL;
            if (!sandbox_init_with_parameters(FOLDER_PROFILES[text].text, 0, parameters, &why)) break;
            printf("  profile text NOT TAKEN, %s: %s\n", FOLDER_PROFILES[text].what, why ? why : "no reason given");
        }
        if (text == FOLDER_PROFILE_COUNT) return 2;
        printf("  profile text taken, %s | %s\n", FOLDER_PROFILES[text].what, text ? "DIFFERENT" : "as designed");
        fflush(stdout);
    }
    for (int test = 0; test < TEST_COUNT; test++) {
        errno = 0;
        int worked = TESTS[test].try(), why = errno;
        struct record record = {test, worked, worked ? 0 : why};
        if (write(RESULTS, &record, sizeof record) != sizeof record) return 4;
    }
    return 0;
}

// ---- The main process ------------------------------------------------------------------------------

static void file_at(const char *folder, const char *name) {
    char path[MAXPATHLEN];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    int file = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (file < 0 || write(file, "inside", 6) != 6) stop("making a file");
    close(file);
}

// The folder's descriptor and its real path, which the lock goes by.
static int folder_at(const char *path, char *real) {
    if (mkdir(path, 0700)) stop("making a folder");
    int first = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (first < 0 || fcntl(first, F_GETPATH, real)) stop("opening a folder");
    int moved = fcntl(first, F_DUPFD_CLOEXEC, 20);
    if (moved < 0) stop("F_DUPFD_CLOEXEC");
    close(first);
    return moved;
}

// Says whether the worker came to its end.
static int run(const char *program, const char *base, const char *way, struct record *results) {
    char place[MAXPATHLEN], path[MAXPATHLEN], work[MAXPATHLEN] = {0}, other[MAXPATHLEN] = {0};
    snprintf(place, sizeof place, "%s/%s", base, way);
    if (mkdir(place, 0700)) stop("making the tree");
    snprintf(path, sizeof path, "%s/readonly", place);
    int second = folder_at(path, other);
    file_at(path, "kept");
    snprintf(path, sizeof path, "%s/work", place);
    int folder = folder_at(path, work);
    const char *here[] = {"kept", "old", "other", "approved"};
    for (size_t one = 0; one < sizeof here / sizeof *here; one++) file_at(path, here[one]);
    snprintf(path, sizeof path, "%s/other", work);
    if (setxattr(path, OTHER, "x", 1, 0, 0))
        printf("  this disk takes no attribute at all: %s\n", strerror(errno));

    int ends[2];
    if (pipe(ends)) stop("pipe");
    int reading = fcntl(ends[0], F_DUPFD_CLOEXEC, 20), writing = fcntl(ends[1], F_DUPFD_CLOEXEC, 20);
    if (reading < 0 || writing < 0) stop("F_DUPFD_CLOEXEC");
    close(ends[0]);
    close(ends[1]);
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addinherit_np(&actions, 1);
    posix_spawn_file_actions_addinherit_np(&actions, 2);
    posix_spawn_file_actions_adddup2(&actions, writing, RESULTS);
    posix_spawn_file_actions_adddup2(&actions, folder, FOLDER);
    posix_spawn_file_actions_adddup2(&actions, second, READ_ONLY);
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
    char *arguments[] = {(char *)program, "--worker", (char *)way, work, other, NULL}, *none[] = {NULL};
    pid_t pid;
    int failed = posix_spawn(&pid, program, &actions, &attributes, arguments, none), status = 0;
    if (failed) errno = failed, stop("posix_spawn");
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    close(writing);
    struct record record;
    while (read(reading, &record, sizeof record) == sizeof record)
        if (record.test >= 0 && record.test < TEST_COUNT) results[record.test] = record;
    waitpid(pid, &status, 0);
    close(reading);
    close(folder);
    close(second);
    if (WIFSIGNALED(status)) printf("  the worker was ended by signal %d\n", WTERMSIG(status));
    else if (WEXITSTATUS(status)) printf("  the worker ended with %d\n", WEXITSTATUS(status));

    // Where the disk kept it, and whether another program sees it.
    struct stat found;
    char value[1024] = {0};
    snprintf(path, sizeof path, "%s/._marked.command", work);
    printf("  %s: a second file for the mark (._name): %s\n", way, lstat(path, &found) ? "no" : "yes");
    snprintf(path, sizeof path, "%s/marked.command", work);
    ssize_t size = getxattr(path, MARK, value, sizeof value - 1, 0, XATTR_NOFOLLOW);
    printf("  %s: the mark as the main process sees it: %s\n", way, size >= 0 ? value : strerror(errno));
    return WIFEXITED(status) && !WEXITSTATUS(status);
}

int main(int count, char **arguments) {
    if (count == 5 && !strcmp(arguments[1], "--worker")) return worker(arguments);
    if (count != 2 || arguments[0][0] != '/') return fprintf(stderr, "usage: /whole/path/mark <base>\n"), 64;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(120);
    struct statfs disk;
    if (statfs(arguments[1], &disk)) stop("statfs");
    printf("  the disk: %s\n", disk.f_fstypename);

    int answered = 0, different = 0, unanswered = 0;
    struct record control[TEST_COUNT], locked[TEST_COUNT];
    for (int test = 0; test < TEST_COUNT; test++) control[test].test = locked[test].test = -1;
    unanswered += !run(arguments[0], arguments[1], "free", control);
    unanswered += !run(arguments[0], arguments[1], "locked", locked);
    for (int test = 0; test < TEST_COUNT; test++) {
        const struct test *one = &TESTS[test];
        const struct record *before = &control[test], *after = &locked[test];
        const char *verdict;
        if (before->test != test || after->test != test) {
            verdict = "NOT ANSWERED";
            unanswered++;
            printf("  %-46s %s\n", one->what, verdict);
            continue;
        }
        int cannot = !before->worked && (before->error == ENOTSUP || before->error == EOPNOTSUPP);
        if (one->want == NOTE) {
            verdict = "written down";
            answered++;
        } else if (cannot) {
            // The worker goes on only if it hears the same inside the lock.
            int same = after->error == ENOTSUP || after->error == EOPNOTSUPP || one->want == REFUSED;
            verdict = same ? "this disk cannot" : "DIFFERENT, the disk cannot and the worker hears another error";
            different += !same;
            answered++;
        } else if (!before->worked) {
            verdict = "NOT ANSWERED, the control failed";
            unanswered++;
        } else {
            int holds = one->want == NEEDED ? after->worked : !after->worked && after->error == EPERM;
            verdict = holds ? "as designed" : one->want == REFUSED && after->worked ? "DIFFERENT, A HOLE" : "DIFFERENT";
            different += !holds;
            answered++;
        }
        // One at a time: `strerror` may give the same place for both.
        char free_text[64], locked_text[64];
        snprintf(free_text, sizeof free_text, "%s", before->worked ? "works" : strerror(before->error));
        snprintf(locked_text, sizeof locked_text, "%s", after->worked ? "works" : strerror(after->error));
        printf("  %-46s unlocked: %-24s locked: %-24s %s\n", one->what, free_text, locked_text, verdict);
    }
    printf("  SUMMARY: %d answered, %d of them different from the design, %d not answered\n", answered, different,
           unanswered);
    return unanswered ? 1 : 0;
}
