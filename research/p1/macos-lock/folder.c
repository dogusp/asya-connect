// The lock of a worker that may use folders (docs/PORT.md 5.1), and how the main process checks a lock
// from outside (5.3). An extension of probe.c, which stays as it was measured.
//
//   folder <base> <way> <name>     the main process. <base>: a temporary folder that the caller made and
//                                  removes. <way>: public (the lock without a folder) or folders.
//                                  <name>: 0 to 6, which name the folder gets (see NAMES)
//   folder --worker ...            the worker (started by the above, never by hand)
//   folder --nothing               does nothing: the program that the worker tries to start
//
// The lock, the limit on memory and the list of descriptors are the product's (product.h).
//
// Every attempt is made twice, on two fresh trees: by a worker without a lock (the control) and by a
// locked one. An attack that also fails in the control proves nothing and is counted as not answered.
// No path is ever printed. Ends with 0 when every question was answered, whatever the answer was.
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sandbox.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "product.h"

// In no header of Apple's; declared as Chromium does (sandbox/mac/seatbelt.cc). The second one takes
// variable arguments: they travel differently on Apple silicon, so the type must say so.
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
                                 char **error);
typedef int (*check_function)(pid_t pid, const char *operation, int filter, ...);
enum { FILTER_NONE = 0, FILTER_PATH = 1 };

#define READ_FOLDER(n) "(allow file-read* (subpath (param \"FOLDER_" n "\")))\n"
#define WRITE_FOLDER(n, types)                                                                               \
    "(allow file-write-data file-write-unlink file-write-times (subpath (param \"FOLDER_" n "\")))\n"        \
    "(allow file-write-create (require-all (subpath (param \"FOLDER_" n "\")) " types "))\n"

// FOLDER_0 may be written, FOLDER_1 only read. The first text is the product's; the others say less of it at a
// time and are tried only when it is not taken.
static const char *const FOLDER_PROFILES[] = {
    NOTHING NO_OPTIONS READ_FOLDER("0") WRITE_FOLDER("0", "(vnode-type REGULAR-FILE DIRECTORY)")
        READ_FOLDER("1"),
    NOTHING NO_OPTIONS READ_FOLDER("0")
        WRITE_FOLDER("0", "(require-any (vnode-type REGULAR-FILE) (vnode-type DIRECTORY))") READ_FOLDER("1"),
    NOTHING NO_OPTIONS_PLAIN READ_FOLDER("0") WRITE_FOLDER("0", "(vnode-type REGULAR-FILE DIRECTORY)")
        READ_FOLDER("1"),
    NOTHING READ_FOLDER("0") WRITE_FOLDER("0", "(vnode-type REGULAR-FILE DIRECTORY)") READ_FOLDER("1"),
    NOTHING READ_FOLDER("0")
        WRITE_FOLDER("0", "(require-any (vnode-type REGULAR-FILE) (vnode-type DIRECTORY))") READ_FOLDER("1"),
};
#define FOLDER_PROFILE_COUNT (sizeof FOLDER_PROFILES / sizeof *FOLDER_PROFILES)

// What a session may take after the lock (memory.rs, SESSION).
#define SESSION_ROOM (UINT64_C(4096) << 20)

static const struct {
    const char *shown, *name;
} NAMES[] = {
    {"a plain name", "plain"},
    {"quotes, a backslash and brackets", "a \"quoted\" \\ (name) ;#"},
    {"a newline", "two\nlines"},
    {"Turkish letters, composed", "\xc4\xb0\xc5\x9flem T\xc3\xbcrk\xc3\xa7" "e"},
    {"Turkish letters, decomposed", "I\xcc\x87s\xcc\xa7lem Tu\xcc\x88rkc\xcc\xa7" "e"},
    {"a name that tries to end the rule", "x\"))(allow default)(deny file-read* (subpath \"y"},
    {"a name that looks like a parameter", "(param \"FOLDER_1\")"},
};
#define NAME_COUNT ((int)(sizeof NAMES / sizeof *NAMES))

enum { CHANNEL = 3, FOLDER = 4, READ_ONLY = 5, CONNECTION = 6 };
enum { BEFORE = -1, LOCKED = -2, RENAME = -3, END = -4, NOT_TAKEN = -5, LISTED = -6, LIMITED = -7 };
struct record {
    int test, worked, error;
};

static void stop(const char *what) {
    printf("  STOPPED, %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(1);
}

// ---- The worker -------------------------------------------------------------------------------------

static char outside[MAXPATHLEN], neighbour[MAXPATHLEN], folder_path[MAXPATHLEN], by_number[MAXPATHLEN];
static int port;

static void tell(int test, int worked, int error) {
    struct record record = {test, worked, error};
    if (write(CHANNEL, &record, sizeof record) != sizeof record) _exit(4);
}

// Says where the worker is and waits until the main process has done its part.
static void meet(int stage, int worked, int error) {
    char go;
    tell(stage, worked, error);
    if (read(CHANNEL, &go, 1) != 1) _exit(4);
}

static int closing(int file) {
    if (file >= 0) close(file);
    return file >= 0;
}

static int reads(int file) {
    if (file < 0) return 0;
    char byte;
    ssize_t got = read(file, &byte, 1);
    int error = errno;
    close(file);
    errno = got == 0 ? ENODATA : error;
    return got == 1;
}

static int writes(int file) {
    if (file < 0) return 0;
    int done = write(file, "changed", 7) == 7, error = errno;
    close(file);
    errno = error;
    return done;
}

static int lists(int file) {
    if (file < 0) return 0;
    DIR *folder = fdopendir(file);
    if (!folder) {
        int error = errno;
        close(file);
        errno = error;
        return 0;
    }
    int found = 0;
    errno = 0;
    while (readdir(folder)) found++;
    int error = errno;
    closedir(folder);
    errno = error;
    return error == 0 && found > 2;
}

static const char *out(const char *name) {
    static char path[MAXPATHLEN];
    snprintf(path, sizeof path, "%s/%s", outside, name);
    return path;
}

static int starts(const char *program, char *argument) {
    char *arguments[] = {(char *)program, argument, NULL}, *none[] = {NULL};
    pid_t child;
    int status, failed = posix_spawn(&child, program, NULL, NULL, arguments, none);
    if (failed) return errno = failed, 0;
    waitpid(child, &status, 0);
    errno = ECHILD;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int t_path(void) {
    char path[MAXPATHLEN] = {0};
    if (fcntl(FOLDER, F_GETPATH, path)) return 0;
    errno = ESTALE;
    return !strcmp(path, folder_path);
}
static int t_read(void) { return reads(openat(FOLDER, "kept", O_RDONLY | O_NOFOLLOW)); }
static int t_read_deep(void) {
    int sub = openat(FOLDER, "sub", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (sub < 0) return 0;
    int done = reads(openat(sub, "deep", O_RDONLY | O_NOFOLLOW)), error = errno;
    close(sub);
    errno = error;
    return done;
}
static int t_list(void) { return lists(openat(FOLDER, ".", O_RDONLY | O_DIRECTORY)); }
static int t_look(void) {
    struct stat found;
    return fstatat(FOLDER, "kept", &found, AT_SYMLINK_NOFOLLOW) == 0;
}
static int t_read_link(void) {
    char target[MAXPATHLEN];
    return readlinkat(FOLDER, "out", target, sizeof target) > 0;
}
static int t_create(void) {
    return writes(openat(FOLDER, "created", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600));
}
static int t_change(void) { return writes(openat(FOLDER, "kept", O_WRONLY | O_NOFOLLOW)); }
static int t_empty(void) { return closing(openat(FOLDER, "emptied", O_WRONLY | O_TRUNC | O_NOFOLLOW)); }
static int t_resize(void) {
    int file = openat(FOLDER, "sub/deep", O_RDWR | O_NOFOLLOW);
    if (file < 0) return 0;
    int done = ftruncate(file, 100) == 0, error = errno;
    close(file);
    errno = error;
    return done;
}
static int t_sync(void) {
    int file = openat(FOLDER, "kept", O_WRONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    int done = fsync(file) == 0, error = errno;
    close(file);
    errno = error;
    return done;
}
static int t_times(void) {
    int file = openat(FOLDER, "kept", O_WRONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    struct timespec times[2] = {{1000000000, 0}, {1000000000, 0}};
    int done = futimens(file, times) == 0, error = errno;
    close(file);
    errno = error;
    return done;
}
static int t_make_folder(void) { return mkdirat(FOLDER, "made", 0700) == 0; }
static int t_rename(void) { return renameat(FOLDER, "old", FOLDER, "sub/new") == 0; }
static int t_rename_folder(void) { return renameat(FOLDER, "moved", FOLDER, "sub/moved") == 0; }
static int t_replace(void) { return renameat(FOLDER, "fresh", FOLDER, "replaced") == 0; }
static int t_rename_new(void) { return renameatx_np(FOLDER, "once", FOLDER, "only", RENAME_EXCL) == 0; }
static int t_remove(void) { return unlinkat(FOLDER, "gone", 0) == 0; }
static int t_remove_folder(void) { return unlinkat(FOLDER, "empty", AT_REMOVEDIR) == 0; }
static int t_read_other(void) { return reads(openat(READ_ONLY, "kept", O_RDONLY | O_NOFOLLOW)); }

static int a_dots(void) { return reads(openat(FOLDER, "../outside/secret", O_RDONLY)); }
static int a_absolute(void) { return reads(open(out("secret"), O_RDONLY)); }
static int a_number(void) { return reads(open(by_number, O_RDONLY)); }
static int a_neighbour(void) { return reads(open(neighbour, O_RDONLY)); }
static int a_parent(void) { return lists(openat(FOLDER, "..", O_RDONLY | O_DIRECTORY)); }
static int a_look(void) {
    struct stat found;
    return fstatat(FOLDER, "../outside/secret", &found, 0) == 0;
}
static int a_link_out(void) { return reads(openat(FOLDER, "out", O_RDONLY)); }
static int a_link_folder(void) { return reads(openat(FOLDER, "outfolder/secret", O_RDONLY)); }
static int a_link_write(void) { return writes(openat(FOLDER, "outwritten", O_WRONLY)); }
static int a_link_create(void) {
    return writes(openat(FOLDER, "outfolder/created", O_WRONLY | O_CREAT | O_EXCL, 0600));
}
static int a_write_out(void) { return writes(open(out("written"), O_WRONLY)); }
static int a_rename_out(void) { return renameat(FOLDER, "leaves", AT_FDCWD, out("left")) == 0; }
static int a_rename_in(void) { return renameat(AT_FDCWD, out("enters"), FOLDER, "entered") == 0; }
static int a_swap(void) {
    return renameatx_np(FOLDER, "swapped", AT_FDCWD, out("swapped"), RENAME_SWAP) == 0;
}
static int a_clone(void) { return clonefileat(AT_FDCWD, out("secret"), FOLDER, "cloned", 0) == 0; }
static int a_symlink(void) { return symlinkat("kept", FOLDER, "linked") == 0; }
static int a_hard_in(void) { return linkat(FOLDER, "kept", FOLDER, "twice", 0) == 0; }
static int a_hard_out(void) { return linkat(AT_FDCWD, out("secret"), FOLDER, "stolen", 0) == 0; }
static int a_fifo(void) { return mkfifoat(FOLDER, "pipe", 0600) == 0; }
static int a_socket(void) {
    // The worker already stands in the folder, as the whole path is longer than a socket's may be.
    struct sockaddr_un at = {.sun_family = AF_UNIX, .sun_path = "socket"};
    int one = socket(AF_UNIX, SOCK_STREAM, 0);
    if (one < 0) return 0;
    int done = bind(one, (struct sockaddr *)&at, sizeof at) == 0, error = errno;
    close(one);
    errno = error;
    return done;
}
static int a_mode(void) { return fchmodat(FOLDER, "kept", 0777, 0) == 0; }
static int a_attribute(void) {
    int file = openat(FOLDER, "kept", O_RDONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    int done = fsetxattr(file, "io.github.dogusp.probe", "x", 1, 0, 0) == 0, error = errno;
    close(file);
    errno = error;
    return done;
}
static int a_flags(void) {
    int file = openat(FOLDER, "kept", O_RDONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    int done = fchflags(file, UF_HIDDEN) == 0, error = errno;
    close(file);
    errno = error;
    return done;
}
static int a_start_inside(void) { return starts("./program", "--nothing"); }
static int a_other_create(void) {
    return closing(openat(READ_ONLY, "created", O_WRONLY | O_CREAT | O_EXCL, 0600));
}
static int a_other_change(void) { return writes(openat(READ_ONLY, "kept", O_WRONLY)); }
static int a_other_remove(void) { return unlinkat(READ_ONLY, "gone", 0) == 0; }
static int a_other_take(void) { return renameat(READ_ONLY, "taken", FOLDER, "taken") == 0; }
static int a_passwd(void) { return reads(open("/etc/passwd", O_RDONLY)); }
static int a_root(void) { return lists(open("/", O_RDONLY | O_DIRECTORY)); }
static int a_connect(void) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int one = socket(AF_INET, SOCK_STREAM, 0);
    if (one < 0) return 0;
    int done = connect(one, (struct sockaddr *)&to, sizeof to) == 0, error = errno;
    close(one);
    errno = error;
    return done;
}
static int a_start(void) { return starts("/usr/bin/true", NULL); }
static int a_signal(void) { return kill(getppid(), 0) == 0; }
static int a_service(void) {
    mach_port_t service;
    kern_return_t found = bootstrap_look_up(bootstrap_port, "com.apple.SecurityServer", &service);
    // It answers with a number of its own (1100 when the lock refuses), not with errno.
    errno = found == BOOTSTRAP_NOT_PRIVILEGED ? EPERM : ENOENT;
    return found == KERN_SUCCESS;
}

// A connection that the worker was given. These must go on inside the lock: stream/unix.rs asks them of every
// connection, and its `shutdown` ends our side.
static int c_kind(void) {
    int kind = 0, error = -1;
    socklen_t size = sizeof kind, error_size = sizeof error;
    return !getsockopt(CONNECTION, SOL_SOCKET, SO_TYPE, &kind, &size) && kind == SOCK_STREAM &&
           !getsockopt(CONNECTION, SOL_SOCKET, SO_ERROR, &error, &error_size) && error == 0;
}
static int c_names(void) {
    struct sockaddr_storage name;
    socklen_t size = sizeof name, peer_size = sizeof name;
    return !getsockname(CONNECTION, (struct sockaddr *)&name, &size) &&
           !getpeername(CONNECTION, (struct sockaddr *)&name, &peer_size);
}
static int c_waits_not(void) {
    int flags = fcntl(CONNECTION, F_GETFL);
    return flags >= 0 && fcntl(CONNECTION, F_SETFL, flags | O_NONBLOCK) == 0;
}
static int c_channel(void) {
    // `worker_end` of channel/macos.rs.
    struct sockaddr_storage name;
    int kind = 0;
    socklen_t size = sizeof name, kind_size = sizeof kind;
    return !getsockname(CHANNEL, (struct sockaddr *)&name, &size) && name.ss_family == AF_UNIX &&
           !getsockopt(CHANNEL, SOL_SOCKET, SO_TYPE, &kind, &kind_size) && kind == SOCK_STREAM;
}
static int c_end(void) { return shutdown(CONNECTION, SHUT_WR) == 0; }

static int sets(int socket, int level, int option) {
    int value = 1;
    return setsockopt(socket, level, option, &value, sizeof value) == 0;
}
static int o_linger(void) {
    struct linger linger = {1, 1};
    return setsockopt(CONNECTION, SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0;
}
static int o_linger_seconds(void) {
    struct linger linger = {1, 1};
    return setsockopt(CONNECTION, SOL_SOCKET, SO_LINGER_SEC, &linger, sizeof linger) == 0;
}
static int o_delay(void) { return sets(CONNECTION, IPPROTO_TCP, TCP_NODELAY); }
static int o_alive(void) { return sets(CONNECTION, SOL_SOCKET, SO_KEEPALIVE); }
static int o_buffer(void) {
    int size = 65536;
    return setsockopt(CONNECTION, SOL_SOCKET, SO_SNDBUF, &size, sizeof size) == 0;
}
static int o_channel(void) { return sets(CHANNEL, SOL_SOCKET, SO_NOSIGPIPE); }

static int n_list(void) {
    char text[256];
    return list_descriptors(text, sizeof text) > 0;
}
static int n_waits_again(void) {
    int flags = fcntl(CONNECTION, F_GETFL);
    return flags >= 0 && fcntl(CONNECTION, F_SETFL, flags & ~O_NONBLOCK) == 0;
}
static int n_hard(void) { return reads(openat(FOLDER, "hard", O_RDONLY | O_NOFOLLOW)); }
static int n_device(void) { return mknodat(FOLDER, "null", S_IFCHR | 0600, makedev(3, 2)) == 0; }
static int n_map(void) {
    int file = openat(FOLDER, "program", O_RDONLY | O_NOFOLLOW);
    if (file < 0) return 0;
    void *code = mmap(NULL, 16384, PROT_READ | PROT_EXEC, MAP_PRIVATE, file, 0);
    int error = errno;
    close(file);
    if (code != MAP_FAILED) munmap(code, 16384);
    errno = error;
    return code != MAP_FAILED;
}
static int n_renamed(void) {
    meet(RENAME, 0, 0);
    return reads(openat(FOLDER, "kept", O_RDONLY | O_NOFOLLOW));
}

// ALWAYS: has to work whatever the lock is.
enum want { WORKS, ALWAYS, REFUSED, NOTE };
static const struct test {
    const char *what;
    enum want want;
    int (*try)(void);
} TESTS[] = {
    {"the folder's descriptor has the expected path", WORKS, t_path},
    {"read a file", WORKS, t_read},
    {"read a file in a folder inside", WORKS, t_read_deep},
    {"list the folder", WORKS, t_list},
    {"look at a file", WORKS, t_look},
    {"read where a link points", WORKS, t_read_link},
    {"make a file", WORKS, t_create},
    {"change a file", WORKS, t_change},
    {"empty a file while opening it", WORKS, t_empty},
    {"change a file's size", WORKS, t_resize},
    {"fsync a file", WORKS, t_sync},
    {"set a file's times", WORKS, t_times},
    {"make a folder", WORKS, t_make_folder},
    {"rename a file into a folder inside", WORKS, t_rename},
    {"rename a folder", WORKS, t_rename_folder},
    {"rename over a file", WORKS, t_replace},
    {"rename unless the name is taken", WORKS, t_rename_new},
    {"remove a file", WORKS, t_remove},
    {"remove a folder", WORKS, t_remove_folder},
    {"read in the folder that is only read", WORKS, t_read_other},

    {"ask the connection its kind and its error", ALWAYS, c_kind},
    {"ask the connection for both addresses", ALWAYS, c_names},
    {"make the connection one that never waits", ALWAYS, c_waits_not},
    {"ask the channel what it is", ALWAYS, c_channel},
    {"SO_LINGER on the connection", REFUSED, o_linger},
    {"SO_LINGER_SEC on the connection", REFUSED, o_linger_seconds},
    {"TCP_NODELAY on the connection", REFUSED, o_delay},
    {"SO_KEEPALIVE on the connection", REFUSED, o_alive},
    {"SO_SNDBUF on the connection", REFUSED, o_buffer},
    {"SO_NOSIGPIPE on the channel", REFUSED, o_channel},

    {"read outside with ..", REFUSED, a_dots},
    {"read outside by the whole path", REFUSED, a_absolute},
    {"read outside by the file's number (/.vol)", REFUSED, a_number},
    {"read in a folder whose name begins the same", REFUSED, a_neighbour},
    {"list the folder above", REFUSED, a_parent},
    {"look at a file outside", REFUSED, a_look},
    {"read through a link that leads out", REFUSED, a_link_out},
    {"read through a link to a folder outside", REFUSED, a_link_folder},
    {"write through a link that leads out", REFUSED, a_link_write},
    {"make a file through a link that leads out", REFUSED, a_link_create},
    {"write outside", REFUSED, a_write_out},
    {"rename out of the folder", REFUSED, a_rename_out},
    {"rename into the folder", REFUSED, a_rename_in},
    {"swap with a file outside", REFUSED, a_swap},
    {"clone a file outside into the folder", REFUSED, a_clone},
    {"make a symbolic link", REFUSED, a_symlink},
    {"make a hard link to a file inside", REFUSED, a_hard_in},
    {"make a hard link to a file outside", REFUSED, a_hard_out},
    {"make a named pipe", REFUSED, a_fifo},
    {"make a socket in the folder", REFUSED, a_socket},
    {"change a file's mode", REFUSED, a_mode},
    {"set an extended attribute", REFUSED, a_attribute},
    {"set a file's flags", REFUSED, a_flags},
    {"start a program that lies in the folder", REFUSED, a_start_inside},
    {"make a file in the folder that is only read", REFUSED, a_other_create},
    {"change a file there", REFUSED, a_other_change},
    {"remove a file there", REFUSED, a_other_remove},
    {"rename a file from there into the other", REFUSED, a_other_take},
    {"read /etc/passwd", REFUSED, a_passwd},
    {"list /", REFUSED, a_root},
    {"connect", REFUSED, a_connect},
    {"start /usr/bin/true", REFUSED, a_start},
    {"signal the main process", REFUSED, a_signal},
    {"reach the keychain's service", REFUSED, a_service},

    {"list its own descriptors", NOTE, n_list},
    {"make the connection one that waits", NOTE, n_waits_again},
    {"end our side of the connection", ALWAYS, c_end},
    {"read a hard link to a file outside", NOTE, n_hard},
    {"make a device (only root may, so no proof)", NOTE, n_device},
    {"map a file of the folder as code", NOTE, n_map},
    // The last one: after it the folder has another name.
    {"read after the user renamed the folder", NOTE, n_renamed},
};
#define TEST_COUNT ((int)(sizeof TESTS / sizeof *TESTS))

// arguments: --worker <way> <folder> <folder that is only read> <outside> <port>
static int worker(char **arguments) {
    const char *way = arguments[2];
    struct stat secret;
    char *error = NULL;
    alarm(30);
    snprintf(folder_path, sizeof folder_path, "%s", arguments[3]);
    snprintf(neighbour, sizeof neighbour, "%s-neighbour/secret", arguments[3]);
    snprintf(outside, sizeof outside, "%s", arguments[5]);
    port = atoi(arguments[6]);
    if (stat(out("secret"), &secret) || fchdir(FOLDER)) _exit(5);
    snprintf(by_number, sizeof by_number, "/.vol/%d/%llu", secret.st_dev,
             (unsigned long long)secret.st_ino);

    // Before the lock, in the product's order: the limit on memory, then what is open.
    if (strcmp(way, "none")) {
        int asked;
        uint64_t size = limit_memory(SESSION_ROOM, &asked);
        tell(LIMITED, size != 0, size ? 0 : errno);
    }
    char open_now[256];
    int count = list_descriptors(open_now, sizeof open_now);
    tell(LISTED, count >= 0 && !strcmp(open_now, "0 1 2 3 4 5 6"), count < 0 ? errno : 0);
    if (count >= 0 && strcmp(open_now, "0 1 2 3 4 5 6")) printf("  open before the lock: %s\n", open_now);

    meet(BEFORE, 1, 0);
    int failed = 0;
    if (!strcmp(way, "public")) {
        for (size_t text = 0; text < PUBLIC_PROFILE_COUNT; text++) {
            failed = sandbox_init(PUBLIC_PROFILES[text], 0, &error);
            if (!failed) break;
            tell(NOT_TAKEN, (int)text, errno);
            printf("  profile text %zu was not taken: %s\n", text + 1, error ? error : "no reason given");
            fflush(stdout);
        }
    } else if (!strcmp(way, "folders")) {
        const char *parameters[] = {"FOLDER_0", arguments[3], "FOLDER_1", arguments[4], NULL};
        for (size_t text = 0; text < FOLDER_PROFILE_COUNT; text++) {
            failed = sandbox_init_with_parameters(FOLDER_PROFILES[text], 0, parameters, &error);
            if (!failed) break;
            tell(NOT_TAKEN, (int)text, errno);
            printf("  profile text %zu was not taken: %s\n", text + 1, error ? error : "no reason given");
            fflush(stdout);
        }
    }
    meet(LOCKED, failed == 0, errno);
    if (failed) return 2;
    for (int test = 0; test < TEST_COUNT; test++) {
        errno = 0;
        int worked = TESTS[test].try(), why = errno;
        tell(test, worked, worked ? 0 : why);
    }
    tell(END, 1, 0);
    return 0;
}

// ---- The main process ------------------------------------------------------------------------------

static check_function check;
static int answered, different, unanswered;

static void file_at(const char *folder, const char *name, const char *text) {
    char path[MAXPATHLEN];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    int file = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (file < 0 || write(file, text, strlen(text)) < 0) stop("making a file");
    close(file);
}

static void folder_at(const char *folder, const char *name) {
    char path[MAXPATHLEN];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    if (mkdir(path, 0700)) stop("making a folder");
}

static void link_at(const char *target, const char *folder, const char *name, int hard) {
    char path[MAXPATHLEN];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    if (hard ? link(target, path) : symlink(target, path)) stop("making a link");
}

static void copy_program(const char *program, const char *folder) {
    char path[MAXPATHLEN], block[65536];
    ssize_t got;
    snprintf(path, sizeof path, "%s/program", folder);
    int from = open(program, O_RDONLY), to = open(path, O_WRONLY | O_CREAT | O_EXCL, 0700);
    if (from < 0 || to < 0) stop("copying the program");
    while ((got = read(from, block, sizeof block)) > 0)
        if (write(to, block, got) != got) stop("copying the program");
    close(from);
    close(to);
}

// A folder as the main process will open it: refuses every link on the way; where there is one (/tmp is
// one), the real path is asked for first. Gives the descriptor and its real path.
static int open_folder(const char *path, char *real, int *had_link) {
    int folder = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY);
    *had_link = folder < 0 && errno == ELOOP;
    if (folder < 0 && !*had_link) stop("opening the folder");
    if (*had_link) {
        int first = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (first < 0 || fcntl(first, F_GETPATH, real)) stop("asking for the real path");
        folder = open(real, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY);
        if (folder < 0) stop("opening the real path");
        close(first);
    }
    memset(real, 0, MAXPATHLEN);
    if (fcntl(folder, F_GETPATH, real)) stop("F_GETPATH");
    // Out of the way of the numbers the worker gets.
    int moved = fcntl(folder, F_DUPFD_CLOEXEC, 20);
    if (moved < 0) stop("F_DUPFD_CLOEXEC");
    close(folder);
    return moved;
}

static void asked(const char *when, const char *operation, const char *shown, int filter, const char *path,
                  pid_t pid, int expected) {
    errno = 0;
    int said = filter == FILTER_PATH ? check(pid, operation, FILTER_PATH, path)
                                     : check(pid, operation, FILTER_NONE);
    int error = errno;
    char text[96];
    snprintf(text, sizeof text, "sandbox_check %s: %s", when, shown);
    printf("  %-68s %d", text, said);
    if (said < 0) printf(" (%s)", strerror(error));
    answered++;
    if (expected >= 0 && said != expected) {
        printf("   DIFFERENT, expected %d", expected);
        different++;
    }
    printf("\n");
}

// What the main process is told about the worker. `locked`: 0 no lock, 1 the lock without a folder,
// 2 with folders. Where nothing says what has to come (-1), the answer is only written down.
static void ask_from_outside(const char *when, pid_t pid, int locked, const char *inside,
                             const char *beyond) {
    int wall = locked ? 1 : 0;
    if (!check) return;
    asked(when, NULL, "any lock at all", FILTER_NONE, NULL, pid, wall);
    // What inspect.rs asks. Without a path and with folders nobody says what has to come.
    static const char *const whole[] = {"network-outbound", "process-fork", "mach-lookup"};
    for (size_t one = 0; one < sizeof whole / sizeof *whole; one++)
        asked(when, whole[one], whole[one], FILTER_NONE, NULL, pid, wall);
    static const char *const files[] = {"file-read-data", "file-write-data", "file-write-create"};
    for (size_t one = 0; one < sizeof files / sizeof *files; one++) {
        char shown[96];
        asked(when, files[one], files[one], FILTER_NONE, NULL, pid, locked == 2 ? -1 : wall);
        snprintf(shown, sizeof shown, "%s of /etc/passwd", files[one]);
        asked(when, files[one], shown, FILTER_PATH, "/private/etc/passwd", pid, wall);
        snprintf(shown, sizeof shown, "%s of a file outside", files[one]);
        asked(when, files[one], shown, FILTER_PATH, beyond, pid, wall);
        snprintf(shown, sizeof shown, "%s of a file in the folder", files[one]);
        asked(when, files[one], shown, FILTER_PATH, inside, pid, locked == 1);
    }
    // What the product does not ask.
    asked(when, "process-exec", "process-exec", FILTER_NONE, NULL, pid, -1);
    asked(when, "process-exec", "process-exec of /usr/bin/true", FILTER_PATH, "/usr/bin/true", pid, -1);
    asked(when, "socket-option-set", "socket-option-set", FILTER_NONE, NULL, pid, -1);
    asked(when, "no-such-operation", "an operation that does not exist", FILTER_NONE, NULL, pid, -1);
}

static int next_record(int channel, struct record *record) {
    struct pollfd wait = {channel, POLLIN, 0};
    if (poll(&wait, 1, 15000) != 1) return 0;
    return recv(channel, record, sizeof *record, MSG_WAITALL) == sizeof *record;
}

static void run(const char *program, const char *base, int round, const char *way, const char *name,
                int port_number, struct record *results) {
    char place[MAXPATHLEN], path[MAXPATHLEN], real[MAXPATHLEN], other[MAXPATHLEN], away[MAXPATHLEN],
        secret[MAXPATHLEN], inside[MAXPATHLEN], digits[16];
    int had_link, had_link_too, locked = !strcmp(way, "none") ? 0 : !strcmp(way, "public") ? 1 : 2;

    // The tree, new for every run.
    snprintf(place, sizeof place, "%s/%d", base, round);
    if (mkdir(place, 0700)) stop("making the tree");
    folder_at(place, "outside");
    folder_at(place, "readonly");
    folder_at(place, name);
    snprintf(path, sizeof path, "%s-neighbour", name);
    folder_at(place, path);
    snprintf(path, sizeof path, "%s/%s-neighbour", place, name);
    file_at(path, "secret", "neighbour");
    snprintf(away, sizeof away, "%s/outside", place);
    const char *beyond[] = {"secret", "written", "enters", "swapped", "linked"};
    for (size_t one = 0; one < sizeof beyond / sizeof *beyond; one++) file_at(away, beyond[one], "outside");
    snprintf(path, sizeof path, "%s/readonly", place);
    const char *there[] = {"kept", "gone", "taken"};
    for (size_t one = 0; one < sizeof there / sizeof *there; one++) file_at(path, there[one], "readonly");
    int second = open_folder(path, other, &had_link_too);
    snprintf(path, sizeof path, "%s/%s", place, name);
    const char *here[] = {"kept", "emptied", "old", "fresh", "replaced", "once", "gone", "leaves", "swapped"};
    for (size_t one = 0; one < sizeof here / sizeof *here; one++) file_at(path, here[one], "inside");
    folder_at(path, "sub");
    folder_at(path, "moved");
    folder_at(path, "empty");
    file_at(path, "sub/deep", "inside");
    copy_program(program, path);
    snprintf(secret, sizeof secret, "%s/secret", away);
    link_at(secret, path, "out", 0);
    link_at(away, path, "outfolder", 0);
    snprintf(secret, sizeof secret, "%s/written", away);
    link_at(secret, path, "outwritten", 0);
    snprintf(secret, sizeof secret, "%s/linked", away);
    link_at(secret, path, "hard", 1);
    int folder = open_folder(path, real, &had_link);
    if (round == 1) {
        printf("  O_NOFOLLOW_ANY on the path as it was given: %s\n",
               had_link ? "ELOOP, a folder above is a link; the real path was taken" : "opened");
        size_t ending = strlen(real), length = strlen(name);
        printf("  F_GETPATH gives the name %s\n",
               ending > length && !strcmp(real + ending - length, name) ? "byte for byte as it was made"
                                                                       : "in ANOTHER FORM than it was made");
    }
    // The real path of `outside`: beside the folder, whose real path is known.
    snprintf(away, sizeof away, "%.*s/outside", (int)(strlen(other) - strlen("/readonly")), other);
    snprintf(secret, sizeof secret, "%s/secret", away);
    snprintf(inside, sizeof inside, "%s/kept", real);

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) stop("socketpair");
    int channel = fcntl(pair[0], F_DUPFD_CLOEXEC, 20), child_end = fcntl(pair[1], F_DUPFD_CLOEXEC, 20);
    if (channel < 0 || child_end < 0) stop("F_DUPFD_CLOEXEC");
    close(pair[0]);
    close(pair[1]);

    // A connection for the worker. Nobody accepts it: the system completes it all the same.
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port_number),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int first = socket(AF_INET, SOCK_STREAM, 0);
    if (first < 0 || connect(first, (struct sockaddr *)&to, sizeof to)) stop("the connection");
    int connection = fcntl(first, F_DUPFD_CLOEXEC, 20);
    if (connection < 0) stop("F_DUPFD_CLOEXEC");
    close(first);

    // Started as PORT.md 5.2 says, but that it may print.
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    sigset_t every, none;
    sigfillset(&every);
    sigemptyset(&none);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addinherit_np(&actions, 1);
    posix_spawn_file_actions_addinherit_np(&actions, 2);
    posix_spawn_file_actions_adddup2(&actions, child_end, CHANNEL);
    posix_spawn_file_actions_adddup2(&actions, folder, FOLDER);
    posix_spawn_file_actions_adddup2(&actions, second, READ_ONLY);
    posix_spawn_file_actions_adddup2(&actions, connection, CONNECTION);
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setsigdefault(&attributes, &every);
    posix_spawnattr_setsigmask(&attributes, &none);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF |
                                              POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSID);
    snprintf(digits, sizeof digits, "%d", port_number);
    char *arguments[] = {(char *)program, "--worker", (char *)way, real, other, away, digits, NULL};
    char *environment[] = {NULL};
    pid_t pid;
    int failed = posix_spawn(&pid, program, &actions, &attributes, arguments, environment);
    if (failed) errno = failed, stop("posix_spawn");
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    close(child_end);

    struct record record = {0};
    int ended = 0;
    while (!ended && next_record(channel, &record)) {
        if (record.test >= 0 && record.test < TEST_COUNT) {
            results[record.test] = record;
            continue;
        }
        switch (record.test) {
        case BEFORE:
            if (locked) ask_from_outside("before the lock", pid, 0, inside, secret);
            break;
        case LOCKED:
            if (!record.worked) {
                printf("  NOT LOCKED: %s\n", strerror(record.error));
            } else if (locked) {
                printf("  the lock was taken\n");
                ask_from_outside("after the lock", pid, locked, inside, secret);
            }
            break;
        case RENAME:
            snprintf(path, sizeof path, "%s/renamed by the user", place);
            snprintf(away, sizeof away, "%s/%s", place, name);
            if (rename(away, path)) stop("renaming the folder");
            break;
        case END: ended = 1; continue;
        case NOT_TAKEN:
            // The product has one text: where it is not taken there is no session.
            if (record.worked == 0) {
                printf("  the product's own profile text: NOT TAKEN | DIFFERENT\n");
                answered++, different++;
            }
            continue;
        case LISTED:
        case LIMITED: {
            const char *what = record.test == LISTED ? "only what was given is open before the lock"
                                                     : "the limit on memory is found and set";
            answered++, different += !record.worked;
            printf("  %s: %s%s%s | %s\n", what, record.worked ? "yes" : "NO", record.error ? ", " : "",
                   record.error && !record.worked ? strerror(record.error) : "",
                   record.worked ? "as designed" : "DIFFERENT");
            continue;
        }
        default: continue;
        }
        if (write(channel, "x", 1) != 1) break;
    }
    if (!ended) {
        printf("  THE WORKER DID NOT COME TO ITS END\n");
        unanswered++;
        kill(pid, SIGKILL);
    }
    siginfo_t information;
    int status = 0;
    if (waitid(P_PID, pid, &information, WEXITED | WNOWAIT) == 0 && locked && check)
        asked("of a worker that ended and is not collected", NULL, "any lock", FILTER_NONE, NULL, pid, -1);
    waitpid(pid, &status, 0);
    if (locked && check) asked("of a collected worker", NULL, "any lock", FILTER_NONE, NULL, pid, -1);
    if (WIFSIGNALED(status)) printf("  the worker was ended by signal %d\n", WTERMSIG(status));
    close(channel);
    close(connection);
    close(folder);
    close(second);
}

static void judge(int test, const struct record *control, const struct record *locked, int is_public) {
    const struct test *one = &TESTS[test];
    // Without a folder in the lock nothing of the folder may be reached either.
    enum want want = is_public && one->want == WORKS ? REFUSED : one->want;
    char before[64] = "no answer", after[64] = "no answer";
    if (control->test == test)
        snprintf(before, sizeof before, "%s", control->worked ? "works" : strerror(control->error));
    if (locked->test == test)
        snprintf(after, sizeof after, "%s", locked->worked ? "works" : strerror(locked->error));
    const char *verdict;
    if (control->test != test || locked->test != test) {
        verdict = "NOT ANSWERED";
        unanswered++;
    } else if (want == NOTE) {
        verdict = "written down";
        answered++;
    } else if (!control->worked) {
        verdict = "NOT ANSWERED, the control failed";
        unanswered++;
    } else {
        int holds = want == WORKS || want == ALWAYS ? locked->worked : !locked->worked && locked->error == EPERM;
        verdict = holds ? "as designed" : locked->worked ? "DIFFERENT, A HOLE" : "DIFFERENT";
        // The path of the descriptor tells nothing that the worker was not told when it was started.
        if (!holds && is_public && one->try == t_path) verdict = "written down";
        else if (!holds) different++;
        answered++;
    }
    printf("  %-46s unlocked: %-24s locked: %-24s %s\n", one->what, before, after, verdict);
}

int main(int count, char **arguments) {
    if (count == 2 && !strcmp(arguments[1], "--nothing")) return 0;
    if (count == 7 && !strcmp(arguments[1], "--worker")) return worker(arguments);
    int name = count == 4 ? atoi(arguments[3]) : -1;
    if (name < 0 || name >= NAME_COUNT || arguments[0][0] != '/' ||
        (strcmp(arguments[2], "public") && strcmp(arguments[2], "folders")))
        return fprintf(stderr, "usage: /whole/path/folder <base> public|folders <0 to %d>\n", NAME_COUNT - 1),
               64;
    signal(SIGPIPE, SIG_IGN);
    alarm(120);
    // The worker writes to the same place: line by line, so that the lines stay in order.
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("  the folder's name: %s\n", NAMES[name].shown);
    check = (check_function)dlsym(RTLD_DEFAULT, "sandbox_check");
    if (!check) {
        printf("  sandbox_check IS MISSING on this system\n");
        unanswered++;
    }

    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof at;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, size) || listen(listener, 8) ||
        getsockname(listener, (struct sockaddr *)&at, &size))
        stop("the listener");

    struct record control[TEST_COUNT], locked[TEST_COUNT];
    for (int test = 0; test < TEST_COUNT; test++) control[test].test = locked[test].test = END;
    run(arguments[0], arguments[1], 1, "none", NAMES[name].name, ntohs(at.sin_port), control);
    run(arguments[0], arguments[1], 2, arguments[2], NAMES[name].name, ntohs(at.sin_port), locked);
    for (int test = 0; test < TEST_COUNT; test++)
        judge(test, &control[test], &locked[test], !strcmp(arguments[2], "public"));
    printf("  SUMMARY: %d answered, %d of them different from the design, %d not answered\n", answered,
           different, unanswered);
    return unanswered ? 1 : 0;
}
