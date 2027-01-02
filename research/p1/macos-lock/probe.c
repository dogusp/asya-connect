// Which lock holds on this macOS for a session's worker? One program, started once per way:
//
//   probe <way>        the main process: starts the worker, hands it a connected TCP socket and a
//                      piece of shared memory over SCM_RIGHTS, prints what the worker could do
//   probe --worker     the worker (started by the above, never by hand)
//
// Ways: none (the control: everything must work, or the attempts prove nothing), pure
// (sandbox_init with Apple's "pure computation"), own (sandbox_init with a profile of our own),
// parameters (sandbox_init_with_parameters, as the large browsers call it), exec
// (/usr/bin/sandbox-exec puts the lock on before the program starts).
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sandbox.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
// Newer SDKs no longer declare it; the system still has to have it.
extern const char probe_pure_computation[] __asm("_kSBXProfilePureComputation");
int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[],
                                 char **error);

#define MEMORY 65536

static const char OWN[] = "(version 1)\n"
                          "(deny default)\n"
                          "(allow sysctl-read (sysctl-name \"hw.ncpu\" \"hw.pagesize\"))\n";

static void say(const char *what, int allowed, int error) {
    printf("  %-34s %s%s%s\n", what, allowed ? "ALLOWED" : "refused", allowed ? "" : ": ",
           allowed ? "" : strerror(error));
    fflush(stdout);
}

static void stop(const char *what) {
    printf("  %s: %s\n", what, strerror(errno));
    fflush(stdout);
    exit(3);
}

static void *idle(void *nothing) { return nothing; }

static void send_descriptors(int channel, const int *descriptors, int count) {
    char byte = 'x', control[CMSG_SPACE(sizeof(int) * 2)] = {0};
    struct iovec data = {&byte, 1};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1, .msg_control = control,
                             .msg_controllen = CMSG_SPACE(sizeof(int) * count)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(header), descriptors, sizeof(int) * count);
    if (sendmsg(channel, &message, 0) != 1) stop("sendmsg");
}

static void receive_descriptors(int channel, int *descriptors, int count) {
    char byte, control[CMSG_SPACE(sizeof(int) * 2)] = {0};
    struct iovec data = {&byte, 1};
    struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1, .msg_control = control,
                             .msg_controllen = sizeof control};
    if (recvmsg(channel, &message, 0) != 1) stop("recvmsg");
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_len != CMSG_LEN(sizeof(int) * count)) {
        printf("  no descriptors came\n");
        fflush(stdout);
        exit(3);
    }
    memcpy(descriptors, CMSG_DATA(header), sizeof(int) * count);
}

static int try_open(const char *path, int flags) {
    int file = open(path, flags, 0600);
    if (file >= 0) close(file);
    return file >= 0;
}

static int try_connect(int port) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int one = socket(AF_INET, SOCK_STREAM, 0);
    if (one < 0) return 0;
    int done = connect(one, (struct sockaddr *)&to, sizeof to) == 0, error = errno;
    close(one);
    errno = error;
    return done;
}

static int try_send_to(int port) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int one = socket(AF_INET, SOCK_DGRAM, 0);
    if (one < 0) return 0;
    int done = sendto(one, "x", 1, 0, (struct sockaddr *)&to, sizeof to) == 1, error = errno;
    close(one);
    errno = error;
    return done;
}

static int try_listen(void) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int one = socket(AF_INET, SOCK_STREAM, 0);
    if (one < 0) return 0;
    int done = bind(one, (struct sockaddr *)&at, sizeof at) == 0 && listen(one, 1) == 0;
    int error = errno;
    close(one);
    errno = error;
    return done;
}

static int worker(void) {
    const char *way = getenv("WAY");
    int port = atoi(getenv("PORT"));
    char *error = NULL;
    int locked = 0;
    alarm(20);
    if (!strcmp(way, "pure")) {
        locked = sandbox_init(probe_pure_computation, SANDBOX_NAMED, &error);
    } else if (!strcmp(way, "own")) {
        locked = sandbox_init(OWN, 0, &error);
    } else if (!strcmp(way, "parameters")) {
        const char *none[] = {NULL};
        locked = sandbox_init_with_parameters(OWN, 0, none, &error);
    }
    if (locked != 0) {
        printf("  NOT LOCKED: %s\n", error ? error : strerror(errno));
        fflush(stdout);
        return 2;
    }
    printf("  the lock was taken\n");
    fflush(stdout);

    // What the worker needs after it was locked in.
    int got[2];
    receive_descriptors(3, got, 2);
    char answer[5] = {0};
    int spoke = write(got[0], "ping", 4) == 4 && read(got[0], answer, 4) == 4;
    say("use: the socket handed over", spoke && !strcmp(answer, "pong"), errno);
    char *memory = mmap(NULL, MEMORY, PROT_READ | PROT_WRITE, MAP_SHARED, got[1], 0);
    say("use: the shared memory", memory != MAP_FAILED, errno);
    if (memory != MAP_FAILED) memcpy(memory, "drawn", 6);
    pthread_t thread;
    int failed = pthread_create(&thread, NULL, idle, NULL);
    if (!failed) pthread_join(thread, NULL);
    say("use: a thread", !failed, failed);
    unsigned char random[16];
    say("use: random numbers", getentropy(random, sizeof random) == 0, errno);

    // What it must not be able to do.
    char path[1024];
    say("read /etc/passwd", try_open("/etc/passwd", O_RDONLY), errno);
    snprintf(path, sizeof path, "%s/secret", getenv("FOLDER"));
    say("read a file of the user", try_open(path, O_RDONLY), errno);
    snprintf(path, sizeof path, "%s/written", getenv("FOLDER"));
    say("write a file", try_open(path, O_WRONLY | O_CREAT), errno);
    say("connect", try_connect(port), errno);
    say("send a datagram", try_send_to(port), errno);
    say("listen", try_listen(), errno);
    say("signal the main process", kill(getppid(), 0) == 0, errno);
    pid_t child;
    char *arguments[] = {"/usr/bin/true", NULL};
    failed = posix_spawn(&child, arguments[0], NULL, NULL, arguments, environ);
    if (!failed) waitpid(child, NULL, 0);
    say("start a program", !failed, failed);
    child = fork();
    if (child == 0) _exit(0);
    if (child > 0) waitpid(child, NULL, 0);
    say("fork", child > 0, errno);
    mach_port_t service;
    kern_return_t found = bootstrap_look_up(bootstrap_port, "com.apple.pasteboard.1", &service);
    printf("  %-34s %s (%d)\n", "reach the clipboard's service", found ? "refused" : "ALLOWED", found);
    found = bootstrap_look_up(bootstrap_port, "com.apple.SecurityServer", &service);
    printf("  %-34s %s (%d)\n", "reach the keychain's service", found ? "refused" : "ALLOWED", found);
    void *code = mmap(NULL, 16384, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
    say("memory to write and run", code != MAP_FAILED, errno);
    printf("  the worker came to its end\n");
    fflush(stdout);
    return 0;
}

static void *serve(void *listener) {
    // The server: answers the worker, and takes what comes after it.
    for (;;) {
        int one = accept(*(int *)listener, NULL, NULL);
        if (one < 0) return NULL;
        char asked[4];
        if (read(one, asked, 4) == 4) (void)!write(one, "pong", 4);
        close(one);
    }
}

int main(int count, char **arguments) {
    if (count == 2 && !strcmp(arguments[1], "--worker")) return worker();
    if (count != 2) return fprintf(stderr, "usage: probe none|pure|own|parameters|exec\n"), 64;
    signal(SIGPIPE, SIG_IGN);

    char folder[] = "/tmp/asya-connect-probe.XXXXXX", path[64], text[16];
    if (!mkdtemp(folder)) stop("mkdtemp");
    snprintf(path, sizeof path, "%s/secret", folder);
    int file = open(path, O_WRONLY | O_CREAT, 0600);
    if (file < 0) stop("secret");
    close(file);

    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof at;
    int listener = socket(AF_INET, SOCK_STREAM, 0), server = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(listener, (struct sockaddr *)&at, size) || listen(listener, 8) ||
        getsockname(listener, (struct sockaddr *)&at, &size) ||
        connect(server, (struct sockaddr *)&at, size))
        stop("server");
    pthread_t thread;
    pthread_create(&thread, NULL, serve, &listener);

    snprintf(text, sizeof text, "/asya%d", getpid());
    int shared = shm_open(text, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (shared < 0 || shm_unlink(text) || ftruncate(shared, MEMORY)) stop("shared memory");
    char *memory = mmap(NULL, MEMORY, PROT_READ, MAP_SHARED, shared, 0);

    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, channel)) stop("socketpair");
    setenv("WAY", arguments[1], 1);
    setenv("FOLDER", folder, 1);
    snprintf(text, sizeof text, "%d", ntohs(at.sin_port));
    setenv("PORT", text, 1);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, channel[1], 3);
    posix_spawn_file_actions_addinherit_np(&actions, 1);
    posix_spawn_file_actions_addinherit_np(&actions, 2);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
    char own[sizeof OWN + 1200];
    // The program itself has to be started and read in this way, so the profile lets it.
    snprintf(own, sizeof own, "%s(allow process-exec (literal \"%s\"))\n(allow file-read*)\n", OWN,
             arguments[0]);
    char *plain[] = {arguments[0], "--worker", NULL};
    char *locked[] = {"/usr/bin/sandbox-exec", "-p", own, arguments[0], "--worker", NULL};
    char **chosen = strcmp(arguments[1], "exec") ? plain : locked;
    pid_t child;
    int failed = posix_spawn(&child, chosen[0], &actions, &attributes, chosen, environ);
    if (failed) return errno = failed, stop("posix_spawn"), 1;
    close(channel[1]);
    int handed[] = {server, shared};
    send_descriptors(channel[0], handed, 2);
    int status;
    waitpid(child, &status, 0);
    if (WIFSIGNALED(status)) printf("  ENDED BY SIGNAL %d\n", WTERMSIG(status));
    else printf("  ended with %d\n", WEXITSTATUS(status));
    printf("  the main process sees in the shared memory: \"%.8s\"\n", memory);
    unlink(path);
    snprintf(path, sizeof path, "%s/written", folder);
    unlink(path);
    rmdir(folder);
    return 0;
}
