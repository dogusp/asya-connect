// within <seconds> <program> <arguments...>: runs it and kills it, with what it started, when the time is over.
// macOS has no `timeout`. Ends as the program did, or with 124.
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int count, char **arguments) {
    if (count < 3) return 64;
    pid_t child = fork();
    if (child < 0) return 71;
    if (!child) {
        setpgid(0, 0);
        execvp(arguments[2], arguments + 2);
        _exit(127);
    }
    setpgid(child, child);
    for (long left = atol(arguments[1]) * 20; left > 0; left--) {
        int status;
        if (waitpid(child, &status, WNOHANG) == child)
            return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        usleep(50000);
    }
    kill(-child, SIGKILL);
    waitpid(child, NULL, 0);
    return 124;
}
