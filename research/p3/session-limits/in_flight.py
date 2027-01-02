"""S3: how many descriptors a worker can have under way, and who feels it.

Linux counts the descriptors that were sent over sockets and not taken yet for each user, and refuses more
(ETOOMANYREFS) once that count is over the sender's own limit of open files. A worker that a server has taken
over can send and never take. Run by run.sh as a user of its own, so that the desktop's count is left alone.
"""

import errno
import os
import resource
import socket

WORKER = 384
MAIN = 1024
# Never more than this is sent, whatever the system allows.
STOP = 4096


def send_until_refused(limit):
    """Sends a descriptor again and again, with this limit of open files. How many went, and what stopped it."""
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    sent, ways = 0, []
    while sent < STOP:
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        ours.setblocking(False)
        ways.append((ours, theirs))
        while sent < STOP:
            try:
                socket.send_fds(ours, [b"."], [0])
                sent += 1
            except BlockingIOError:
                # This socket is full: another one.
                break
            except OSError as error:
                return sent, errno.errorcode[error.errno], ways
    return sent, "nothing", ways


def one_goes(limit):
    """Whether a process with this limit can still send a single descriptor."""
    child = os.fork()
    if child == 0:
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
        ours, _theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            socket.send_fds(ours, [b"."], [0])
        except OSError:
            os._exit(1)
        os._exit(0)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0


def main():
    print(f"user {os.getuid()}, {os.uname().release}")
    ready, tell = os.pipe()
    hold, let_go = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(let_go)
        sent, why, _ways = send_until_refused(WORKER)
        os.write(tell, f"{sent} {why}".encode())
        os.read(hold, 1)
        os._exit(0)
    os.close(hold)
    sent, why = os.read(ready, 100).decode().split()
    print(f"a worker with {WORKER} open files: {sent} descriptors under way, then {why}")
    print(f"another worker can send one: {one_goes(WORKER)}")
    print(f"the main process with {MAIN} can send one: {one_goes(MAIN)}")
    os.close(let_go)
    os.waitpid(child, 0)
    print(f"another worker, after that one has gone: {one_goes(WORKER)}")


main()
