#!/usr/bin/env python3
"""S7, this side: how much processor time Asya Connect and its sessions take, and how much memory they have.

    processor_time.py PID [SECONDS]

PID is the program's; the processes it started are counted each for itself. Linux and macOS. It only looks.
"""

import os
import subprocess
import sys
import time


def seconds(text):
    """What ps says: [[days-]hours:]minutes:seconds, on a Mac with hundredths."""
    days, _, rest = text.rpartition("-")
    total = 0.0
    for part in rest.split(":"):
        total = total * 60 + float(part)
    return total + int(days or 0) * 86400


def exact(pid, by_ps):
    """Linux's ps knows whole seconds only; /proc has hundredths."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as file:
            # The name may hold spaces and brackets.
            fields = file.read().rpartition(")")[2].split()
    except FileNotFoundError:
        return by_ps
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def look(root):
    """{pid: (time, memory in MiB, name)} of the program and everything it started."""
    said = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,rss=,time=,comm="], check=True, capture_output=True, text=True
    ).stdout
    every = {}
    for line in said.splitlines():
        pid, parent, memory, spent, name = line.split(None, 4)
        every[int(pid)] = (int(parent), int(memory) / 1024, spent, os.path.basename(name))
    found, more = {}, {root}
    while more:
        for pid in more & every.keys():
            _, memory, spent, name = every[pid]
            found[pid] = (exact(pid, seconds(spent)), memory, name)
        more = {pid for pid, (parent, *_) in every.items() if parent in more and pid not in found}
    return found


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    root, length = int(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) == 3 else 10.0
    before, began = look(root), time.monotonic()
    time.sleep(length)
    after, passed = look(root), time.monotonic() - began
    if root not in after:
        sys.exit("no such process")
    for pid, (spent, memory, name) in sorted(after.items()):
        if pid in before:
            share = 100 * (spent - before[pid][0]) / passed
            print(f"{name:32} {share:6.1f} % of one core  {memory:7.0f} MiB")


main()
