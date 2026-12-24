#!/usr/bin/env python3
"""Sentinel: find suspicious activity in Linux authentication logs."""
import argparse
import re
import sys
from collections import Counter

FAILED = re.compile(r"sshd(?:-session)?\[\d+\]: Failed password for (?:invalid user )?(.*) from (\S+) port \d+")
ACCEPTED = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted \S+ for (\S+) from (\S+) port \d+")
SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)")


def analyse(lines, threshold):
    ips, users, sudo, alerts = Counter(), Counter(), [], []
    for line in lines:
        if m := FAILED.search(line):
            users[m[1]] += 1
            ips[m[2]] += 1
        elif m := ACCEPTED.search(line):
            if ips[m[2]] >= threshold:
                alerts.append(f"{m[2]} logged in as {m[1]} after {ips[m[2]]} failures")
        elif m := SUDO.search(line):
            sudo.append(f"{m[1]}: {m[2].strip()}")
    return ips, users, sudo, alerts


def main():
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("logfile", help="log file path, or - for stdin")
    p.add_argument("-t", "--threshold", type=int, default=5)
    args = p.parse_args()

    if args.logfile == "-":
        result = analyse(sys.stdin, args.threshold)
    else:
        try:
            with open(args.logfile, errors="replace") as f:
                result = analyse(f, args.threshold)
        except OSError as e:
            sys.exit(f"sentinel: {e}")
    ips, users, sudo, alerts = result

    print(f"Failed SSH logins: {sum(ips.values())}")
    print("\nPossible brute force:")
    for ip, n in ips.most_common():
        if n >= args.threshold:
            print(f"  {ip}: {n} failures")
    print("\nMost targeted users:")
    for user, n in users.most_common(5):
        print(f"  {user}: {n}")
    print("\nSuccess after repeated failures:")
    for alert in alerts:
        print(f"  [!] {alert}")
    print(f"\nSudo commands: {len(sudo)}")
    for entry in sudo[-10:]:
        print(f"  {entry}")


if __name__ == "__main__":
    main()
