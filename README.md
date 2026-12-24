# Sentinel

A Linux authentication log analyser written in Python 

## Features
- Counts failed SSH password logins and flags possible brute force
- Warns when an IP logs in successfully after repeated failures
- Lists the most targeted users and recent sudo commands

## Usage

    sudo python3 sentinel.py /var/log/auth.log
    journalctl -t sshd -t sshd-session -t sudo | python3 sentinel.py -

Use `-t` to change the failure threshold (default 5).

## Limitations
Counts are over the whole input, not a time window.
