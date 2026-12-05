#!/usr/bin/bash
# as_pid.sh TOKEN COMMAND [ARG...]: announce this pid the way the gauntlet's helpers do
# (gauntlet/src/gauntlet.h), then become COMMAND, so the alert it raises matches the row by
# pid (S5 §4.2): kill, umount, ln, chattr, modprobe.
printf 'GAUNTLET pid=%s token=%s\n' "$$" "$1"
shift
exec "$@"
