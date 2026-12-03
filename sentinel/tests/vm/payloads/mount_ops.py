"""mount_ops: one mount call per run, for the bpffs guard scenarios -- util-linux
picks between the old and the new mount API, these do not. Prints "ok", or
"errno=N" and exits 1.

    mount_ops.py move-old SRC DST         mount(SRC, DST, MS_MOVE)
    mount_ops.py move-new SRC DST         open_tree(SRC) + move_mount(-> DST)
    mount_ops.py rbind-old SRC DST        mount(SRC, DST, MS_BIND | MS_REC)
    mount_ops.py tmpfs-old PATH           mount("none", PATH, "tmpfs", 0)
    mount_ops.py private-old PATH         mount(PATH, MS_PRIVATE)
    mount_ops.py private-setattr PATH     mount_setattr(PATH, propagation = MS_PRIVATE)
    mount_ops.py shared-setattr PATH      mount_setattr(PATH, propagation = MS_SHARED)
    mount_ops.py fs-old TYPE OPTS PATH    mount("none", PATH, TYPE, 0, OPTS)
    mount_ops.py fs-new TYPE FLAG PATH    fsopen(TYPE) + fsconfig(FLAG, "-" for none) +
                                          FSCONFIG_CMD_CREATE + fsmount + move_mount(-> PATH)
"""
import ctypes
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
AT_FDCWD = ctypes.c_long(-100)
MS_BIND, MS_MOVE, MS_REC = 1 << 12, 1 << 13, 1 << 14
MS_PRIVATE, MS_SHARED = 1 << 18, 1 << 20
SYS_OPEN_TREE, SYS_MOVE_MOUNT, SYS_MOUNT_SETATTR = 428, 429, 442
SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 430, 431, 432
FSCONFIG_SET_FLAG, FSCONFIG_CMD_CREATE, FSOPEN_CLOEXEC, FSMOUNT_CLOEXEC = 0, 6, 1, 1
O_CLOEXEC, MOVE_MOUNT_F_EMPTY_PATH = 0o2000000, 4


def done(rc, step=None):
    if rc == 0:
        print("ok")
        sys.exit(0)
    print("errno=%d" % ctypes.get_errno() + (" (%s)" % step if step else ""))
    sys.exit(1)


def mount(src, dst, flags):
    return libc.mount(src, dst, None, ctypes.c_ulong(flags), None)


def setattr(path, propagation):
    attr = ctypes.create_string_buffer(struct.pack("QQQQ", 0, 0, propagation, 0))
    return libc.syscall(ctypes.c_long(SYS_MOUNT_SETATTR), AT_FDCWD, path,
                        ctypes.c_ulong(0), attr, ctypes.c_ulong(32))


op, a = sys.argv[1], [x.encode() for x in sys.argv[2:]]
if op == "move-old":
    done(mount(a[0], a[1], MS_MOVE))
elif op == "move-new":
    fd = libc.syscall(ctypes.c_long(SYS_OPEN_TREE), AT_FDCWD, a[0], ctypes.c_ulong(O_CLOEXEC))
    if fd < 0:
        done(fd)
    done(libc.syscall(ctypes.c_long(SYS_MOVE_MOUNT), ctypes.c_long(fd), b"", AT_FDCWD, a[1],
                      ctypes.c_ulong(MOVE_MOUNT_F_EMPTY_PATH)))
elif op == "rbind-old":
    done(mount(a[0], a[1], MS_BIND | MS_REC))
elif op == "tmpfs-old":
    done(libc.mount(b"none", a[0], b"tmpfs", ctypes.c_ulong(0), None))
elif op == "private-old":
    done(mount(None, a[0], MS_PRIVATE))
elif op == "private-setattr":
    done(setattr(a[0], MS_PRIVATE))
elif op == "shared-setattr":
    done(setattr(a[0], MS_SHARED))
elif op == "fs-old":
    done(libc.mount(b"none", a[2], a[0], ctypes.c_ulong(0), a[1]))
elif op == "fs-new":
    # Only the superblock's creation (FSCONFIG_CMD_CREATE) reports a bare
    # errno; a failure before it or after it names its step.
    fd = libc.syscall(ctypes.c_long(SYS_FSOPEN), a[0], ctypes.c_ulong(FSOPEN_CLOEXEC))
    if fd < 0:
        done(fd, "fsopen")
    if a[1] != b"-":
        rc = libc.syscall(ctypes.c_long(SYS_FSCONFIG), ctypes.c_long(fd),
                          ctypes.c_ulong(FSCONFIG_SET_FLAG), a[1], None, ctypes.c_long(0))
        if rc < 0:
            done(rc, "fsconfig set")
    rc = libc.syscall(ctypes.c_long(SYS_FSCONFIG), ctypes.c_long(fd),
                      ctypes.c_ulong(FSCONFIG_CMD_CREATE), None, None, ctypes.c_long(0))
    if rc < 0:
        done(rc)
    mfd = libc.syscall(ctypes.c_long(SYS_FSMOUNT), ctypes.c_long(fd), ctypes.c_ulong(FSMOUNT_CLOEXEC),
                       ctypes.c_ulong(0))
    if mfd < 0:
        done(mfd, "fsmount")
    done(libc.syscall(ctypes.c_long(SYS_MOVE_MOUNT), ctypes.c_long(mfd), b"", AT_FDCWD, a[2],
                      ctypes.c_ulong(MOVE_MOUNT_F_EMPTY_PATH)), "move_mount")
print("unknown operation", op, file=sys.stderr)
sys.exit(2)
