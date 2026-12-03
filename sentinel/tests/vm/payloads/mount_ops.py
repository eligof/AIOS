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
"""
import ctypes
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
AT_FDCWD = ctypes.c_long(-100)
MS_BIND, MS_MOVE, MS_REC = 1 << 12, 1 << 13, 1 << 14
MS_PRIVATE, MS_SHARED = 1 << 18, 1 << 20
SYS_OPEN_TREE, SYS_MOVE_MOUNT, SYS_MOUNT_SETATTR = 428, 429, 442
O_CLOEXEC, MOVE_MOUNT_F_EMPTY_PATH = 0o2000000, 4


def done(rc):
    if rc == 0:
        print("ok")
        sys.exit(0)
    print("errno=%d" % ctypes.get_errno())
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
print("unknown operation", op, file=sys.stderr)
sys.exit(2)
