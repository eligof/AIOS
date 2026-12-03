# S5 §1 spike notes (kernel 7.3.5, 2026-12-02)

Run on branch `s5/1-spike` (worktree, not merged) by
`cargo run -q -p xtask -- vmtest spike_kernel` and `… vmtest spike_toolchain`.
Plan: `2026-12-02-sentinel-s5-1-self-protection.md`, Task 1.

Each run is a commit on the local-only branch `s5/1-spike`. Runs 2 onwards carry minimal,
marked deviations (`RUN n` comments) so that one blocking failure would not hide the
answers to the other rows. They are listed under "Spike deviations".

| Run | Commit | What changed | Outcome |
|---|---|---|---|
| 1A run 1 | `38541da` | as written | object refused by the verifier (`file_open`, row c); no other 1A row ran |
| 1A run 2 | `605006c` | c-walk = Task 10 row-c fallback (FileId hash, scalar CO-RE reads); own-inode IS probe | all rows ran; `$S=/tmp/sp` turned out to be **overlayfs** in the VM |
| 1A run 3 | `d4cd320` | run 2 with `$S` on a fresh `mount -t tmpfs` | `SPIKE summary: 1 failed` (f-buildtree) |
| 1B run 1 | `42f0876` | as written | `Ebpf::load`: `symbol with name GUARD_MARKS not found`; scenario exited 0 anyway |
| 1B run 2 | `9bb7151` | C map `const`; refused `spike_mknod` non-fatal; scenario counts its 8 lines | aya-obj relocation `debug_assert` panic |
| 1B run 3 | `8cdea2d` | `--export=GUARD_MARKS` to bpf-linker | `type of TRUST (BPF_MAP_TYPE_TASK_STORAGE) is unsupported` |
| 1B run 4 | `3233a2a` | `EbpfLoader::new().allow_unsupported_maps()` | all eight `SPIKE toolchain-…: PASS` |

Unless noted, 1A results are from run 3 and 1B results from run 4.

| # | Question | Result | Evidence | Path taken |
|---|---|---|---|---|
| a | task storage, exec mark, fork copy, exec clears | PASS | `SPIKE a-attach: PASS -- bprm_committed_creds, task_alloc, task_kill, file_open, path_mknod, bpf, bpf_map, bpf_prog, sb_umount, task_getsid attached`<br>`SPIKE a-exec-mark: PASS -- exec of the recorded FileId set the mark`<br>`SPIKE a-mark-guards: PASS -- root's signal to the marked task refused`<br>`SPIKE a-fork-copy: PASS -- forked child (no exec) carries the mark`<br>`SPIKE a-exec-clears: PASS -- exec of another image cleared the mark`<br>`SPIKE toolchain-trust-map: PASS -- the Rust BTF def loaded as a task-storage map`<br>`SPIKE toolchain-trust-pin: PASS -- pinned at /sys/fs/bpf/spt/TRUST`<br>`SPIKE toolchain-attach-spike_task_alloc: PASS -- Ok(())`<br>`SPIKE toolchain-fork-copy: PASS -- child mark Some(1)`<br>(Run 2's `a-exec-mark`/`a-mark-guards`/`a-fork-copy` FAILs were row f: the victim ran from overlayfs, so its kernel `FileId` never matched `EXE`.) | **Task 5 primary** (Rust `TaskStorage`), but aya must load the object with `EbpfLoader::new().allow_unsupported_maps()` (toolchain finding 1) |
| b | pidfd-keyed user-space mark | PASS | `SPIKE b-pidfd: PASS -- pidfd-keyed update marks the task`<br>`SPIKE toolchain-pidfd-update: PASS -- own mark reads back as Some(1)` | **Task 5 `task_storage_set`** |
| c | inode storage via hardlink, bind, mount ns, btrfs, cgroupfs, second cgroup2 mount, drop_caches | FAIL | 1A run 1: the object did not load. In `file_open`, `f->f_path.dentry` is `untrusted_ptr_dentry` and `bpf_inode_storage_get` refuses it: `R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_, rcu_ptr_` (log below).<br>1B run 4: the same walk from a trusted `struct dentry *` hook argument (`path_mknod`) verifies and works: `SPIKE toolchain-inode-storage-update: PASS -- fd-keyed insert reads back 1`, `SPIKE toolchain-walk-refuses: PASS -- Err(Os { code: 1, kind: PermissionDenied, message: "Operation not permitted" })`. It took toolchain findings 1 and 2 to get there.<br>The fallback mechanism (FileId hash, scalar reads), 1A run 3: `SPIKE c-update: PASS -- fd-keyed (O_PATH) update accepted`, `SPIKE c-file: PASS -- write to a marked file refused`, `SPIKE c-create: PASS -- create under a marked dir refused`, `SPIKE c-oldlink: PASS -- write through an old hardlink refused`, `SPIKE c-bind: PASS -- write through a bind mount refused`, `SPIKE c-mountns: PASS -- write inside unshare -m refused`, `SPIKE c-btrfs: PASS -- create on btrfs under a marked dir refused`, `SPIKE c-cgroup: PASS -- cgroup.freeze in a marked cgroup dir refused`, `SPIKE c-cgroupns: PASS -- the same file through a second cgroup2 mount in a new cgroup ns refused`, `SPIKE c-dropcaches: PASS -- write after drop_caches (the held fd keeps the inode) refused` | **Task 10 `GUARD_IDS` fallback**, with the C map declared `const` and exported to bpf-linker (toolchain finding 2); Task 11's cgroup marks ride on it |
| d | map-in-map update waits for running LSM programs | PASS | `SPIKE d-rcu: PASS -- rcu round 4: program ran 10893us; plain update 0us; map-in-map update 10948us and returned after the program ended` (all five rounds below; run 2 the same) | **Task 13 `RcuBarrier`** |
| e | hooks on OBJ_GET / GET_FD_BY_ID; bpffs s_dev | PASS | `SPIKE e-bpf-hooks: PASS -- every row as expected` (table below)<br>`SPIKE e-umount-dev: PASS -- sb_umount s_dev 68 == statx dev` | **Task 7 as written** |
| f | kernel FileId == statx FileId (tmpfs, build tree, btrfs, bind, mount ns; /usr overlay info) | FAIL | `SPIKE f-tmpfs: PASS -- kernel and statx agree (2 64 9) on tmpfs`<br>`SPIKE f-buildtree: FAIL -- kernel '2 36 641' vs statx '2 37 641' on overlayfs`<br>`SPIKE f-btrfs: PASS -- kernel and statx agree (1 256 257) on btrfs`<br>`SPIKE f-bind: PASS -- same identity through a bind mount`<br>`SPIKE f-mountns: PASS -- same identity inside unshare -m`<br>`SPIKE f-usr-overlay: INFO -- kernel '2 45 674' statx '2 46 674' on overlayfs`<br>Run 2, `$S` under the VM's `/tmp`: `SPIKE f-tmpfs: FAIL -- kernel '2 51 643' vs statx '2 52 643' on overlayfs` | **Task 5 row-f fallback**: overlayfs cannot host `sentineld`; VM scenarios run it from a freshly mounted tmpfs, **not** `/tmp` (see "Contradictions") |
| g | OOM SIGKILL bypasses task_kill; ns_last_pid reuse | PASS | `SPIKE g-oom-kill: PASS -- OOM SIGKILL reached a marked task`<br>`SPIKE g-pid-reuse: PASS -- ns_last_pid gave pid 221 to a new process`<br>(Run 2's `g-oom-kill: FAIL -- exit status 143` was row f: the victim was unmarked, so `a-mark-guards`' SIGTERM killed it first.) | **Task 5 scenario as written** |

## rcu rounds

1A run 3:

```
rcu round 0: program ran 10566us; plain update 0us; map-in-map update 10634us and returned after the program ended
rcu round 1: program ran 10696us; plain update 0us; map-in-map update 10738us and returned after the program ended
rcu round 2: program ran 10633us; plain update 1us; map-in-map update 10705us and returned after the program ended
rcu round 3: program ran 10862us; plain update 0us; map-in-map update 10906us and returned after the program ended
rcu round 4: program ran 10893us; plain update 0us; map-in-map update 10948us and returned after the program ended
```

1A run 2 (same kernel, overlayfs `/tmp`): rounds 0–4 ran 10969/11679/11160/12077/11462 µs and
every map-in-map update returned after the program ended.

## bpf-hooks table

1A run 3 (run 2 identical):

```
BPF_OBJ_GET map    rc=0 cmd7:seen bpf_map:1 bpf_prog:0 -> as expected
BPF_OBJ_GET prog   rc=0 cmd7:seen bpf_map:0 bpf_prog:1 -> as expected
BPF_OBJ_GET link   rc=0 cmd7:seen bpf_map:0 bpf_prog:0 -> as expected
MAP_GET_FD_BY_ID   rc=0 cmd14:seen bpf_map:1 bpf_prog:0 -> as expected
PROG_GET_FD_BY_ID  rc=0 cmd13:seen bpf_map:0 bpf_prog:1 -> as expected
LINK_GET_FD_BY_ID  rc=0 cmd30:seen bpf_map:0 bpf_prog:0 -> as expected
```

`security_bpf` sees every command, including `BPF_LINK_GET_FD_BY_ID` (30). `bpf_map`/`bpf_prog`
fire for map and prog fds, from `OBJ_GET` and from `*_GET_FD_BY_ID` alike. No hook fires for
link fds.

## Row c: the verifier log (1A run 1, first 40 lines)

```
libbpf: prog 'file_open': -- BEGIN PROG LOAD LOG --
0: R1=ctx() R10=fp0
; int BPF_PROG(file_open, struct file *f, int ret) @ spike.bpf.c:137
0: (79) r0 = *(u64 *)(r1 +8)          ; R0=scalar(smin=smin32=-4095,smax=smax32=0) R1=ctx()
; if (ret) @ spike.bpf.c:139
1: (56) if w0 != 0x0 goto pc+45       ; R0=0
2: (79) r1 = *(u64 *)(r1 +0)
func 'bpf_lsm_file_open' arg0 has btf_id 98156 type STRUCT 'file'
3: R1=trusted_ptr_file()
3: (b4) w0 = 0                        ; R0=0
; if (!(f->f_mode & 0x2)) /* FMODE_WRITE */ @ spike.bpf.c:141
4: (61) r2 = *(u32 *)(r1 +4)          ; R1=trusted_ptr_file() R2=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))
5: (54) w2 &= 2                       ; R2=scalar(smin=smin32=0,smax=umax=smax32=umax32=2,var_off=(0x0; 0x2))
6: (16) if w2 == 0x0 goto pc+40       ; R2=2
; if (walk(f->f_path.dentry) & 1) { @ spike.bpf.c:143
7: (79) r7 = *(u64 *)(r1 +72)         ; R7=untrusted_ptr_dentry()
; for (int i = 0; i < 8; i++) { @ spike.bpf.c:115
8: (15) if r7 == 0x0 goto pc+38       ; R7=untrusted_ptr_dentry()
9: (b4) w6 = 0                        ; R6=0
10: (b7) r1 = 48                      ; R1=48
11: (b4) w8 = 0                       ; R8=0
12: (05) goto pc+4
17: (bf) r2 = r7                      ; R2=untrusted_ptr_dentry() R7=untrusted_ptr_dentry()
18: (0f) r2 += r1                     ; R1=48 R2=untrusted_ptr_dentry(imm=48)
; inode = d->d_inode; @ spike.bpf.c:122
19: (79) r2 = *(u64 *)(r2 +0)         ; R2=untrusted_ptr_inode()
; if (inode) { @ spike.bpf.c:123
20: (15) if r2 == 0x0 goto pc+10      ; R2=untrusted_ptr_inode()
; m = bpf_inode_storage_get(&IS, inode, 0, 0); @ spike.bpf.c:124
21: (18) r1 = 0xffff8f4ec25a7400      ; R1=map_ptr(map=IS,ks=4,vs=4)
23: (b7) r3 = 0                       ; R3=0
24: (b7) r4 = 0                       ; R4=0
25: (85) call bpf_inode_storage_get#145
R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_, rcu_ptr_

Verification failed: Call Type Safety: Invalid call argument

Reason:
  The second argument (R2) to bpf_inode_storage_get does not satisfy the verifier contract: it has
  type untrusted_ptr_, but this argument accepts ptr_, trusted_ptr_, rcu_ptr_.
```

The vmlinux BTF of 7.3 explains it. Its only `__safe_trusted*` entries on this path are
`file__safe_trusted { f_inode }`, `dentry__safe_trusted_or_null { d_inode }` and
`linux_binprm__safe_trusted { file }`. No kfunc returns a parent dentry (`bpftool btf dump`:
no `bpf_*dget*`/`d_parent` kfunc). So `shim_file_marks(file)` from Task 10 Step 4 cannot
verify in `file_open`. The walk from a dentry argument does verify (1B `walk-refuses` PASS).
`shim_path_marks(path)` (`path->dentry`) was not tested.

Observation, not a decision: `bpf_inode_storage_get` on the trusted `file->f_inode` works in
`file_open`. It found the O_PATH-set mark on every write-open of the marked file, including
the one through the old hardlink:
`SPIKE c-is-own-inode: INFO -- run 2: write-opens that found the IS mark on the trusted f->f_inode: 5`
(the label says run 2, but this line is from run 3). A hybrid is therefore possible:
the typed walk in hooks that take a dentry, and the file's own mark in `file_open`, which
would not see ancestor marks. The plan's rule makes row c a FAIL and Task 10 takes the
fallback.

## Row f: overlayfs

In the VM, `/tmp`, the shared repository and `/usr` are overlayfs. For a regular file there,
the kernel's `inode->i_sb->s_dev` (the overlay superblock) and `statx`'s `stx_dev` differ by
one minor (51 vs 52, 36 vs 37, 45 vs 46); the inode numbers agree. This fits overlayfs
reporting a per-layer pseudo `st_dev` for non-directories when its layers are on different
filesystems. Directories agreed: in run 2 (overlayfs), `c-file` was refused through the
marked parent directory's `FileId`, while `c-oldlink` (own inode only) was not:
`SPIKE c-oldlink: FAIL -- write through an old hardlink not refused (rc=0: )`. The same
mismatch made run 2's `a-exec-mark` fail (`SPIKE a-exec-mark: FAIL -- mark=none`): `set-exe`
recorded the `statx` identity, and the exec computed the overlay one.

## Toolchain findings that bind later tasks

1. **aya 0.16 refuses a task-storage map at load** unless the loader opts in:
   `Error: map error: type of TRUST (BPF_MAP_TYPE_TASK_STORAGE) is unsupported; see
   EbpfLoader::allow_unsupported_maps`. With `aya::EbpfLoader::new().allow_unsupported_maps().load(data)`,
   `TRUST` arrives as `Map::Unsupported`, pins, and takes pidfd-keyed `bpf()` updates (1B run
   4). Task 5 must load this way wherever the object is loaded: `sentineld/src/loader.rs:203`
   (`aya::Ebpf::load(data)` today) and every `aya::Ebpf::load` of the object in
   `ebpf-loadtest` (selftest, maps, heartbeat/quarantine selftests, `load`).
2. **A map defined in `core.c` does not survive bpf-linker 0.9.13 next to Rust BTF maps.**
   This needs two fixes, and both are required:
   - Without `const`, the C global lands in a second, writable ELF section also named
     `.maps` (`[53] .maps A` for the Rust `TRUST`, `[54] .maps WA` for `GUARD_MARKS`). aya
     matches `DATASEC '.maps'` against one section and fails:
     `Error: error parsing BPF object: symbol with name GUARD_MARKS not found in the symbols table`.
     Declaring the map `const` (and casting `(void *)&MAP` at helper calls) puts it in the
     same read-only section.
   - bpf-linker internalizes the C symbol (`LOCAL`), so its loads are relocated against the
     `.maps` section symbol (`R_BPF_64_64 … .maps`). aya then resolves the map by section and
     finds `TRUST`: `panicked at …/aya-obj-0.6.0/src/relocation.rs:450:13: assertion left == right failed
     left: Some(83) right: None`. With debug assertions off, that code path would patch in the
     map it found by section, which is the wrong map. `cargo:rustc-link-arg=--export=GUARD_MARKS`
     in `sentinel-ebpf/build.rs` keeps the symbol `GLOBAL`, and the relocations name it.

   This applies to Task 10's `GUARD_IDS` (the fallback taken), to `GUARD_MARKS` if Task 10's
   primary path is ever revisited, and to Task 5's row-a C fallback `TRUST`.
3. The plan's `spike_toolchain.sh` passes vacuously when `ebpf-loadtest` dies before printing.
   Its last line, `! grep -q ": FAIL"`, finds no FAIL, and 1B run 1 exited 0. Run 2 onwards
   also require all eight `SPIKE toolchain-` lines in that final command.
4. bpf-linker accepts the hand-written Rust `TaskStorage<T>` BTF definition of Task 5 Step 4
   unchanged. The build was clean apart from the pre-existing `unable to open LLVM shared lib
   … file too short` linker warning, which `sentineld` prints too.

## Contradictions with the plan

- Task 5 "If spike row f failed" copies the binary with
  `cp ./target/debug/sentineld /tmp/sentineld-vm`, but the VM's `/tmp` is overlayfs, so it
  is one of the filesystems that disagree (run 2 `f-tmpfs` FAIL). The copy must go onto a
  freshly mounted tmpfs (`mount -t tmpfs tmpfs <dir>`, as 1A run 3 did) or a btrfs loop
  subvolume. Also, the plan's assumption in its own Step 5 that `/tmp/sp` is tmpfs does not
  hold.
- The "aya, aya-ebpf and libc facts" say aya 0.16 maps a task-storage map to
  `Map::Unsupported` on load. That happens only with `allow_unsupported_maps()`; the default
  `Ebpf::load` fails (finding 1).
- Task 10's C block, and its row-c fallback, define maps in `core.c` that aya cannot load
  as written (finding 2).
- Task 11 says "Spike row c confirmed inode-storage marks on cgroupfs hold across a second
  cgroup2 mount". What row c confirmed is the `FileId`-keyed fallback marks (`c-cgroup`,
  `c-cgroupns` PASS), not inode storage. Task 11's `GM_CG_*` marks follow Task 10's
  `GUARD_IDS` path.

## Spike deviations (throwaway code only)

- 1A, from run 2: `walk()` reads `d_inode`/`d_parent`/`f_path.dentry` with `BPF_CORE_READ`
  and looks up a `GIDS` hash keyed by `struct file_id` (Task 10's row-c fallback).
  `mark-hold` inserts the user-space `FileId` into `GIDS` and still does the fd-keyed `IS`
  update (`c-update`). `file_open` counts `IS` marks on `f->f_inode` in `HITS[49]` without
  refusing.
- 1A run 3: `mount -t tmpfs -o size=768m tmpfs /tmp/sp` before anything is built there.
- 1B: the changes listed in the run table. A failed `spike_mknod` attach is reported, not
  fatal (it attached in run 4).

## Decisions

- Row c failed (the 7.3 verifier refuses the typed walk from `file->f_path.dentry`, so
  `file_open` cannot use `shim_file_marks`). Task 10 takes its "If spike row c failed"
  `GUARD_IDS` fallback, with the map `const` and `--export=GUARD_IDS` (finding 2), and
  Task 11's cgroup marks go through the same map.
- Row f failed for overlayfs (the VM's shared tree, `/tmp` and `/usr`). Task 5 takes its
  "If spike row f failed" path: the restart check names overlayfs as unable to host
  `sentineld`, and VM scenarios run a copy of `sentineld` from a freshly mounted tmpfs, not
  from `/tmp`.
- Rows a, b, d, e and g passed. Task 5 (with `EbpfLoader::allow_unsupported_maps()`), Task 7,
  Task 8 (its loader mark uses the same exec-time `FileId` as row a/f, so the overlayfs
  limit applies to listed loaders too) and Task 13 follow their primary paths.
