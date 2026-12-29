import re, sys
from collections import Counter
line = re.compile(r"^\s*(.+)-(\d+)\s+(?:\(.*?\)\s+)?\[\d+\]\s+\S+\s+([\d.]+): (\w+): (.*)$")
ev = []
lost = 0
for l in open(sys.argv[1], errors="replace"):
    if "LOST" in l: lost += 1
    m = line.match(l)
    if m: ev.append((float(m[3]), m[4], m[5]))
ev.sort(key=lambda e: e[0])
born, name, parent, dead, moved = {}, {}, {}, {}, {}
freeze, thaw, settled = [], [], []
forks = []
for t, what, a in ev:
    if what == "sched_process_fork":
        p, c = int(re.search(r" pid=(\d+)", " " + a)[1]), int(re.search(r"child_pid=(\d+)", a)[1])
        born[c], parent[c], name[c] = t, p, re.search(r"child_comm=(\S+)", a)[1]
        forks.append((t, p, c)); dead.pop(c, None); moved.pop(c, None)
    elif what == "sched_process_exit":
        dead[int(re.search(r" pid=(\d+)", a)[1])] = t
    elif what == "cgroup_attach_task" and "aios-sentinel" in a:
        moved.setdefault(int(re.search(r" pid=(\d+)", a)[1]), t)
    elif "path=/user.slice/user-65534.slice " in a + " ":
        if what == "cgroup_freeze": freeze.append(t)
        elif what == "cgroup_unfreeze": thaw.append(t)
        elif what == "cgroup_notify_frozen": settled.append((t, a[-1]))
if not freeze:
    print("  no freeze in the trace", len(ev), "events"); sys.exit()
tree = {p for p, n in name.items() if n in ("crowd", "chain")} | {parent[c] for c, n in name.items() if n == "crowd"}
grp = [(c, name[c]) for c in tree if c in name]
print(f"  trace: {len(ev)} events, {lost} gaps; holds: {len(freeze)}")
for i, f in enumerate(freeze[:4]):
    th = next((t for t in thaw if t > f), None)
    st = next((t for t, v in settled if t > f and v == "1" and (th is None or t < th)), None)
    if th is None: print(f"  hold {i+1}: never thawed in the trace"); continue
    ms = lambda t: f"{(t-f)*1000:+.1f}ms"
    inside = [t for t, p, c in forks if st and st < t < th and p in tree]
    settling = [t for t, p, c in forks if f < t < (st or th) and p in tree]
    alive = [(c, n) for c, n in grp if born[c] < th and dead.get(c, 1e18) > th]
    out = [(c, n) for c, n in alive if moved.get(c, 1e18) > th]
    print(f"  hold {i+1}: frozen for good {ms(st) if st else 'NEVER'}, thawed {ms(th)}; moved in it {sum(f < t < th for t in moved.values())}")
    print(f"    forks of the tree: {len(settling)} while settling, {len(inside)} while frozen")
    print(f"    alive at the thaw {len(alive)}, ESCAPED {len(out)}: {dict(Counter(n for _, n in out))}; forked before the freeze {sum(born[c] < f for c, _ in out)}, during {sum(born[c] >= f for c, _ in out)}")
    if out:
        rel = sorted((born[c]-f)*1000 for c, _ in out)
        print(f"    their forks, relative to the freeze: first {rel[0]:+.1f}ms, last {rel[-1]:+.1f}ms")
    for c, n in sorted(out, key=lambda x: born[x[0]])[-3:]:
        kids = sum(1 for t, p, _ in forks if p == c and t > th)
        print(f"    newest escaped: pid {c} {n} by {parent[c]}, forked {ms(born[c])}, forks after the thaw {kids}, moved later {ms(moved[c]) if c in moved else 'never'}")
