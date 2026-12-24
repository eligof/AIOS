# Sentinel alert grouping — say it once, keep the log

Date: 2026-12-23
Status: approved by the user on 2026-12-23.
Builds on `2026-11-12-sentinel-core-design.md` (§9 alerts, §10 interfaces) and
`2026-12-23-sentinel-explain-design.md`, whose follow-up 2 it answers for one program that raises
the same alert again. Different alerts of one incident stay apart.

## 1. Goal

One everyday action can raise the same alert many times. A hostile program can do it on purpose.
Measured on 2026-12-23 in a VM, with the real programs and the default rules:

| What was done | Alerts it raised | Within |
|---|---|---|
| a Brave tab crashed and its reporter read it | 12 `ptrace-other`, high | 0.02 s |
| root ran `bpftool feature probe` | 74 `self-guard`, critical; 3 `bpf-probe-refused`, low | 0.08 s |
| a user ran `ss` | 3 `module-autoload-user`, medium | 0.02 s |
| Steam's real launcher programs ran with the overlay's library | 6 `ld-preload`, medium | 0.1 s |
| `wine` started for the first time with a preloaded library | 18 `ld-preload`, medium | 8.4 s |
| a loop ran one program from `/tmp` 31 times | 31 `exec-tmp`, medium | 0.04 s |
| the same loop, for 20 s (21,881 runs) | 16,444 `exec-tmp`, 28 MB of log | 29 s |

Two things go wrong:

- **Reading.** 74 critical alerts put 148 lines on every terminal. The one alert that matters is
  lost among them.
- **The log.** It holds 320 MiB. The loop fills that in about six minutes, and any user can run it.
  The alerts that show how an attacker got in are then gone.

**Success criteria**

- Each of the first six actions is one line per alert in `sentinel alerts`, and at most two lines on
  a terminal.
- Two alerts that differ in anything a reader would act on stay two (§3.2).
- The loop of the last row stores about a hundred records in ten minutes, not hundreds of
  thousands.
- The number shown is never higher than what happened, and the page says when it is a minimum.

### 1.1 What was rejected

- **Exceptions in the rules** for Brave, `bpftool`, Steam. Each one is a gap an attacker can use.
- **Grouping only where alerts are read.** Terminals and the log would still be flooded.
- **One record per group, updated or closed at the end.** The log is append-only and each record is
  sealed onto the one before. A closing record needs a timer, and a crash loses it.

## 2. Scope

The daemon marks repeats and stores fewer of a flood; `sentinel alerts`, `watch` and `explain` show a
group as one thing. Out of scope: joining different alerts into an incident; changes to rules,
actions or severities; the Cockpit.

Actions do not change. Sentinel refuses, freezes and kills as before, whether or not the alert is a
repeat.

## 3. Repeats

### 3.1 On the record

A repeat is an alert like one raised a moment ago. Its record has two more fields:

- `repeat_of`: the id of the first alert of the group;
- `repeat`: its number in the group, 2 for the second.

The first alert has neither. Both are optional and hashed like every field (explain design §3.8), so
older records keep their hashes and an older daemon still verifies newer ones. Nothing is written
later, so nothing is lost in a crash: the highest `repeat` stored says how many there were.

### 3.2 What makes a repeat

The whole record must be the same but for a short list. What is not on the list is compared,
including any field added later.

| May differ | Because |
|---|---|
| `id`, `ts`, the hashes, `context` and what it leaves out | they belong to the single alert |
| every `pid` and `started_ns` | the same program run again |
| `mode`, `target_pid` of a ptrace, if the target's program is known | asking twice, or another process of the same program |
| `cmd`, `prog_type`, `id` of a bpf call | what the caller tried first, second, third |
| `name` of a module | one program asking for what it needs |
| `env_bytes` of a program start | the size of the environment, nothing else |
| `dropped`, `total` and the message of `sensor-overflow` | how much was lost this time |

So the rule, severity, action, outcome and message are the same, and the program, its command line,
its user, its unit, and every program above it with its command line, user and unit.

**A preloaded library.** `ld-preload` is about the library, not about the program it is loaded into,
and one game start loads it into six. For this rule the program (`exe`, `system`, `argv`, and
`argv`, `by`, `by_system`, `exe_id`, `outside_usr` of the event) may differ too, and more programs may
stand between it and where the first came from: the chain above the first must be the end of the
chain above this one, and not be empty. The list of libraries must be the same, and it must be
certain which files they are. It is not when the environment could not be read whole, nor for a
relative name, one with `$ORIGIN` in it, or `/dev/fd/7`. Such an alert goes by its program, like any
other.

**Time.** A repeat comes at most 60 s after the one before and at most 10 minutes after the first.
Then the next one is a first again, so something that goes on is told again. The longest pause
inside a measured group was 23 s. The clock is the kernel's: root could hold back the wall clock,
and with it the end of a group.

### 3.3 What is never a repeat

- An alert about a process that Sentinel acted on (`frozen`, `killed`, `failed`, `released`), or should
  have and did not (`braked` by the storm brake, `suppressed` for a protected program, `would-freeze`
  and `would-kill` for a rule on trial). The first wait for the user's decision, the others run on: a
  hundred dead shells must not hide a live one.
- An alert that does not say which program it is about. Nobody can say then that it is the same one.
- An alert that is about no process, `sensor-overflow` aside: a configuration change, a tampered
  bpffs, a DNS tunnel. None of them was seen to repeat, and most must be read one by one.

What was only reported or refused can repeat, and what a rule on trial would have refused.

### 3.4 In the daemon

`Daemon::raise`, and `raise_about` for an alert about an event, are the ways every alert goes, and
there the mark is made. The daemon keeps one entry per group: a SHA-256 over the canonical form of
everything compared, the first alert's id, two times, the count and what the group has shown. A
digest instead of a copy bounds an entry whatever a program puts into its arguments. The digest of
the chain is built from the outermost program inwards, so comparing every end of it for `ld-preload`
costs one pass.

Whenever the daemon cannot be sure, the next alert is a first again, and told:

- At most 1024 groups are followed. When there is no room, groups that are over go first, then the
  one that repeated longest ago.
- A first alert that the store refused is forgotten: the terminals named it, but no log has it.
- The entries are lost when the daemon stops.

## 4. Floods

The first 100 alerts of a group are all stored. After that, a repeat is stored only if

- its number is 200, 400, 800 and so on, or
- it shows something the group has not shown yet: a program or a command line (`ld-preload`), a
  module, or another process that was attached to. A group that has shown 200 of them is over, and the next one begins
  another. What is new is therefore always stored: 200 made-up module names must not hide the one
  that an attack needs.

The others are only counted. 100 is above the largest everyday burst measured (74). The alert's
context is not built for one that is not stored, so a flood also costs the daemon less.

From number 100 on the highest number stored is a minimum, and is shown as one. The real number is
less than twice as high.

A group therefore stores at most about 320 records in its ten minutes, usually under 115.

**When records are lost.** A big flood gives the kernel more to report than there is room for. A
program whose start was lost is unknown to the daemon, and an alert about it used to name nobody, so
it could not be a repeat of anything: twelve loops at once (about 100,000 starts in 15 s) left 7,922
such alerts and 5.3 MB. The event itself still says the process's number and its user and, for a
start, the path. The alert has those now, and the same flood leaves 0.6 MB.

## 5. Where alerts are told

| | First | Stored repeat | Not stored |
|---|---|---|---|
| log | yes | yes, marked | no |
| terminals (`high`, `critical`) | yes | no | no |
| journal | yes | yes, with its number and `AIOS_SENTINEL_REPEAT_OF` | no |
| `WatchAlerts` | yes | yes, marked | no |

## 6. Reading them

### 6.1 varlink

`ListAlerts` takes two more optional parameters. Without them it answers as before.

- `grouped: true`: each group once, by its first alert, without its `ancestors` and `context`.
  `limit` counts groups. The reply has `times` beside `alerts`: how often, by the id of each alert
  that came more than once. If the first alert is not in the store any more, or `since` leaves it
  out, the earliest repeat that is there stands for the group.
- `of: ID`: the first alert ID and its repeats, oldest first.

A list also holds no more than 8 MiB of records, the newest that fit. A user can make one record of
more than one MiB, with a deep chain of programs whose paths are long and full of control
characters, and a client refuses a reply of more than 16 MiB: `sentinel explain` would then have
failed on the very alert a terminal named. When older matches found no room, by number or by size,
the reply says `cut: true`: nobody should be able to push an alert out of the list unnoticed.

### 6.2 `sentinel alerts` and `sentinel watch`

```
01KD…  16:42:51  self-guard          critical  denied         ×74  pid 4242 bpftool
01KD…  16:43:07  exec-tmp            medium    would-deny   ×800+  pid 5151 "/tmp/x"
01KD…  16:44:10  reverse-shell       high      frozen              pid 6060 bash
```

- The number stands before the program, whose name anyone chooses. `+` marks a minimum.
- Programs are named as on the page (explain design §4.3): the system's by name, others by their path
  in quotes, cut when it is long. Broken at the terminal's edge, a path with many spaces in it could
  otherwise pass for a line of its own, number included.
- `--all` lists each time an alert came, as far as stored, on a line of its own. `--of ID` lists the
  alert ID, first or repeat, with all of its group. `--json` prints the records, as before.
- When older alerts found no room, a line on stderr says so.
- `watch` prints a repeat only if it has printed nothing of its group.

### 6.3 `sentinel explain`

An id of the group, the first's or a repeat's, gives the page of the group. Without an id it is the
newest group: the one whose first alert is the latest, which is the last a terminal was told of.

```
self-guard · critical · blocked · 74 times
…
  alert         bpftool tried to load a kernel program that can watch or blind
                the system: refused
  again         73 more times within 0.1 s
```

The page is that of the first alert, with these changes:

- The first line says how many times.
- `again` says how many more, within what time, and what they showed that the first did not: other
  programs, other modules, other processes of the target. Up to six, then how many more. For lost
  records it says how many were lost by then. Alerts that were not stored, or that the page did not
  get, are mentioned.
- `Right now` looks at each process of the group, by the last alert about it: a process can run one
  program after the other. It names those that still run, says how many another alert had frozen, and
  leads to that alert. When it does not know every alert, it says that others may still run.
- The last line names `sentinel alerts --of ID`.

A `kill` command has only numbers, each of a process checked as the explain design demands (§4.4,
§4.5): still the same one, not a system program running as root, not the session's manager. A line
holds as many as the terminal shows without breaking it, as half a number is another process. After
five lines the page says how many it named. The command to look at the page again follows.

## 7. Limits

- What changes something compared each time, its own name for instance, still fills the log with
  first alerts. So does a loop of what Sentinel should have frozen, once the storm brake is on.
  Follow-up 1.
- What starts from `/tmp` or `/dev/shm` is judged before it runs. The kernel then reports its path and
  file system, but not which file it is nor its arguments. A program that is replaced between two
  runs, or run with other arguments from the same command line, is therefore the same one here, and
  one started as `./x` that has ended by then is only known as that. A preloaded library, too, is
  known by its path. Up to number 100 each run is stored.
- The context of a repeat can hold something the first one's did not. The page shows the first's;
  `sentinel show` has each one's.
- A group that ends below 100 is counted exactly. Above, the page gives the minimum.

## 8. Testing

| Layer | What |
|---|---|
| Unit, `sentineld` | every single value of a full record changed in turn: only those of §3.2 leave it a repeat; a field nobody has listed; the library rule, with a chain that ends the same and one that doesn't, and with libraries that may be another file; the outcomes and alerts of §3.3; both time limits; which numbers a flood stores; that nothing new amid a flood is dropped; a full table; a store that refuses; two groups at once; one terminal message for a group; the chain verifies |
| Unit, varlink | groups, counts, `limit`, `since`, `of`, a first that is gone; without the parameters nothing changes |
| Unit, `sentinel` | the lines; the page for a guard, a module, a library, a ptrace, a flood; which processes are named and killed, at any width; hostile program names in a repeat and in the list |
| VM `repeats` | real programs against the real daemon: `bpftool`, a loop in `/tmp`, a preloaded library; one message on a real terminal; the printed `kill` ends both processes; a 20 s flood by a user stores a bounded log while another program's alert is stored and told, and older alerts are still there; twelve such loops at once |
| E2E | on an installed system a program run three times is one line and one page |

`swap_atomic` proves that every single denial is stored under the right rule. It keeps doing so with
attempts that differ: more names and more addresses than repeats.

## 9. Follow-ups

1. Done, another way: `2026-12-24-sentinel-log-room-design.md`. Room for `high` and `critical` alerts
   would not have helped, as any user's program can raise critical ones.
2. Different alerts of one process family shown as one incident (explain design §8).
