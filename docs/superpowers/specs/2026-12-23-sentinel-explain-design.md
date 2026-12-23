# Sentinel `explain` — alerts a person can act on

Date: 2026-12-23
Status: approved by the user on 2026-12-23 after a four-voice council (§1.2).
Parent: `2026-11-03-aios-vision.md` (sub-project 4, first piece). Builds on
`2026-11-12-sentinel-core-design.md` (§7 context, §9 alerts, §10.2 CLI) and replaces its
"2d AI triage: local-model incident summaries" (§1).

## 1. Goal

When Sentinel raises an alert, the user can answer four questions from one command, without
knowing Sentinel's internals:

1. What happened, in what order?
2. What does it mean?
3. Is it still going on?
4. What do I check, and what do I run?

Today an alert is one line on the terminal, and `sentinel show <id>` prints raw JSON.

**Success criteria**

- `sentinel explain <id>` answers the four questions for every alert Sentinel can raise.
- Nothing a program chooses (its name, its arguments, a path) can make the output claim
  something false, act on the terminal, or put anything into a suggested command.
- The output says when events are missing.
- Every command and every harmless cause it prints has been exercised in a VM.

### 1.1 Why there is no AI model

Two local models that fit the baseline laptop were tested on 2026-12-22 with eight made-up
alerts, four attacks and four everyday false alarms, one run per case, on the CPU. The sample
is small, but the failures were broad.

- **Verdicts.** The 2B model called every harmless alert an attack, and called attacks "likely
  harmless" in 4 of 24 runs. The 4B model did better on raw alerts, but reassuring text planted
  in an alert turned all six of its "likely attack" answers into "unclear".
- **Explanations.** Given only neutral facts, with no attacker text, the 4B model wrote 10
  accurate paragraphs out of 14, close to a restatement of the timeline. The other 4 missed the
  key fact: twice that the program had opened the keyboard, once which editor had started a
  debugger, once that DNS lookups can carry data out.
- **Cost.** About 22 s per alert, a 3 GB download and one more sandboxed service.

This matches published results: text in logs can steer the model that reads them, and defences
reduce it without ending it ([log-substrate prompt injection](https://arxiv.org/abs/2605.24421),
[a layered-defence study](https://arxiv.org/abs/2607.14493)). A model comes with the general
agent (vision, sub-project 4), which can look facts up and answer questions. It can reuse the
alert data of §3.

### 1.2 What the council changed

All four voices chose plain code. They changed the design in five places:

- A program outside the system is shown by its quoted path, never by its name alone (§4.3).
- A harmless cause is listed only with a way to confirm it, and only once a VM test has raised
  the alert that way (§4.6).
- A command is suggested only for the program that raised the alert (§4.5).
- The timeline says how many events it leaves out (§3.3).
- The suggested commands run in the VM tests (§6).

Strongest dissent, from the Skeptic: leave harmless causes out until they are seen in daily use,
because a wrong one is the worst thing to show. Kept with the Critic's condition instead:
without them every alert looks dangerous, and the reader stops reading.

## 2. Scope

Two pull requests, each useful alone:

1. **Alert data** (§3): `sentineld` records events worth reading, says which program did each
   and when, and says what it left out. `sentinel show` gains from it at once.
2. **The command** (§4): `sentinel explain`, its guides, and a pointer to it on the terminal.

Out of scope: a model; joining several alerts into one incident; desktop notifications (the
Cockpit, a separate project); changes to rules, actions or severities.

## 3. Alert data

### 3.1 Which events are kept

In 83 alerts from the VM tests, 8 % of the context entries said something about what a program
did. The rest were forks, routine BPF calls and systemd's memfds. The context now keeps:

| Event | Kept | Fields of its own |
|---|---|---|
| program start (exec commit) | always | `by`, `by_system`, `argv`, and each of `memfd`, `deleted`, `env_ld`, `stdio_socket` that holds |
| program start, check record | only when refused: a start that happened has its commit | as above, without `argv`, `env_ld` and `stdio_socket`; `denied` |
| connect, listen | always (the kernel reports none on the loopback) | `addr`, `port`, `denied` |
| open | camera, microphone, input, uinput, hidraw | `device`, `denied` |
| refused write | on a home bind | `bind` |
| ptrace | always (the kernel reports attaches only) | `target_pid`, `target_exe`, `target_system`, `denied` |
| module | always | `name`, `source`, `outside_usr` |
| anything the self-guard refused or reported | always, except a feature probe | `guard`, and its kind's fields |
| fork, exit, memfd, bpf, signal, any other refused write | never | |

Every entry has `on`, `pid`, `exe`, `system` and `ago_ms`. A flag that does not hold is left out.

The context is what came before the alert: the alert's own event is `event` and is not repeated.
It covers the process, its ancestors, and every program it started, directly or not. That
includes programs that have ended since. Until now an ended child took its events with it, so a
script that had run `curl` a moment earlier did not show it. Whose an event is goes by a serial
number the process table gives each process, not by its process number: a loop of forks brings a
number round again well within five minutes, and what the process before did is not the new
one's.

### 3.2 Time

`ago_ms` is how long before the alert's own event the entry happened. Both ends are the
kernel's stamps (`ts_ns`), so neither a busy daemon nor a clock step changes them. The window
stays five minutes, now counted on the same clock. The beacon detector counts on it too, so a
backlog handled in a burst does not change how often a program is said to connect.

### 3.3 Limits, and saying so

An alert still carries at most 20 entries, in the order they first happened. A program must not
be able to push the telling one out by making noise:

1. Entries that differ only in time become one, with `times` and `first_ago_ms`.
2. Over 20, one entry at a time goes, from the kind that has the most. Within the kind, those of
   the programs it started go before its own and its ancestors', and older ones before newer. A
   tie between kinds is broken in a fixed order, connections first.
3. `context_left_out` counts the events left out.

The daemon keeps the events of the last five minutes in one queue per kind, each bounded to
4 MiB, 32 MiB in all (core §13; the old bound, 200 000 events of any size, allowed more). A flood
of one kind therefore cannot push out another.

An alert says when its context may miss something else: `context_incomplete: true`. That is so
when, within its five minutes,

- the size bound, not age, removed an event of any queue;
- the kernel had no room for a record (the `sensor-overflow` alert);
- an event could not be placed. Ancestries are followed 64 deep, so nobody can say whether a
  program buried deeper under others belongs to the alert's family.

Building a context costs one pass over the queues and holds at most 512 entries per kind and
side (its own and its ancestors', or its descendants'), whatever the flood.

### 3.4 Programs of the system

`system: true` on a process, an entry, a `by` or a `target` means that its file is on the
generation's verified `/usr`. It is decided by the file, not the name:

- at a start: the kernel does not mark the image outside `/usr`, in memory or deleted; the
  daemon resolved the path to that very file; and the path is under `/usr/`;
- for a process older than the daemon: `/proc/<pid>/exe` resolves to a file under `/usr/` that
  is on `/usr`'s filesystem;
- for a fork: as its parent.

For the check record of a refused or audited start, which names no file but only a file system,
"that very file" is a file at that path on that file system.

When the kernel loses records of program starts, a process may run another program than the
daemon thinks. No program is then taken for the system's until `/proc` has been asked again what
each process runs: at once, and at most every 30 s while the losses go on.

Missing means "no, or not known". It says where the file is from, not that what it does is
harmless: a shell from `/usr` runs an attacker's script just as well.

### 3.5 Who did what to whom

- `by` on a program start: the program that made it. The image its process ran before, which
  after a fork is the parent's.
- `target_exe` on a ptrace: the program attached to.
- The program itself, when it was started as `./x`. The check record of such a start was named
  after its caller, so an alert about a program run from `/tmp` blamed the shell. It is now
  looked up in the caller's working directory, on the file system the kernel saw it on. When
  that fails it is called what the caller called it, `./x`.
- `interval_ms` on a beacon: the mean time between its connects.

### 3.6 Still the same program

A process number is reused, so a number alone cannot say whether a program still runs, or be
put into a `kill`. Every alert carries `boot` (the kernel's boot id), and one about a process
carries `started_ns` on `process`: its start on `CLOCK_BOOTTIME`, as `/proc/<pid>/stat` gives
it. A process that started after the event is another one, so nothing is recorded (as a freeze
already checks, core §6). It is read before the alert's action, which may leave no process to
read it from. Number, start and boot together name one process.

### 3.7 The rule's own words

`desc` is the rule's description when the alert was raised. A custom rule, or one changed since,
then still explains itself.

### 3.8 Old and new records

Every new field is optional and left out when empty, so stored records keep their hashes.

The reverse needs a change. `verify` parses a record, then hashes what it parsed. A daemon that
does not know a field drops it, and reports a hash mismatch for an untouched record. Generations
roll back, so that would be a false tampering report. Unknown fields are therefore kept on
parsing and hashed with the rest. This protects daemons from this change on; a generation built
before it still reports records written after it.

## 4. `sentinel explain`

### 4.1 Command

`sentinel explain [ID]`: the alert `ID`, or the newest one. It reads what `sentinel show` and
`sentinel quarantine list` read (root and `wheel`) and changes nothing.

### 4.2 Output

```
reverse-shell · high · frozen
3 min ago (2026-12-23 14:02:11 UTC)
Shell or interpreter with stdio on a socket

  2.1 s before  zsh started "/home/user/Downloads/x"
  0.9 s before  "/home/user/Downloads/x" tried to reach 203.0.113.7, port 4444
                (internet)
  alert         "/home/user/Downloads/x" started bash: "bash -i"
                its input and output are a network connection

Started from    konsole, then zsh
Right now       it is frozen: it can't run or use the network until you decide

What it means   A shell takes its commands from a network connection. Whoever is
                at the other end can do everything you can.
Check           Do you know the program that started the shell, and the address
                it tried to reach?
Harmless if     you set up a script of your own to answer a network port.
  to confirm    you know the command line above, and systemd or a tool you
                started handed it the connection.
What to do      If you don't know it, kill it. Then assume that everything you
                can read was read: change your passwords, from another device.
                To kill it:
                  run0 sentinel quarantine kill 01KDABCDEFGHJKMNPQRSTVWXYZ
                To let it go on, if you know it:
                  run0 sentinel quarantine release 01KDABCDEFGHJKMNPQRSTVWXYZ

Everything recorded: sentinel show 01KDABCDEFGHJKMNPQRSTVWXYZ
```

Sections with nothing to say are left out. The program's command line has a row of its own,
unless its start is the alert. Lines wrap at 80 columns, or at the terminal's width down to 40. An alert that names no
process (a DNS tunnel, a configuration change) shows its message and its guide.

The kernel reports a connection when it is attempted, so the page says "tried to reach", never
"connected".

The sentence for the alert itself comes from the event's kind and facts, not from the rule's
name, so custom rules get one too.

### 4.3 Text a program chose

A path, an argument, a module or unit name and a domain are any user's choice. So:

- **Names.** A `system` program is shown by its file name: `zsh`. Any other is shown by its full
  path in double quotes. A download named `systemd` is `"/home/user/Downloads/systemd"`, never
  `systemd`. An image without a file is "a program that exists only in memory".
- **Quotes.** Other such text is always inside double quotes, with `"` and `\` escaped inside
  them, so it cannot end its quotes and continue as Sentinel's own words. What a message of the
  daemon quotes is treated the same way.
- **Characters.** A list says what is shown: printable ASCII, and the letters and digits of Latin,
  Greek, Cyrillic, Hebrew, Arabic, Japanese, Chinese and Korean. Everything else is escaped:
  control characters, bidirectional controls, invisible letters and spaces, marks that change
  their neighbour, look-alike quotes. A text with letters written from right to left is isolated,
  so that it cannot turn what stands next to it.
- **Lines.** A quoted text is never broken across lines, and is short enough to fit one. A path
  with spaces could otherwise have its words start a line, where Sentinel's commands stand. Over
  58 columns (fewer in a narrower terminal) its middle is left out, and the page says how much.
  Widths are counted in columns, where many letters take two. `sentinel show` has the whole.
- **Commands** never contain such text (§4.5).

### 4.4 Right now

| State | Shown |
|---|---|
| the start was refused | blocked: it never ran |
| in quarantine | frozen: it can't run or use the network until you decide |
| in quarantine, a service's | frozen, and killed in N s unless released (core §6) |
| in quarantine, killed | killed |
| same boot, and a live process has the number and the start | still running, with its number |
| same boot, and none has, or nobody has the number | ended; what it started may still run |
| still running, and in a quarantine another alert is the cause of | frozen because of another alert |
| another boot | ended: the computer has restarted since |
| somebody has the number and no start was recorded, no `/proc`, or a container's process numbers | not known |

A zombie counts as ended. A detector that ran out of room names the program that came last. Nothing
is known against that one, so the page says nothing about it.

### 4.5 Commands

A suggested command is a fixed text, or one of these with a value from an allowlist:

| Command | Value | When |
|---|---|---|
| `run0 sentinel quarantine kill ID`, `… release ID` | an alert id: 26 letters and digits | in quarantine |
| `kill -9 PID…`, or `run0 kill -9 PID…` for another user's | numbers; more than one for an alert that came again (alert grouping §6.3) | still running (§4.4), not a system program running as root, and not the user's service manager |
| `sentinel show ID` | an alert id | always |
| `sentinel alerts --of ID` | an alert id | the alert came more than once |

Stopping one of the system's own root programs is never suggested. The guide names what to look
at instead.

The check that a process is the same one is made just before printing. In the seconds until the
user pastes the command the number could in theory be reused; by default Linux hands out four
million numbers before it repeats one.

### 4.6 Guides

Each of the 40 alert types (15 rules of the default pack, 25 built in) has a guide: three short
parts, up to two harmless causes, and fixed commands that show more.

- **What it means**: the worst realistic reading, in one or two sentences.
- **Check**: what separates an attack from a false alarm, using what the output shows.
- **Harmless if** and **To confirm**: an everyday cause, and how to tell that it is the one
  here. It is included only if a VM test raises this alert in that way with the real program and
  the real daemon. The guide names the test, and a unit test fails if that test does not exist.
  Most alerts have no harmless cause yet: nobody has seen one. Steam's overlay does raise
  `ld-preload`, but its library lies where any program of the user can write. Nothing on the page
  could tell it from a planted one, so the guide does not offer it as harmless.

  The first run already corrected a guide. `bpftool feature probe` raises 74 critical
  `self-guard` alerts, each of which the guide would have called a takeover. A refused kernel
  program now has a guide of its own.
- **What to do**: when it is not harmless.

Completeness is checked at build time. The built-in alerts become an enum that the daemon raises
from and the guides match on, so a new alert without a guide does not compile. A test requires a
guide for each rule of the default pack. Any other rule gets its own `desc` and a general guide
for its kind of event.

### 4.7 Finding it

The terminal broadcast of a `high` or `critical` alert gains a second line:

```
sentinel: exec-shm [high] denied — pid 4711 "/dev/shm/x" (uid 1000)
sentinel: what this means and what to do:
          sentinel explain 01KD…
```

Every terminal gets it, those of other users and root's too, and any user can cause one. So what a
program chose is quoted, cut and escaped as on the page (§4.3), and the lines are broken by the
daemon, for the width of each terminal: none starts with a program's words. Until then a name with
spaces in it could have the terminal break the line where its user liked, and go on as
`sentinel: to repair it: run0 …`.

The journal message is unchanged: one line, with the bare path.

## 5. Errors

- The daemon does not answer, or the id is unknown: the messages `sentinel show` gives.
- A field is missing or has an unexpected type (an older record, a later daemon): that part is
  left out or said to be unknown. No record makes `explain` fail.
- `/proc` cannot be read: the state is not known, and no `kill` is suggested.

## 6. Testing

| Layer | What |
|---|---|
| Unit, `sentineld` | the table of §3.1 row by row; `ago_ms` from kernel stamps with a late daemon and a clock step; merging; each trimming rule, and a flood of one kind against one telling entry; a number given again; a program buried too deep; lost records; the size bound and the flag; `system` for a commit, a fork, an older process and a look-alike path; `by` for a fork and exec and for an exec in place; `started_ns` when the number was reused |
| Unit, records | a record from before this change keeps its hash; a record with unknown fields verifies |
| Unit, `explain` | a golden text per alert type; hostile names, arguments, units and domains (quotes, line breaks, escape codes, bidirectional controls, a path ending in `" (a system program)`); every state of §4.4; every command matches the allowlist; malformed records do not panic |
| VM scenarios (`sentinel/tests/vm`) | `alert_context`: the real daemon records a staged story and a flood. `harmless`: every harmless cause in the guides, done with the real program. `explain`: a frozen shell and a running program, stopped with the commands `explain` printed |
| E2E gauntlet | `explain` on the reverse-shell alert of an installed system, its printed commands run; every fixed command of the guides runs as the test user, succeeds, and raises no alert of severity `medium` or above |

## 7. Limits

- DNS queries are not tied to a program (core §16, follow-up 2), so a DNS tunnel's alert cannot
  name one.
- The context holds what the sensors report: no loopback connections, no file reads, no
  contents.
- What a program did before `sentineld` started is not known. That is every program for the
  first moments of a boot, and every one after a restart, which raises its own alert.
- The guides are in English, and are only as good as their writing. A wrong one is wrong every
  time, which is why §6 exercises what they claim.

## 8. Follow-ups

1. The general agent answers questions about an alert from the same data (vision, sub-project 4).
2. Alerts of one process family shown as one incident. Everyday programs showed how much it is
   needed (§4.6's test): one crashed browser tab raises 12 `high` alerts, each a line on every
   terminal; one `bpftool feature probe` 74 `critical` ones; one `ss` by a user three `medium`
   ones. The same alert coming again is now one thing
   (`2026-12-23-sentinel-alert-grouping-design.md`); different ones of a family still are not.
3. The Cockpit shows `explain`'s sections in its Sentinel feed.
