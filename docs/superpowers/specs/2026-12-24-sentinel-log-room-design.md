# Sentinel log room — no flood empties the log

Date: 2026-12-24
Status: approved by the user on 2026-12-24.
Closes follow-up 1 of `2026-12-23-sentinel-alert-grouping-design.md`.

## 1. The hole

The log holds five files of 64 MiB; when they are full the oldest goes. Grouping stores little of
alerts that repeat each other. A program that starts itself with another command line each time repeats nothing, and could
fill the log in minutes. The alerts that show how it got in were then gone.

Room of its own for serious alerts does not help. Any user's program can raise critical alerts:
`exec-memfd`, by starting something that is only in memory.

## 2. The rule

Each kind of alert has its own room in the log. A kind is a rule, and whose program the alert is
about, by the kernel's word: root's, a user's, or a user's with root's rights (another real uid than
0, as `su` has, or what an exploit of such a program leaves). It is not the uid: a user has thousands
of them (`/etc/subuid`). What nothing stopped, though it should have been (the storm brake let it run,
an earlier stop suppressed it, or the self-guard can only report it), is a kind of its own. Rules that
were not among those the daemon started with share one room: root can load any number of them.

- 4 MiB at once, which is one to two thousand alerts, and 2 MiB more each day, never above 4 MiB.
- An alert is stored while anything is left. What it takes too much is owed. Whole ones may take half
  of the room, and after that they are stored short: how large one is, a program decides, and 64 of
  the largest would take it all.
- No alert takes more than 64 KiB. Of a longer one the strings are cut to 200 bytes and lists to 12
  entries and how many are missing, but every program above it and every event before it stay: long
  names must not be the way to have left out where it came from. Only if that is not enough is it
  stored short.
- A rule's id has at most 64 characters and its description 500 bytes, as each alert carries both.
- Without room it is only counted: no log, journal, terminal or `WatchAlerts`. What Sentinel does
  about the event does not change.
- What Sentinel froze, killed, or failed to, is always stored. The storm brake allows five in a
  minute. Without room it is stored short, and takes nothing from the kind's room: no context, two
  ancestors, strings of 200 bytes at most (then ending in `…`). Its page says so. A program chooses
  how long its names are.
- A repeat that is only counted ends its group, so that the next one stored is a first.

## 3. `alert-flood`

A high alert when a kind first finds no room, and every hour while more are left out. It names the
rule, since when, how many were only counted, and the process whose alert was the last of them. That
one need not be the culprit, so the page suggests no `kill`. The page of an older alert of the rule
says that others may still run. A flood is over after an hour in which nothing was left out.

## 4. What it gives

A user's program can raise about 19 kinds, and some of them again through programs that have root's
rights. All of them at once, with five frozen shells a minute beside them, take between 76 and
152 MiB at once and then some 78 to 116 MiB a day. At least 256 MiB are always kept, so what was in
the log before is there for about a day or longer, instead of minutes. A flood of one kind alone
takes months.

## 5. Limits

- Amid a flood, a real alert of the same kind may only be counted. `alert-flood` says that this is
  so. The rule still refuses; it freezes five programs a minute, and what the storm brake lets run
  beyond that runs, as before.
- The rooms are full again when the daemon starts. Only root can stop it, but a user at the computer
  can restart that: 76 MiB or more each time.
- Root can raise more kinds than a user.

## 6. A damaged log

A write that fails part-way is cut back. If that fails too, as on a full disk it may, nothing is
written behind the piece until it is cut off. A file of the log that cannot be read at the start is
kept as `damaged.N.jsonl`, a new one goes on, and a critical `store-damaged` says so; `sentinel verify`
reports the gap. Before, the daemon did not start, and with it nobody could log in.
