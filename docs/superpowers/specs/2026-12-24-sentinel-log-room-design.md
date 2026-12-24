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

Each kind of alert has its own room in the log. A kind is a rule, and whether the alert is about
root's program or another's, by the kernel's word. It is not the uid: a user has thousands of them
(`/etc/subuid`). What the storm brake let run, though its rule would have stopped it, is a kind of
its own.

- 4 MiB at once, which is one to two thousand alerts, and 2 MiB more each day, never above 4 MiB.
- An alert is stored while anything is left. What it takes too much is owed. No alert takes more
  than 64 KiB: a longer one is stored short.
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

A user's program can raise about 19 kinds. All of them at once, with five frozen shells a minute
beside them, take about 76 MiB at once and then some 78 MiB a day. At least 256 MiB are always
kept, so what was in the log before is there for more than two days, instead of minutes. A flood of
one kind alone takes months.

## 5. Limits

- Amid a flood, a real alert of the same kind may only be counted. `alert-flood` says that this is
  so. The rule still refuses; it freezes five programs a minute, and what the storm brake lets run
  beyond that runs, as before.
- The rooms are full again when the daemon starts. Only root can stop it, but a user at the computer
  can restart that: 76 MiB each time.
- Root can raise more kinds than a user.
