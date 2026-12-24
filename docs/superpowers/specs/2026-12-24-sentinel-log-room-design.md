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
root's program or another's. It is not the uid: a user has thousands of them (`/etc/subuid`).

- 4 MiB at once, which is some thousand alerts, and 2 MiB more each day, never above 4 MiB.
- An alert is stored while anything is left, whatever its size. What it takes too much is owed.
- Without room it is only counted: no log, journal, terminal or `WatchAlerts`. What Sentinel does
  about the event does not change.
- What Sentinel froze, killed, or failed to, is always stored. The storm brake allows five in a
  minute. Without room it is stored short: no context, two ancestors, strings of 200 bytes at most
  (then ending in `…`). A program chooses how long its names are.

## 3. `alert-flood`

A high alert when a kind first finds no room, and every hour while more are left out. It names the
rule, since when, how many were only counted, and the program whose alert was the last of them. A
flood is over after an hour in which nothing was left out.

## 4. What it gives

A user's program can raise about 18 kinds. All of them at once, with five frozen shells a minute
beside them, take about 72 MiB at once and then some 76 MiB a day. At least 256 MiB are always
kept, so what was in the log before is there for more than two days, instead of minutes. A flood of
one kind alone takes months.

## 5. Limits

- Amid a flood, a real alert of the same kind may only be counted. `alert-flood` says that this is
  so. The rule still refuses or freezes.
- The rooms are full again when the daemon starts. Only root can stop it, but a user at the computer
  can restart that: 72 MiB each time.
- Root can raise more kinds than a user.
