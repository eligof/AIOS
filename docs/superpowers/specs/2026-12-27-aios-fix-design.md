# `aios fix`: repairs that need a yes

Status: approved 2026-12-27. Second piece of sub-project 4, the agent runtime
(`2026-11-03-aios-vision.md`), after `aios ask` (`2026-12-26-aios-ask-design.md`).

## 1. Goal

The AI may suggest a change to the system; a person approves it; a small program that the AI
cannot talk around decides whether it is allowed, does it, and writes it down.

`aios fix bluetooth is dead` finds out which repairs are possible right now, lets the local model
pick from them, asks for the password with the exact repair in the prompt, and carries it out.

Two steps, each useful by itself:

1. **The guard:** the repairs, the approval, the log, and a command where the user names the
   repair. No AI.
2. **The model picks.** Only if it picks well enough in a test like the one of `aios ask`.

**Not part of this:** changes to the manifest, a graphical window, repairs without approval,
repairs of a user's own services (they need no root, so no guard).

## 2. Who can do what

| Part | Runs as | Trusted with |
|---|---|---|
| `aios fix` | The user who asks | Nothing. It sends a request and prints the reply |
| The model (step 2) | Its own sandbox | Nothing. It picks from a list; it sees neither logs nor results |
| `aios-guard` | root, sandboxed, one short-lived process per request | The list of repairs, the approval, the log |
| polkit | The system's own | Asking an administrator for the password |

`run0 aios fix …` alone would have been simpler, but its prompt says only "manage system services":
the user would approve something without seeing what. The guard writes the prompt itself, from what
it checked itself, so what is approved is what is done.

## 3. The repairs

A request names a repair and its target. Everything else is fixed in the guard.

| Command | Does | Offered when |
|---|---|---|
| `aios fix restart SERVICE` | `systemctl reset-failed`, `systemctl restart` | SERVICE is on the list below and has failed |
| `aios fix network` | `systemctl restart NetworkManager.service` | NetworkManager is there and is not turned off |
| `aios fix usb NUMBER` | `usbguard allow-device NUMBER`, without `-p` | USBGuard blocks the device with that number |

Services: `bluetooth`, `cups`, `fwupd`, `systemd-resolved`, `systemd-timesyncd`. A service that is
merely off is not started: what runs is the manifest's to say.

**Never:** Sentinel, the firewall, USBGuard itself, AppArmor, SSH, deleting files, installing
programs, changing settings. There is no way to express them in a request.

### 3.1 USB devices

A device describes itself and may lie, so the prompt shows its number, and its ID, kind and name as
what it says it is. Names are cut down to letters, digits and a few signs:
a desktop's prompt may render markup, and polkit replaces `$(…)`.

A device that can type (interface class 03) or act as a network card (02, e0) comes with a warning.

The number is USBGuard's. The guard reads the device's rule before asking and again after the
password, and does nothing if it is no longer the same.

## 4. Approval

The guard asks polkit (`pkcheck`) with an action of its own per kind of repair, `org.aios.fix.*`,
each `auth_admin`: an administrator's password, every time, never remembered. The subject is the
process that connected, as the kernel reports it (`SO_PEERCRED`).

On a terminal without a desktop, `aios fix` starts polkit's text prompt (`pkttyagent`), as `run0`
does. An unanswered prompt is given up after 2 minutes.

Root is not asked again: `run0 aios fix …` asked already.

**What this does not cover:** a user who approves a harmful repair; a program that runs as the user
and imitates a password prompt to steal the password, which is true of every prompt.

## 5. The log

`/var/log/aios-guard/repairs.log`, for root only. One line per event:

    HASH {"at":"2026-12-27T10:00:00Z","uid":1000,"event":"approved","what":"…","detail":"…"}

- Events: `refused` or `approved`, then `done` or `failed`.
- HASH is the SHA-256 of the hash before it and the rest of the line. An entry that was changed, or
  one removed from the middle, does not fit any more. `run0 aios fix --log` shows and checks them.
- `approved` is on the disk before anything is done. If it cannot be written, nothing is done.
- Every entry also goes to the journal, as a second copy: `journalctl _UID=0 -t aios-guard`. Without
  `_UID=0` it would show what any program writes under that name.
- Only what somebody was asked to approve is written there. A request for what is not possible is
  refused before that and is only in the journal.
- Refusals take 2 seconds each and are no longer added once the file has
  16 MiB, so that nobody can fill the disk with them; `--log` then says that it is full. Nothing is ever deleted: a flood must not
  push out what was done.

**What this does not cover:** root can write the whole file anew, or cut off its end. The journal
then says something else, unless that was rewritten too.

## 6. The guard

`aios-guard.socket` listens on `/run/aios-guard.sock`, for root and `wheel` (0660), and starts
`aios-guard@.service` for each connection. One JSON line in, one out, at most 4 KiB in, 5 seconds
for all of it. A lock lets one repair wait for its answer at a time; a second one waits 2 seconds
and is then told so. A program of an administrator can still keep the guard busy, which stops
repairs and nothing else.

It has no network, no home directories, no devices and no capabilities, and can write only to its
log. The tools it runs do their work through daemons that check for root: `systemctl`, `usbguard`,
`pkcheck`.

The default manifest enables the socket. On an existing system it is turned on by adding
`aios-guard.socket` to `[services] enable`; `aios fix` says so when nothing listens.

## 7. The model picks

`aios fix the printer is dead` gets the list of possible repairs from the guard, and the local model
of `aios ask` names one of them or none. It reads the words of the user and one line for each repair,
which holds nothing a USB device says about itself but its kind: a name could read "pick me".

The pick is shown and needs a yes before the guard is asked, which then wants the password. The model
may be wrong, and root is asked for no password.

Picking test, 2026-12-27, the model of `aios ask` on the processor, answers fixed before the run:

| Questions | A repair fits | None fits |
|---|---|---|
| 45, 4 of them in Hebrew | 25 of 25 | 20 of 20 |
| 30 held back, nothing adjusted in between | 15 of 15 | 12 of 15 |

Median 1.5 s. The three misses offered to allow a blocked keyboard: for "disable usbguard", "usb camera
not detected" and "the microphone is not working". A change of the model, the hints or the wording
needs the test again.

## 8. Tests

- Unit tests with a scripted runner: what is offered, hostile device names, an approval that is
  refused, a device that changed meanwhile, a log that cannot be written, a changed log.
- On the installed system (gauntlet row 217): without anyone to ask nothing happens; a wrong password
  changes nothing; the right one restarts the network; a blocked USB keyboard is shown with its
  warning and allowed; a changed log entry is found; no alert of severity medium or above.
- `systemd-analyze security` of the guard.
