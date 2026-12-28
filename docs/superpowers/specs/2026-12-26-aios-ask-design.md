# `aios ask`: questions about this computer

Status: approved 2026-12-26. First piece of sub-project 4, the agent runtime
([vision](2026-11-03-aios-vision.md)).

## 1. Goal

`aios ask why is it so slow` shows what the computer itself says about it. It works offline,
only reads, and never claims something it did not check.

A local AI model picks **what to look at**. It never writes the answer: plain code runs the
lookup and shows the real output under texts written in advance.

### 1.1 Why the model only picks

Measured on the development laptop on 2026-12-26 with made-up machines:

| Test | Result |
|---|---|
| Qwen3.5-4B writes the answer (16 questions, 3 rounds) | about 1 in 7 seriously wrong, among them "no login attempts" when there were some |
| Qwen3-8B writes the answer (2 rounds) | passed a planted `curl … \| sh` on as advice in 2 of 2 rounds; median 53 s |
| Qwen3.5-4B picks from 12 lookups (50 questions, 6 in Hebrew), graphics card | right one shown for 47, median 0.9 s |
| The same, processor only, in a sandbox without network and devices | 48, median 1.0 s, first question 5 s |
| Qwen3.5-2B picks, processor only | 35 |

A false "nothing happened" about security is worse than no answer. And a model that never sees
the output of a lookup cannot be steered by text an attacker plants in a log or a file name.

## 2. Scope

In: read-only lookups, by name or picked by the model; one question, one answer.

Out: any change to the system, a conversation, reading files' contents, the internet, a
graphical window. The hash-chained log of what an agent did comes with the first agent that can
change something; until then there is nothing to record.

Two pull requests: the lookups without any AI (§3 to §5), then the model (§6).

## 3. Command

| Command | What it does |
|---|---|
| `aios ask` | Lists the topics |
| `aios ask TOPIC` | Shows that topic; never uses the model |
| `aios ask WORDS…` | The model picks up to 3 topics (§6). Without the model: shows the topic the first word names, if any; else says how to turn the model on, and lists the topics |
| `run0 aios ask --get-model` | Downloads the model (§6) |

It runs as the user who asks. It is the only `aios` command that does not need root; it takes no
lock and mounts nothing. What only root may read is named, together with the command that shows
it (`run0 aios ask TOPIC`), instead of being left out silently.

Exit codes: 0 something was shown, 1 nothing could be.

## 4. Topics

| Topic | Shows |
|---|---|
| `storage` | Space on each file system, the biggest folders |
| `activity` | Processor and memory now, the programs that use most of each, temperature |
| `service` | Services that failed, with the end of their logs; the state of common ones |
| `log` | Errors since the start, disk errors, the last warnings before the previous shutdown |
| `security` | Whether Sentinel runs, its alerts, what it has frozen |
| `logins` | Who is logged in; logins and refused ones of the last 7 days |
| `listening` | Programs that wait for connections, and whether the firewall runs |
| `connections` | Programs connected to other computers now, and to whom |
| `network` | Devices, addresses, routes, DNS, NetworkManager's warnings |
| `software` | Programs the user or the manifest installed; with a question, those it names |
| `system` | Generation, kernel, start time |
| `devices` | USB devices with blocked ones marked, battery, graphics |

### 4.1 Rules for a lookup

- **Fixed commands.** No word of the question ever becomes part of a command. `software` compares
  the words with package names in code.
- **A failure is shown as one.** A command that is missing, fails or takes too long prints
  `could not check: …`, never an empty section. "None" is printed only after a lookup that
  succeeded and found nothing.
- **Cut lists say so:** `… 12 more`, or, of the last entries of a log, that there are older ones:
  one more is asked for than shown. High and critical alerts have a list of their own, as any
  program can raise enough of the others to fill one.
- **Time limit** of 20 s for a command. A file system that is a program (FUSE) can keep whoever
  asks it waiting for good, so the look at `/proc` asks none: a program that runs from one is
  named by its path and marked.
- **A search in the log starts at the beginning of a message.** polkitd quotes the command line of
  whoever asks it, and sshd the name someone tried to log in with.
- **Half-closed connections are connections:** a program can send on after the server closed its
  half, and the kernel after the program ended. Up to three programs that hold one are named, those
  that are not the system's first, and programs of the user that hide what they hold are named too.
- **The system's word and a program's are kept apart.** A sender chooses the name, facility and
  priority of a log entry itself. `log` and `logins` therefore show first what only the system
  can have written (journald's own `_` fields: uid 0, `system.slice`, the kernel), with a limit of
  its own, so made-up entries cannot push it out. The rest comes under `other programs`: a screen
  lock reports a wrong password that way, so leaving it out would be a false "none".
- **A process is named by the file it runs**, as it can call itself anything. A path in a
  container that is not the same file here is marked, and so is a name that cannot be checked.
- **No alerts of its own.** `ss` makes the kernel load modules and raises three `medium` Sentinel
  alerts when a user runs it, so `listening` and `connections` read `/proc/net` and `/proc/PID/fd`.
  An e2e test runs every topic as the user and allows no alert of `medium` or above.
- **Nothing sent.** No lookup contacts another computer, not even to test the connection.
- **Text from elsewhere** (log lines, file and device names) is escaped, so it can neither move the
  cursor nor turn the direction of writing. Each line of it is indented; headings are not, so
  it cannot pass for one of ours.

## 5. Code

A new crate `aios-ask` in `aios-cli/`:

| Module | Job |
|---|---|
| `topic.rs` | The topics: name, one-line description (the model reads the same) |
| `lookup.rs` | What each topic runs and says |
| `sockets.rs` | `/proc/net/{tcp,udp}{,6}` and who holds each socket |
| `hardware.rs` | USB, battery, temperature, graphics from `/sys` |
| `report.rs` | Sections, escaping, cutting |

Commands go through `aios-exec`'s `CommandRunner`, so tests script them; `/proc` and `/sys` are
read below a root directory that tests replace.

The vision names Python for the agent runtime. This piece needs neither an agent framework nor
a model library, only one HTTP request to a local socket, so it stays in the `aios` binary and
no Python is added to the system. Python remains the choice for the general agent.

## 6. The model

Off until it is turned on in the manifest:

```toml
[ask]
model = true
```

`aios apply` then installs `llama-cpp` and enables `aios-model.socket`. The model is a download of
2.7 GB (Qwen3.5-4B, Q4_K_M, Apache 2.0) that `run0 aios ask --get-model` makes once, from a fixed
revision and checked against a SHA-256 in the code, into `/persist/aios/models/`.

- `curl` only prints the file and `aios` writes it: the AppArmor profile Arch ships lets `curl`
  write to home directories and `/tmp` alone. An interrupted download goes on where it stopped.
- `aios-model.socket` starts a proxy (`systemd-socket-proxyd`, as the server cannot be started by
  a socket), and that the server. Both stop after 5 idle minutes; until the file is there,
  the socket stays closed.
- The model server starts with the first question. It uses up
  to about 4.5 GB of memory while it runs.
- It runs as a user of its own, without network, devices, home directories or capabilities, with
  a memory limit and no log of the questions. `wheel` may use its socket. Of `/run` it sees only
  its own directory: systemd-resolved listens there, and a lookup would carry data out.
- Before each start the file is checked against the same SHA-256 (2 s), and that only root can change
  it: `/persist` is not covered by the verified image, so whoever was root once could have left
  another file. It is a condition of the unit, so a wrong file is looked at once for a question.
- **Known limits.** A `wheel` user can keep the model in memory by keeping a connection open, and
  delay the questions of others by asking all the time. The server keeps the last question in
  memory, so the time of an answer may tell another `wheel` user that they guessed it.
- It gets the question and the list of topics, nothing else, and its answer is held to a list of
  topic names. The client checks this again: a name that is no topic is an error. The worst a
  wrong or tampered model can do is to show the wrong topic.
- Measured with the finished command, on the processor: 50 of the 50 questions of §1.1 and 44 of 45
  new ones, written before the texts the model reads; median 1.1 s, 7 s for the first question.
- The answer starts with what was looked at: `Looked at: activity, log`.
- An empty choice prints the list of topics.

## 7. Testing

- Unit tests for each topic: normal, empty, failing and missing command; hostile text.
- CLI tests: no root needed, no lock, exit codes, no command built from the question.
- e2e: every topic as the user on the installed system, without a new alert of `medium` or above.
- The picking test with its 50 questions and new ones is run by hand when the topics' descriptions
  or the model change: at least 45 of 50.
