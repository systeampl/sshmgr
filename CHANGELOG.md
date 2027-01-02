# Changelog

All notable changes to sshmgr are documented here. The project follows
[Semantic Versioning](https://semver.org/) once release tags are published.

## 1.1.1 - 2027-01-02

### Security

- If you give people access through sshmgr Cloud, please update. `access sync`,
  `access apply` and `access export ansible` wrote the text of a public key to
  `authorized_keys` without checking all of it. Somebody in control of the Cloud could give
  themselves access that the plan did not show. sshmgr now refuses such a plan.
  The update does not clean up hosts. If you have used these commands, look through
  `authorized_keys` on those hosts and remove by hand what you do not know;
  `access revoke` and `access sync` do not remove such entries.

## 1.1.0 - 2026-12-31

### Features

- `sshmgr connect <alias> --root '<cmd>'` and `sshmgr exec --root '<cmd>'` run one
  command as root through the host's `login_steps`, the same chain as `~r`, and
  return its output and exit code. Off by default, enable it with
  `root_exec: true`. Passwords come only from the keyring. The history keeps the
  SHA-256 of the command and the shell history on the host stays untouched. `exec --root` runs one host at a time unless `-p` is
  given and needs `--yes` for more than 5 hosts.
- `proxy_reuse: 10m` keeps the `ssh` connection of `proxy_command` open, so the
  next connections send no new MFA push on the jump host. Off by default.

### Changes

- `login_steps` and `~r` skip a leading `su - <user>` when the host already logs
  in as that user.

### Fixes

- `sshmgr import ... FILE --dry-run` wrote the config: flags after the file name
  were ignored. `import`, `scp`, `fwd run` and `fwd add` now read flags in any
  position. `rotate-key` and `list` refuse stray words; `rotate-key --host web01
  typo --dry-run` changed the host.
- `scp -r dir host:/existing` copies to `/existing/dir`, as `scp` does. It put the
  content straight into `/existing` and overwrote files with the same name. Use
  `dir/.` to copy the content only.
- `scp` accepts `host:~/path`.
- Editing a host in the TUI, even only its name, wrote `port: 22` and
  `auto_duo_push`/`auto_accept_host_key: false` to it and so switched off what it
  inherits from its groups. The form now shows the inherited values and saves
  only what was changed.
- On the "(ungrouped)" node of the TUI tree, run command, audit and playbook ended
  the TUI with "unknown or empty group". They now work on the hosts without a
  group, and rename and delete refuse that node.
- Dialogs fit a small terminal. In 80x24 the edit host dialog had no visible
  Save button and the help started in the middle.
- `sshmgr edit` reports a config that no longer loads instead of ending quietly.
- Esc closes every dialog of the TUI and the file manager. New group, rename,
  run command, watch, new snippet and port forward ignored it.
- File manager: after a copy, a delete or a refresh the cursor stays where it was.
  It jumped to the top, so the next F5 copied something else.
- File manager: the sync dialog showed the wrong direction for remote to local, and
  a long list hid the buttons and the direction.
- The add and edit host dialog no longer draws over its own border.
- Connections through `proxy_command` often took 3 seconds longer to close.

## 1.0.1 - 2026-12-28

### Fixes

- The file manager, exec results and drift report keep the chosen theme. They
  fell back to the default colours unless `SSHMGR_THEME` was set.
- Drift report and forwards list: `[baseline]`, `[saved]`, `[recent]` and
  `[active]` were taken for colour tags, so the labels disappeared and the
  selected row could not be read.

## 1.0.0 - 2026-12-28

### Fixes

- Tags: resolving a host no longer writes into the loaded config. With tags on
  both a host and its group, the host's own tags could disappear from the TUI
  and be lost on the next save.
- `~r`: wait for the new shell before sending the next login step. `su` drops
  input that arrives too early, so on a slow host the second step was lost.
  When no shell prompt appears (an MFA question, for example) the chain stops
  instead of typing into it. The same applies to `login_steps` at connect.
  Prompts that end in `$`, `#` or `%`, or start with a path or `user@host`, are
  recognised.
- Host keys: ask a server for the key type stored in `known_hosts`, as OpenSSH
  does. A host known by its Ed25519 key that also has an ECDSA key was reported
  as a possible man-in-the-middle attack.
- `sshmgr kvm`: support NanoKVM firmware 2.5.x, which returns the login token
  only as a `nano-kvm-token` cookie and lists addresses under `ips`. Older
  firmware (2.1.x, token in `data.token`) keeps working. Login errors now name
  the 2.5.x lockout codes.

### Security and reliability

- Build with Go 1.26.12, which fixes known vulnerabilities in the standard
  library.
- Harden SSH key rotation with key-only verification, rollback, config-before-
  removal ordering, encrypted-key agent support, per-target serialization, and
  a real OpenSSH Docker integration test.
- Split runtime history from inventory and add atomic, locked, conflict-aware
  config writes with strict YAML validation.
- Make uploads/downloads atomic, reject symlink traversal, validate forward and
  KVM endpoints, fix X11 cookie substitution, and protect process-registry kills
  from recycled PIDs.
- Bound fleet-output and diff memory, add SSH handshake deadlines, and remove
  abandoned prompt-reader and agent-socket paths.

### Product and operations

- Add Linux/macOS CI builds, race detection, vulnerability scanning, and the
  rotate-key integration job.
- Add embedded build metadata, reproducible release archives with checksums,
  and a non-destructive versioned installer with an explicit rollback target.
- Add a real-OpenSSH product smoke test and a repeatable ten-minute demo that
  includes existing CLI/TUI snippets, transfers, forwarding, and fleet exec.
- Improve ssh_config and Ansible imports, lint coverage, transactional TUI
  edits, detached-forward readiness, password-command cache expiry, and live
  host probing.
- Set the canonical Go module path to `github.com/systeampl/sshmgr`.
- Surface the in-session escalation hotkey in the UI: an "Inside an SSH session"
  section in the `?` overlay, the resolved hotkey next to `login_steps` in the
  host details pane, and a hint at connect when the chain is set to manual. The
  details pane also names keyring/command/prompt password backends instead of
  showing an empty `pass:` field.

### Cloud client and access lifecycle

- Complete account-command flags and Cloud profile names without reading SSH
  inventory or credentials; align CLI help and the Cloud guide with first login.
- Show project-access status after human login and in `whoami`, with recovery
  hints for inaccessible projects and legacy workspaces; never automatically
  change an existing runner's project context.
- Support first-run `sshmgr login` without a runner profile, with hosted-service
  defaults, interactive project selection and explicit project flags for scripts.
- Coordinate new human profile creation with OS-keyring storage: abort on
  keyring failure and roll back the credential when profile publication fails.
  SSH inventory and runner credentials remain separate and unchanged.
- Add organization/project Cloud profiles, authenticated bundle upload and
  one-command evidence push while keeping preparation and inspection offline.
- Add browser-approved device login for human operators and separate OS-keyring
  credentials for human sessions and project runners.
- Add task-oriented `audit` and `access` workflows for invitation, possession
  status, approval, desired-state planning, synchronization and revocation.
- Publish the versioned `cloudcontract` transport/evidence boundary used by a
  separately maintained hosted service; no WebPanel, database or SaaS server
  implementation is distributed in this repository.

### TUI

- Five new colour palettes — `catppuccin`, `tokyonight`, `nord`, `rosepine`
  and `gruvbox` — alongside the existing `default`, `hacker` and `cyberpunk`,
  selectable with `theme:` in the config or `SSHMGR_THEME`. The default
  theme and every existing colour are unchanged; the new palettes are
  opt-in.
- About screen with the SysTeam wolf, rendered as half-block cells: `F1` in
  the TUI, or `sshmgr about` from the shell. Shows version, commit, config
  path, host count and license. In the TUI the logo is skipped on
  terminals with fewer than 256 colours or narrower than 100 columns;
  `sshmgr about` skips it whenever stdout is not a terminal.
- Panes now have rounded borders. Focus is signalled by border colour
  rather than a heavier line.
- The banner adapts to the terminal: the six-row ASCII art only when there
  are at least 30 rows and 80 columns, otherwise a one-row line carrying
  version, config path, theme, host count and active forwards. It follows
  a resize without a restart.
- The footer drops to a single row below 24 terminal rows. The full keymap
  remains in the `?` overlay.
- The details panel is grouped into labelled sections — CONNECTION,
  MEMBERSHIP, LOGIN STEPS, KVM, COMMANDS, ACTIVE FORWARDS, ACTIONS — and
  shows the host as a connection string you could paste into `ssh`.
- The flat host view is now a table — alias, host, tags and last-used
  columns, each with its own colour — and the left pane widens from 36
  to 58 columns to fit it. The status indicator becomes a coloured glyph
  rather than an emoji: one column wide, and no longer dependent on the
  terminal's emoji width.
- Per-host availability: the last ten probe rounds render as a sparkline
  with an uptime percentage in the details panel, under AVAILABILITY,
  shown only once a host has history. The round count there is now
  followed by the wall-clock span it covers (e.g. "10 rounds · 1h40m").
- `probe_interval` (default `10m`, floor `30s`) configures how often the
  TUI's probe round repeats, overridable with `SSHMGR_PROBE_INTERVAL`
  (same env/config/default precedence as `theme:`/`animations:`). The
  previous hardcoded 60-second interval dialed a 388-host fleet far more
  often than a convenience readout needs; ten minutes across ten rounds of
  history also gives the availability sparkline a useful span (roughly
  1h40m) instead of ten minutes. Values below the floor are clamped up
  rather than honoured,
  since this dials every host in the fleet each round.
- `animations: off | informative | full` (default `informative`),
  overridable with `SSHMGR_ANIM` and cycled live with `m`; the level
  persists across restarts. `informative` moves only while work is
  happening — in steady state the TUI repaints nothing. `full` adds a
  breathing focus border and demotes itself to `informative` inside an
  SSH session unless `full` was set explicitly in the config.
- A probe round now shows `n/m` progress with a braille spinner. The
  forced 500ms pause per round is gone — it only existed to make the old
  all-at-once flash visible.
