# PAN-OS Tool — Setup Guide

This guide covers how to prepare your host to run `panos-tool.py` against a PAN-OS firewall.

---

## 1. Python Setup (Debian 12 or 13)

The script needs Python 3.10 or newer: Debian 13 ships with Python 3.13, Debian 12 with 3.11. Dependencies are listed in `requirements.txt`: `requests`, `python-dotenv`, and `defusedxml`. Without `defusedxml` the script stops at start with an error.

### Set up a virtual environment (recommended)

If `python3 -m venv` reports that ensurepip is not available, install the `python3-venv` package first (as root: `apt install python3-venv`).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

To deactivate the venv when done:

```bash
deactivate
```

### Verify the installation

```bash
python3 -c "import requests, dotenv, defusedxml; print('OK')"
```

### Is an existing venv broken?

**Symptoms:** the script or `pip` stops with `ModuleNotFoundError` (for `requests`, `dotenv`, `defusedxml` or `pip`) even though the venv is active. A common cause is that the system Python's version changed, for example by a Debian 12 → 13 upgrade (3.11 → 3.13), or that the `.venv` folder was copied or moved from another path. A venv survives neither.

**Check:**

```bash
python3 --version
ls .venv/lib/
.venv/bin/python -c "import requests, dotenv, defusedxml; print('OK')"
```

If `.venv/lib/` names a different Python version from `python3 --version` (for example `python3.11` against 3.13), or the import line fails, the venv is broken.

**Fix:** rebuild it with section 9's "Fresh venv" commands. Upgrading in place doesn't help. `.env`, `.devices` and `.apikey-*` are untouched.

---

## 2. Credentials

Set the script permissions:

```bash
chmod 700 panos-tool.py
```

Authenticate with `-u`. Fetch an API key once (you're prompted for the
password), then reuse it:

```bash
./panos-tool.py firewall.example.com --fetch-key -u admin
./panos-tool.py firewall.example.com --list-downloaded-versions -u admin
```

The key is stored per device and user in `.apikey-<hostname>@<user>` and
used automatically whenever you pass the same `-u`, until it expires or is
revoked. No password is kept on disk.

### Configure `.env`

Or put credentials in `.env` and leave off `-u`. Copy the sample file and
set permissions:

```bash
cp .env.sample .env
chmod 600 .env
```

The script refuses to run if `.env` has permissions wider than 600, and
skips any device whose API key file (`.apikey-*`) does, carrying on with
the others — credentials and live API keys should never be group- or
world-readable.

Edit `.env` to configure credentials:

```ini
# Used for all actions; -u overrides the username, -p prompts for the password.
# PANOS_PASSWORD is PANOS_USERNAME's only: never sent for another -u user.
PANOS_USERNAME=admin
PANOS_PASSWORD=YourAdminPassword
```

Values are taken literally: `${…}` is not expanded, so a password like
`pa${HOME}ss` is used exactly as written.

A variable already set in the script's environment wins over `.env`: with
`PANOS_PASSWORD` (or any other setting) exported in the shell or set in the
crontab, the file's value for it isn't used.

### Credential resolution order

`.env` files are checked in this order, first match wins (no directory
traversal — each is a single fixed location, not searched for upward):

1. A plain `.env` file in the current directory, if present.
2. A script-specific `~/.env.panos-tool` file in your home directory.
3. A generic `~/.env` file in your home directory.
4. If none sets `PANOS_PASSWORD`, or `-u` names a user other than
   `PANOS_USERNAME`, an interactive password prompt, when a key has to be
   fetched. With `-p`, the script instead prompts once at the
   start, even if `PANOS_PASSWORD` is set, and uses that answer for the run.
   `-p` takes no value: a password is never given on the command line.
   There is no prompt for the username: without `-u` or `PANOS_USERNAME` the
   script stops with an error.

`PANOS_PASSWORD` belongs to `PANOS_USERNAME` and is never sent for another
user: with `-u` naming another user, it isn't used, and that user's
password comes from `-p` or from a prompt, once per run (see "Another
user's password" in section 6). `-u` naming `PANOS_USERNAME` itself
changes nothing.

The two home-directory tiers work the same regardless of which directory you
run the script from — useful for cron, or for keeping several tools'
credentials in one shared `~/.env` while overriding just this one via
`~/.env.panos-tool`.

---

## 3. Device List

To run against multiple devices, create a `.devices` file with one hostname or IP per line:

```
# Packets flow through walls
# Silent guardian of the net
# Firewall stands watch
firewall1.example.com
firewall2.example.com
192.168.1.1
```

Lines starting with `#` are treated as comments.

The file is read as UTF-8, and a byte-order mark at its start (as some
editors write) is ignored. A `.devices` that can't be read (a directory,
no permission) or isn't UTF-8 stops the run before any device is contacted,
with an `[ERROR] Devices file …` line and exit status `1`.

IPv6 addresses go in brackets, optionally with a port: `[2001:db8::1]` or
`[2001:db8::1]:8443`, here and on the command line. A bare IPv6 address
isn't accepted.

Hostnames are lower-cased and a trailing dot is removed, here and on the
command line, before anything uses them:
`FW1.Example.com.` is `fw1.example.com`, with one key file, one lock and
one marker. A port stays as it is (`FW1.example.com.:8443` is
`fw1.example.com:8443`). A device listed more than once, in any case, is
handled once, where it first appears, and the run says so:
`[WARNING] fw1.example.com listed twice; using it once.`

### Comma-separated hostnames

For a quick one-off run against a handful of devices, you can skip `.devices`
and `--all-devices` entirely by passing a comma-separated list as the
positional hostname argument:

```bash
./panos-tool.py --list-downloaded-versions fw1.example.com,fw2.example.com,fw3.example.com
```

This works with every action that takes a hostname. Each hostname is
validated individually; an invalid entry aborts the run before anything
runs, and so does a list with no hostname in it (`,`): "No hostname
given.", exit status `2`.

This tool has no Panorama integration — I only manage individual PAN-OS
firewalls and have no Panorama to test against. `.devices` is built and
maintained by hand (or by another process external to this tool).

---

## 4. Accounts and Credentials

The script authenticates as whatever account you give it via `-u`/`--username`
(`-p` prompts for its password), or via `.env` — there's no built-in notion of a
special "service account," and no implicit default account either. `-u` is
required, either on the command line or as `PANOS_USERNAME` in `.env` — this
is deliberate, so routine runs don't fall back to `admin` unconsciously.
Using your existing admin credentials directly (explicitly, via `-u admin`
or `PANOS_USERNAME=admin`) works fine and is the simplest path.

### Optional: a dedicated least-privilege account

If you'd rather not use `admin` directly (e.g. for an unattended cron job),
create a dedicated account by hand. PAN-OS restricts delete/install/reboot
operations to the superuser role, so a single read-only role can't cover
every action this script performs — if you want write access too, that
account needs `superuser yes`, not a custom role.

Example: a read-only role/account for listing firmware, connect to the
firewall CLI and run in configure mode:

```
set cli config-output-format set
configure

set shared admin-role panos-reader-role description "Read-only role for panos-tool.py"
set shared admin-role panos-reader-role role device xmlapi op enable
set shared admin-role panos-reader-role role device restapi
set shared admin-role panos-reader-role role device webui

set mgt-config users panos-reader description "Read-only account for panos-tool.py"
set mgt-config users panos-reader permissions role-based custom profile panos-reader-role
set mgt-config users panos-reader password
<password>
<password>

commit description 'Add panos-reader account'
exit
```

Then fetch and store an API key for it:

```bash
./panos-tool.py <hostname> --fetch-key -u panos-reader
```

Once a key is stored (`.apikey-<hostname>@<user>`), the script uses it
automatically whenever you pass that same `-u <user>` again — no password
needed until the key expires or is revoked. Without `-u`, it's also used
on a device for which `PANOS_USERNAME` has no key: see "A different user
for one device" in section 6.

---

## 5. Usage

Long options must be written in full: `--all-devices`, not `--all-dev`.

Which options combine is in `--help`, which this guide doesn't repeat as a
reference: the action switches (choose exactly one per run), the modifiers,
each ending with the action switches it works with, and the general options
(`-u`, `-p`, the hostnames or `--all-devices`, `--debug`, …), then
"Allowed combinations", every pairing that is allowed. The script's checks
and that part of `--help` are built from the same table, so they can't
disagree. Any other combination is refused with exit status `2`, before
`.env` is read or any device is contacted. The sections below show each
action with the modifiers it takes.

A value that starts with `-` is written with `=`, for any option:
`--delete-wc-version='-p*'`. As a separate word,
`--delete-wc-version '-p*'`, it is read as an option (Python's argument
parser does that with any word starting with `-`), and the run is refused
with exit status `2` as if the value were missing.

### Listing firmware

```bash
# List downloaded firmware on a single device
./panos-tool.py --list-downloaded-versions <hostname>

# List firmware on all devices
./panos-tool.py --list-downloaded-versions --all-devices
```

A version the device lists without details (no file name or size) shows
`—` for SIZE and `(no details from device)` for FILENAME, and the summary
counts these (`Total downloaded: 8 version(s), 3 without details`). This is
typical for images pushed to the device from Panorama. They are on the
device all the same, and every other action treats them like any other
downloaded version.

### Downloading firmware

```bash
# Download a specific version
./panos-tool.py --download 12.1.5 <hostname>

# Refresh the available software list from Palo Alto update servers, then download
./panos-tool.py --refresh --download 12.1.5 <hostname>
```

While the device works on the download, the script checks the job every
few seconds and prints its progress. A check that finds the same
percentage and status as the one before adds a dot to the line instead of
printing a new one, and once the value changes the line ends with the
time it lasted:

```
  [*] ... 97% (status: ACT)
  [*] ... 99% (status: ACT) ...................... (1m 55s)
  [*] ... loading into software manager (status: ACT)
  [✓] PAN-OS 12.1.5 downloaded successfully.
```

Installs and GlobalProtect client downloads and activations show their
progress the same way. A line holds at most 60 dots; then it ends with the
time so far and goes on in a new one, marked `still`. With `--debug`, where
every check also prints its request and response, each check prints a line
of its own.

### Refreshing the software list

```bash
# Refresh only, then exit
./panos-tool.py --refresh <hostname>
```

`--refresh` can also be combined with `--download`, `--delete-lt-version`,
`--delete-wc-version`, `--list-downloaded-versions` or
`--check-for-next-hotfix` or `--yolo-next-hotfix` — the refresh runs first on
each device, then the main action follows. Used on its own (as above), it refreshes and exits. With
any other action, the script refuses to run and says why.

### Installing firmware

```bash
# Install a specific version — version must already be downloaded
./panos-tool.py --install 12.1.5 <hostname>

# Install and reboot automatically after successful install
./panos-tool.py --install 12.1.5 --reboot <hostname>
```

Note: `--reboot` can only be used together with `--install`, and not with `--reboot-at-time`. A reboot takes 5-10 minutes on PAN-OS 12.x, and can take 10-15 minutes after an upgrade or downgrade. The script fires the reboot and exits — it does not wait for the device to come back up.

### Scheduling a reboot

```bash
# Reboot fw1 at 23:00 local time
./panos-tool.py --reboot-at-time 23:00 fw1.example.com

# Also works against multiple devices
./panos-tool.py --reboot-at-time 23:00 fw1.example.com,fw2.example.com

# Reboot fw1 straight away, after the same pre-flight checks
./panos-tool.py --reboot-at-time now fw1.example.com
```

`--reboot-at-time HH:MM` schedules a reboot for the next occurrence of that
local time:

- If `HH:MM` is still ahead today, it reboots today; if it has already
  passed today, it reboots tomorrow at that time.
- If that time is less than 2 minutes away, the script exits with an
  error instead of scheduling it — pick a later time.
- If the resulting time would be more than 24 hours away, the script exits
  with an error instead of scheduling it — `--reboot-at-time` only supports
  scheduling within the next 24 hours.

Before sleeping, it runs a pre-flight check on every device — reachability,
API authentication, and a firmware-list fetch — and skips any device that
fails one, so a bad credential or unreachable host is caught immediately
rather than discovered hours later at reboot time. It also checks each
device's pending partition (`debug swm status`) and reports which version
(if any) is staged to activate on reboot.

**This process sleeps in the foreground until the scheduled time — run it
inside `screen` or `tmux` so it isn't killed if your terminal disconnects.**

After the sleep, each device's key is checked again just before its reboot.
If the device refuses it by then, a new key is fetched only with the
password known before the sleep (`PANOS_PASSWORD`, `-p`'s answer, or one
typed at the pre-flight check). Nothing is ever prompted for after the
sleep, so an unattended reboot can't wait at a prompt: without a password,
that device is skipped ("Could not re-authenticate after the wait") and the
exit status is `3`.

`--reboot-at-time now` (in any case: `now`, `NOW`) reboots straight after
the pre-flight check, with no sleep: it prints "Rebooting now on N
device(s).", runs the same checks and pre-flight lines, then reboots each
device that passed them, with the same exit status as a scheduled time.
It can't be combined with `--install`: to install and then reboot, use
`--install VERSION --reboot`.

It cannot be combined with other action switches (`--delete`,
`--list-downloaded-versions`, `--show-pending`, etc.) — it's a standalone action, same
as `--reboot` without `--install` would be — **except `--install`**, which
it can be combined with (see below).

#### Combining with `--install`

```bash
# Install 11.2.13-h4, then reboot at 23:00 to activate it — only if install succeeds
./panos-tool.py --install 11.2.13-h4 --reboot-at-time 23:00 fw1.example.com
```

`--install VERSION --reboot-at-time HH:MM` installs immediately (not at
`HH:MM`) and only reboots at the scheduled time if the install succeeds:

- The minimum lead time is **30 minutes per device** instead of a flat 2,
  to leave enough margin for install to finish on slower hardware (up to
  15-20 minutes on a PA-440, for example) before the reboot fires. Installs
  run sequentially, one device at a time, so the floor scales with device
  count — 1 device needs 30 minutes, 2 devices need 60, and so on. This is
  checked once up front against the full device list, not re-checked after
  each install completes.
- Pre-flight checks the requested version is actually downloaded on each
  device (instead of checking the pending partition, which isn't relevant
  yet) — a device where it isn't downloaded is skipped before anything
  happens.
- Install then runs immediately on every device that passed pre-flight,
  with normal job polling.
- Only devices where install succeeds are rebooted at `HH:MM`. If install
  fails everywhere, the scheduled reboot is aborted entirely.

### Checking what's pending activation

```bash
# Show partition state and what will activate on the next reboot
./panos-tool.py --show-pending <hostname>
```

Read-only — queries `debug swm status` and prints the partition table as-is,
followed by a summary of which version (if any) is staged to activate on the
next reboot. This is the same check `--reboot-at-time` runs automatically
before scheduling, exposed here as its own switch for a quick look without
scheduling anything.

### Checking for a newer hotfix

```bash
# Check for a higher hotfix for the running version's maintenance release
./panos-tool.py --check-for-next-hotfix <hostname>

# Refresh the catalog from Palo Alto first, then check
./panos-tool.py --refresh --check-for-next-hotfix <hostname>

# Check, and download the hotfix it finds on every device that hasn't got it yet
./panos-tool.py --check-for-next-hotfix --download --all-devices
./panos-tool.py <hostname> --refresh --check-for-next-hotfix --download
```

Read-only on its own. Compares the currently running version (e.g. `11.2.10-h3`)
against the full PAN-OS catalog reported by the device — not just versions
already downloaded — looking for a higher hotfix for the running version's
maintenance release (`11.2.10-h4`, `11.2.10-h5`, ...). Reports the highest
one found and whether it's already downloaded or would need `--download`
first, or that no newer hotfix is available. `--refresh` is optional
here (unlike `--download`, where it's often desirable to see the latest
catalog) — without it, the check reflects whatever the device last knew
from its own refresh history.

With `--download` and no version, it downloads the hotfix it reports, on
each device: the highest one, with no age check (unlike `--automatic`,
which only installs a hotfix that has been out
`PANOS_AUTOMATIC_MIN_AGE_DAYS`). A device with no newer hotfix prints the
usual line and is skipped, which isn't a failure. A device that already
has it downloaded says so and downloads nothing. Otherwise the download
runs exactly as `--download VERSION` does: the API key lifetime rules (see
[API key lifetimes](#api-key-lifetimes)), the job polling and the exit
status (`3` if a download fails). Put the hostname before the options, or
end with `--all-devices`: `--download` takes an optional value, so in
`--check-for-next-hotfix --download fw1` the `fw1` is read as a version,
and the script refuses to run ("with --check-for-next-hotfix, --download
takes no version"). `--download` without a version is refused with any
other option, and `--check-for-next-hotfix --download VERSION` is
refused too.

### Installing the next hotfix and rebooting (--yolo-next-hotfix)

```bash
# Install the highest hotfix for the running maintenance release and reboot, one device at a time
./panos-tool.py --yolo-next-hotfix --all-devices

# Refresh the catalog from Palo Alto first, on each device
./panos-tool.py --refresh --yolo-next-hotfix fw1.example.com
```

`--yolo-next-hotfix` does in one run what `--check-for-next-hotfix
--download` and then `--install VERSION --reboot` do in two. There is no
confirmation question. Per device, one device at a time:

1. With `--refresh`, it refreshes the software list first.
2. It picks the hotfix as `--check-for-next-hotfix` does: the highest
   hotfix for the running version's maintenance release, with no age check
   (unlike `--automatic`).
3. A device with no newer hotfix says so and is skipped, which isn't a
   failure.
4. Before changing anything it checks the key's remaining lifetime, as
   for any device-changing action (see "API key lifetimes").
5. It downloads the hotfix if the device hasn't got it yet, installs it,
   and reboots the device straight away.
6. It waits until the device answers again and runs the new version (its
   uptime shorter than the time since the reboot was sent), checking every
   30 seconds, for up to `PANOS_YOLO_NEXT_HOTFIX_WAIT` (default `30m`) after
   the reboot. While the device boots it refuses valid keys for a minute or
   two (HTTP 403 "API Error: Invalid Credential", or "API Error: API Key
   Certificate Not Configured" on a firewall with an API key certificate):
   either, like no answer at all, means "not back yet", and no key is
   fetched for it, so a booting device never gets a
   password. A key the device says has expired ("Credential Expired": it is
   up) is renewed with the password, as anywhere else, and the wait goes on
   with the new key; a renewal that fails there doesn't count towards the
   stop after three rejected logins (the device then fails when the wait
   runs out). The wait prints one line per state it sees (`still answering
   on <version>, not rebooted yet`, `not back yet: no answer on port 443`,
   `not back yet: port 443 open, no answer from the API`), with a dot for
   each further check in that state and, once the state changes, the time
   it lasted; the line for the device being back says how long after the
   reboot. With `--debug` each check prints a line of its own. The checks'
   own lines show with `--debug`, or when a key expired or was renewed.
7. Then the next device.

Each device is handled under the per-device lock that `--automatic` and
`--reboot-pending` use (`.automatic-lock-<hostname>`), taken before the
device is contacted and released when it's done with, whatever happened,
so `--yolo-next-hotfix` never works on a device alongside a cron
`--automatic` or `--reboot-pending` run. A device whose lock another run
holds isn't touched, and counts as a failure. (`--install` takes no lock.)

Any failure on a device stops the run: its lock held by another run,
unreachable, no key, a failed
refresh, download, install or reboot, a device not back in time, or back on
another version. The devices after it aren't touched. The summary at the
end lists each device as updated, without a newer hotfix, failed, or not
started, and the exit status is `3`. So a bad hotfix stops at the first
firewall. It combines only with `--refresh` (and with the hostnames or
`--all-devices`, `-u`, `-p`, `--debug`): any other action switch is
refused before a device is contacted, with exit status `2`. It prunes
nothing, and leaves nothing for `--reboot-pending`: the reboot is confirmed
within the run. Don't give it both peers of an HA pair in one run unless
you mean them to be updated one after the other.

| Variable | Purpose |
|---|---|
| `PANOS_YOLO_NEXT_HOTFIX_WAIT` | How long `--yolo-next-hotfix` waits for a device to come back on the new version after its reboot: a number with a unit suffix, `30s`, `30m`, `1h`, less than 24 hours (default `30m`, also when empty). A device not back by then fails the run |

### Deleting firmware

```bash
# Delete specific firmware versions
./panos-tool.py --delete 11.1.0,11.1.1 <hostname>

# Delete all downloaded non-base versions strictly older than a given version
./panos-tool.py --delete-lt-version 11.2.13-h2 <hostname>

# Delete all downloaded non-base versions matching a shell wildcard pattern
./panos-tool.py --delete-wc-version "11.2.7*" <hostname>

# Refresh first, then bulk-delete everything older than a version
./panos-tool.py --refresh --delete-lt-version 11.2.13-h2 <hostname>

# Delete every downloaded version that isn't kept (see below) — no confirmation
./panos-tool.py --yolo-delete-fw <hostname>
```

An option's value that starts with `-` is written with `=`, as in
`--delete-wc-version=-x*`: as a separate word, the option is refused for
having no value.

Every way of deleting follows one rule: the three deletion switches
(`--delete`, `--delete-lt-version`, `--delete-wc-version`),
`--yolo-delete-fw` and `--automatic`'s pruning. None of them deletes a base
version, the running version, or the version in any partition row of
`debug swm status`: another system partition (the image the device ran
before, kept as the rollback), a version installed and waiting for a
reboot, and the `maint` row. A version kept this way is skipped with the
reason (`[SKIP] 12.2.3 is kept (other partition sysroot1) — not deleting
it.`). The one exception is a base version named by `--delete`: it is
deleted when it's unused, that is when no partition row's version is in
its release (the same major.minor: 12.2.2's release is every 12.2.x) and no
downloaded version depends on it. Otherwise it's skipped with the reason
(`[SKIP] 12.2.2 is a base version in use (running 12.2.4-h5 is in its
release) — not deleting it.`, or `… required by: … — delete dependents
first.`). The partitions are read from the device each time, and nothing is
deleted on a device whose partition status can't be read, whose software
list marks no version as running, or whose running version doesn't match
the `RUNNING-ACTIVE` partition; that device counts as failed (exit status
`3`). The three deletion switches are mutually exclusive with each other —
only one deletion mode may be used per run.

`--yolo-delete-fw` cleans house: per device it deletes every downloaded
version except the ones it keeps — base versions, the running version, the
version on any other system partition, the version in the `maint` row of
`debug swm status`, and any version installed and waiting for a reboot. It
reads the partitions from `debug swm status` at the time, and deletes nothing
on a device whose software list or partition status can't be read, or whose
running version doesn't match the `RUNNING-ACTIVE` partition. There is no
confirmation question: it prints what it keeps and what it deletes, then
deletes. It's also the way to clean up an old train after `--automatic` has
hopped trains (`PANOS_AUTOMATIC_HOP_MIN_HOTFIX`), which leaves the old train
on disk. It can't be combined with other actions or `--refresh`.

For a device running 12.2.4-h5 (which is also in the `maint` row), with
12.2.4-h3 on the other partition, the base 12.2.2 and 12.2.4-h2 downloaded:

```
  Keeping: 12.2.2 (base), 12.2.4-h3 (other partition sysroot1), 12.2.4-h5 (running, maint)
  Deleting: 12.2.4-h2
  ------------------------------------------------------------------
    [✓] Successfully deleted PAN-OS 12.2.4-h2
  Deletion complete — Succeeded: 1  Failed: 0  Skipped: 0
```

### Fetching an API key

```bash
# Fetch and store an API key for -u/--username (or PANOS_USERNAME from .env,
# if -u is omitted — one of the two is required)
./panos-tool.py <hostname> --fetch-key

# Fetch a key for a specific account
./panos-tool.py <hostname> --fetch-key -u panos-reader
```

### Refreshing licenses

```bash
# Trigger a license refresh, checking in with the Palo Alto licensing
# server for newly-activated or renewed licenses
./panos-tool.py <hostname> --refresh-licenses
```

Read-only in the sense that it doesn't touch firmware — it just tells the
device to check in with the licensing server. Standalone action, same
mutual-exclusion rules as `--fetch-key`, `--show-pending`, etc.

### GlobalProtect client software

```bash
# Check in with Palo Alto's update servers for newly-released versions
./panos-tool.py <hostname> --gp-refresh

# List the version catalog (cached — doesn't contact Palo Alto)
./panos-tool.py <hostname> --gp-list

# Download a specific version
./panos-tool.py <hostname> --gp-download 6.3.3-c1121

# Activate a specific version — controls which package end-user devices
# receive on their next VPN connection. Must already be downloaded.
./panos-tool.py <hostname> --gp-activate 6.3.3-c1121
```

These are separate from the PAN-OS firmware operations above — a
different product with its own version scheme (`6.3.3-c1121`, a build
counter, not a hotfix number) and its own PAN-OS API commands
(`check`/`info`/`download`/`activate` rather than
`check`/`info`/`download`/`install`). "Activate" is PAN-OS's own term:
`--gp-activate` doesn't install anything on the firewall itself, it sets
which client package gets pushed out on next connection.

### Unattended automatic maintenance (--automatic / --reboot-pending)

```bash
# Daily: checks for a newer hotfix, downloads/installs it, prunes old
# versions. Never reboots — marks the device pending instead.
./panos-tool.py --all-devices --automatic

# Frequent: reboots any device --automatic marked pending, once inside
# the current reboot window.
./panos-tool.py --all-devices --reboot-pending
```

Two separate flags, both meant for cron — see [Scheduling with
Cron](#8-scheduling-with-cron) for the crontab entries and required
`.env` variables. `--automatic`/`--yolo` (same flag, either name works)
decides for itself whether today is a day it should act, so a daily
cron firing is all it needs. `--reboot-pending` needs to be invoked
more often than the reboot window is long, so it doesn't miss a window
that doesn't line up with its own schedule.

See [flows.md](flows.md) for lifecycle diagrams of both flags' per-device
steps and checks.

### Debugging

```bash
# Debug mode — prints all API requests and responses (keys redacted)
./panos-tool.py <hostname> --debug

# Log API dialogue to debug.log
./panos-tool.py <hostname> --debug-log

# Skip TLS certificate verification (for self-signed certs)
./panos-tool.py <hostname> --allow-unverified-tls
```

A response that isn't XML (a proxy's error page, a login page, a cut-off
reply), or XML refused as unsafe, skips that device with an error, and the
run goes on to the next one. `--debug` shows the raw response.

The script doesn't write its state files through a symlink. If `debug.log`,
a reboot marker or a key file is a symlink, or can't be written for another
reason, the script names the file and what that means (no debug log for
the rest of the run, a key used for this run only, or a device whose
reboot `--reboot-pending` won't send or can't confirm) and carries on.
`--fetch-key` is the exception for a key file: storing the key is its
point, so a key it can't store fails that device (exit status `3`).

A key file, its `.stale` copy and a reboot marker are written to a
temporary file in the same directory, created with mode 600
(`.apikey-@<random>.tmp`, `.automatic-pending-reboot-@<random>.tmp`), and
renamed into place, so an interrupted write leaves the old file as it was,
never an empty or half-written one. A symlink or a directory in their place
is refused before anything is written, and so is an existing file you can't
write to (mode 400, say), with "Permission denied": it's left as it was,
not replaced. If the script is killed at that moment, the temporary file
may be left behind; `.gitignore` already covers both names.

The working folder must be writable by the user that runs the script:
besides the key files and their `.stale` copies, the script writes the
device locks (`--automatic`, `--reboot-pending`, `--yolo-next-hotfix`), the
reboot markers and `debug.log` there. Since a key file is written to a temporary file beside
it and renamed into place, a key can't be stored in a folder you can't
write to, even where the key file itself is writable. The script then says
so ("Permission denied: the folder … isn't writable"), leaves nothing
behind, and goes on as for any key it couldn't store. `--automatic`,
`--reboot-pending` and `--yolo-next-hotfix` can't take a device's lock
there either: they say the same ("Could not take the lock
.automatic-lock-<hostname> (Permission denied: the folder … isn't
writable)"), send nothing to the device and count it as failed (exit
status `3`).

### Showing the version

```bash
./panos-tool.py --version
```

Prints the script's name and version (`panos-tool <version>`) and
exits, without reading `.env` or contacting a device.

### Exit status

| Status | Meaning |
|---|---|
| `0` | Everything requested succeeded, or was skipped by design: nothing to do (no newer hotfix, not baked long enough, not the configured weekday, outside the reboot window, nothing pending, a reboot already pending or not confirmed yet), a version protected from deletion, or another run holding the device's lock |
| `1` | Refused before any device was contacted: `.env` permissions, invalid settings, `defusedxml` missing, no username, an invalid hostname or version, a missing, empty or unreadable `.devices` |
| `2` | Usage error: an unknown option, a combination of options that is refused, an option given an empty value (`-u ''`, `--install ' '`, `--delete ','`), or a hostname list with no hostname in it (`,`) |
| `3` | The run reached devices, and at least one device's requested work failed: unreachable, authentication failed, a response that isn't XML or is unsafe, a lookup the action needs (firmware list, partition status) or a refresh, download, install, delete or reboot that failed, a device lock or a reboot marker that couldn't be written, or a reboot not confirmed after an hour or that came back on another version |
| `130` | Interrupted with Ctrl-C: the run stops with "Interrupted.", and a device's `--automatic`/`--reboot-pending` lock is released |

A failed device doesn't stop the run; the others are still handled, and
the status is set at the end. Three rejected logins in a row do stop it at
once, with `3`.

For `--reboot-pending`, an unreachable device counts as a failure only
before its reboot is sent: inside the window, every run exits `3` until
the device answers again. Once the reboot has been sent, not answering is
the expected wait, and runs exit `0` until the grace period (one hour)
has passed; after that the "still not confirmed" warning is printed and
the status is `3`.

---

## 6. API Keys

API keys are stored in `.apikey-<hostname>@<username>` files in the working directory, keyed by whichever `-u`/`--username` was used to fetch them. These are listed in `.gitignore` and should never be committed.

There's no distinction between read-only and write operations at the credential level — every action uses the account `-u` or `PANOS_USERNAME` names (there is no default). If that account already has a stored API key for a given device, the key is used and no password is needed.

### Another user's password

`PANOS_PASSWORD` is `PANOS_USERNAME`'s password, and it is never sent for
another user. With `-u` naming another user (`-u someuser` while
`PANOS_USERNAME=admin`), it isn't used:

- When `someuser` has no usable key for a device (none stored, or the
  stored one refused or expired), the script asks for `someuser`'s
  password at the terminal, once per run, and uses the answer for every
  device that needs it.
- Without a terminal it doesn't ask: that device is skipped by name with
  "fetch one with `--fetch-key -u someuser -p <hostname>`", and that
  doesn't count as a rejected login. (If standard input holds something
  instead of a terminal, a line from it is read as the password.)
- With `-p`, the password typed at the start is used, as for any user.
- A device with a stored key for `someuser` that works needs no password.

Each stored key is checked with one read-only request before it's used. If
the device rejects it as invalid (HTTP 403, "Invalid Credential"), a new key
is fetched with the password, and only once that works is the old key kept
in `.apikey-<hostname>@<username>.stale`, for you to inspect and remove.
Without a password, or if the new key can't be fetched, the key file is left
as it is and that device is skipped and named. A rejected key is never set
aside on its own, because a device that is booting rejects valid keys like
this for a minute or two. Any other answer to the check leaves the key file
alone and uses the key. An expired key ("Credential Expired") is replaced
the same way; see "API key lifetimes" below.

A key file must hold one line of printable characters without spaces. One
that holds anything else (a key wrapped over two lines, a control
character) is refused before any request, like a key file readable beyond
its owner: the script says the file "holds something that isn't an API
key", skips that device and leaves the file alone, and no part of it is
printed. Fetch a new key with `--fetch-key`, or remove the file.

### A different user for one device

To act on one device as another account, fetch its key once:

```bash
./panos-tool.py --fetch-key -u someuser -p fw1
```

After that, runs without `-u` pick it up: on a device for which
`PANOS_USERNAME` has no key file, a key stored for one other user is used
as that user, and the run says so with
`[*] Using the stored key for someuser (.apikey-fw1@someuser)`. Renew it
the same way, with `--fetch-key -u someuser -p fw1`.

- With `-u`, only that user's key file is used, as before.
- Without `-u`, `PANOS_USERNAME`'s key file comes first, and is renewed as
  before. Only when there is none are other users' files looked at. If
  there are none either, a key is fetched for `PANOS_USERNAME`, as before.
- If several other users have a key for the device, the script doesn't
  guess: the device fails with "There are several stored keys for fw1
  (someuser, otheruser): pick one with -u."
- The password (`PANOS_PASSWORD`, or `-p`'s answer) belongs to
  `PANOS_USERNAME`, so it is never sent for another user, and nothing is
  prompted for. When that user's key is refused, has expired, is due for
  early renewal or has less than `PANOS_API_KEY_MIN_REMAINING` left (see
  "API key lifetimes"), nothing is renewed: the message says to fetch a new
  one with `--fetch-key -u someuser -p fw1`, and the device is skipped and
  failed (early renewal only warns, and uses the key).
- Only regular files named `.apikey-<hostname>@<user>` count: not
  symlinks, and not `.stale` files. That is for finding other users' keys
  only: `PANOS_USERNAME`'s own key file, and the one `-u` names, is read
  through a symlink. A key is never written through one ("Debugging" in
  section 5).

### Coming from an earlier version

Key files are named `.apikey-<hostname>@<user>`; earlier versions named
them `.apikey-<hostname>-<user>`. Old files without an `@` are no longer
read, and aren't renamed. Delete them and fetch the keys again with
`--fetch-key`. Until then, a run with a password available fetches a new
key for `PANOS_USERNAME` as usual, and a device you use as another user
needs `--fetch-key -u <user> -p <hostname>` again. To list the old files:

```bash
find . -maxdepth 1 -name '.apikey-*' ! -name '*@*'
```

Key files, locks and pending-reboot markers are named after the hostname in
lower case, without a trailing dot ("Device List" in section 3); earlier
versions kept the hostname as typed. A file stored under a hostname with an
upper-case letter or a trailing dot (`.apikey-FW1.example.com@admin`) is no
longer found and isn't renamed. Fetch those keys again with `--fetch-key`,
and delete the old files. A pending-reboot marker under such a name is no
longer seen by `--reboot-pending`: rename it to the lower-case name, or
reboot that device by hand. To list them:

```bash
find . -maxdepth 1 \( -name '.apikey-*[[:upper:]]*@*' -o -name '.apikey-*.@*' \
    -o -name '.automatic-pending-reboot-*[[:upper:]]*' -o -name '.automatic-pending-reboot-*.' \)
```

Three rejected logins in a row stop the run, so a wrong password can't lock
the account out across the fleet. Without a terminal (cron, for example)
there's no password prompt: a device with no stored key and no password is
skipped by name, and that doesn't count as a rejected login. One exception:
without a terminal but with something on standard input (`echo … |`, a
here-document), Python's password prompt reads the password from standard
input instead, with a warning on standard error, and uses that line.

### API key lifetimes

A firewall can give its API keys a lifetime: its "API Key Lifetime"
setting, in minutes. Every key it issues after that stops working that
long after it was issued. Measured on PAN-OS 12.2.4-h1 with a 10-minute
lifetime (2026-11-03):

- A key lives a fixed time from when it was issued. Using it doesn't
  extend it.
- An expired key gets HTTP 403 "API Error: Credential Expired: XXXX...XXXX
  has expired." (the first and last four characters of the key), not
  "Invalid Credential". PAN-OS 12.2.4-h5 has been seen to word it "API
  Error: Invalid Credential - Credential expired." instead. The script
  takes any 403 whose message contains "credential expired", in any case,
  as an expired key, so it knows both. Where this document says "Credential
  Expired", it means either.
- No API response says when a key expires, so the script can't read the
  lifetime from the device.
- A new key needs the password. A key can't be used to get its own
  replacement.
- Keys issued before the lifetime was set did not expire in that test: one
  was still accepted 2 h 43 min and a reboot later. That is a measurement,
  not a promise.

What the script does with an expired key:

- **At the key check** (above): it replaces it like a rejected key. With a
  password it fetches a new key and keeps the old one in `.stale`; without
  one it leaves the key file as it is and skips the device, with a warning
  that says the key has expired.
- **Mid-task** (during an install or a download, after `--reboot-at-time`'s
  sleep, while `--reboot-pending` confirms a reboot): when a request gets
  "Credential Expired", it fetches a new key, at most once per device per
  run, repeats that request with it and carries on. Requests that still
  hold the old key are sent with the new one. Without a password, or if
  the key expires a second time in the run, it stops work on that device at
  once and fails it (exit status `3`). If that happens during a job, the
  device may still be running the job: check with `--show-pending`.
- **While `--reboot-pending` confirms a reboot:** only for "Credential
  Expired", at the key check and mid-task, which only a device that is up
  answers. A key refused as "Invalid Credential" or "API Key Certificate
  Not Configured" (what a booting device answers) is kept, a missing key
  isn't fetched, and there is no early renewal (below): see "Already sent,
  awaiting confirmation" in section 8. A renewal that fails there doesn't
  count towards the stop after three rejected logins. `--reboot-pending`
  never prompts for the password, also at a terminal: without
  `PANOS_PASSWORD` (or `-p`'s answer, typed at the start), an expired key
  isn't renewed, and the device waits with the `--fetch-key` advice.

So once the firewalls have a lifetime, **unattended runs need
`PANOS_PASSWORD` in `.env`** (mode 600, see section 2) to renew keys.
Without it, stored keys stop working on their expiry date, on every device
at about the same time, and every device is skipped until someone runs
`--fetch-key`.

Two optional settings in `.env` renew keys before they expire:

| Variable | Purpose |
|---|---|
| `PANOS_API_KEY_LIFETIME` | The firewalls' API Key Lifetime, in minutes; empty or unset means off. Set it to the same value as on the firewalls: the script can't read it from them. When set, a stored key whose file is older than half the lifetime (judged by the file's modification time, which is when the script saved the key) is replaced before any work on the device, if a password is available. Without one, the script warns once per device and uses the stored key |
| `PANOS_API_KEY_MIN_REMAINING` | Minutes a key must have left before a device-changing action; empty means `60`. Only used when `PANOS_API_KEY_LIFETIME` is set |

Both must be whole numbers of minutes, 1 or more, or the run stops with an
error (exit status `1`).

**The minimum remaining lifetime.** A key has the lifetime minus its key
file's age left. Before a device-changing action, if that is less than
`PANOS_API_KEY_MIN_REMAINING`, the script fetches a new key first, or,
without a password, skips the device and fails it (exit status `3`). The
device-changing actions are `--download`, `--install` (with or without
`--reboot`), `--reboot-at-time` (checked again after its sleep, just
before the reboot), `--delete`, `--delete-lt-version`,
`--delete-wc-version`, `--yolo-delete-fw`, `--gp-download`,
`--gp-activate`, `--automatic` (before it downloads or installs),
`--reboot-pending` (before it sends a reboot) and `--yolo-next-hotfix`
(before it downloads or installs). `--check-for-next-hotfix
--download` counts as `--download`, checked on each device just before
its download. Read-only actions aren't affected: the listings,
`--show-pending`, `--check-for-next-hotfix` on its own, and
`--reboot-pending` confirming a reboot. The default of 60 minutes is
there because a download on a slow line, an install, or a reboot and its
confirmation can each take about that long.

If `PANOS_API_KEY_LIFETIME` is less than `PANOS_API_KEY_MIN_REMAINING`,
not even a new key has enough time left, so a device-changing action
(`--reboot-pending` included) stops at start with an error naming both
settings (exit status `1`). Read-only actions still run. With a short
lifetime, lower the minimum to suit: for a 10-minute lifetime, for example,
`PANOS_API_KEY_MIN_REMAINING=3`.

---

## 7. Removing a Dedicated Account

If you created a dedicated account as in section 4 and no longer need it:

```
configure
delete shared admin-role panos-reader-role
delete mgt-config users panos-reader
commit description "Remove panos-reader account"
exit
```

Also delete its local API key files:

```bash
rm .apikey-*@panos-reader
```

---

## 8. Scheduling with Cron

The script is designed to be run unattended. So that no interactive prompt is needed, fetch an API key for each device beforehand with `--fetch-key` (it is stored in `.apikey-<hostname>@<user>`), or put the password in `.env` so the script can fetch keys itself. If the firewalls set an API key lifetime, stored keys expire: put the password in `.env` so the script can renew them (section 6, "API key lifetimes").

### Using crontab (per-user)

Edit the crontab for the user that owns the script:

```bash
crontab -e
```

Example — list firmware on all devices every Monday at 06:00, emailing output to the ops team:

```
MAILTO=vibe-ops@foo.bar
0 6 * * 1 cd /opt/panos-tool && .venv/bin/python panos-tool.py --list-downloaded-versions --all-devices >> logs/firmware.log 2>&1
```

Example — refresh the software list nightly at 02:00:

```
MAILTO=vibe-ops@foo.bar
0 2 * * * cd /opt/panos-tool && .venv/bin/python panos-tool.py --all-devices --refresh >> logs/refresh.log 2>&1
```

### Using /etc/cron.daily

Place a wrapper script in `/etc/cron.daily/`:

```bash
cat > /etc/cron.daily/panos-tool << 'CRONEOF'
#!/bin/bash
cd /opt/panos-tool
.venv/bin/python panos-tool.py --list-downloaded-versions --all-devices >> logs/firmware.log 2>&1
CRONEOF
chmod 700 /etc/cron.daily/panos-tool
```

Set `MAILTO` in `/etc/crontab` or `/etc/cron.d/` if not already configured.

### Using /etc/crontab (system-wide)

```
MAILTO=vibe-ops@foo.bar
0 6 * * 1 root cd /opt/panos-tool && .venv/bin/python panos-tool.py --list-downloaded-versions --all-devices >> logs/firmware.log 2>&1
```

### Notes

- Always use the full path to the venv Python interpreter to avoid PATH issues
- Every example `cd`s into the script's directory first, and yours must
  too: the script looks for `.devices`, the `.apikey-*` key files, the
  `--automatic` reboot markers and locks, `debug.log` and the first `.env`
  in the current directory, not next to the script
- Create the `logs/` directory before first run: `mkdir -p /opt/panos-tool/logs`
- The `.env` file must be readable by the user running the cron job
- Use `DEBUG_TO_FILE=1` in `.env` to enable API debug logging to `debug.log` for troubleshooting
- The job needs a UTF-8 locale. The output uses characters such as `—`,
  `✓` and `→`, and under a legacy locale (for example `LANG=en_US`, which
  is ISO-8859-1, in `/etc/default/locale`) or with `PYTHONIOENCODING` set
  to a legacy codec, Python stops with a `UnicodeEncodeError` at the first
  of them, often while printing an error. `LANG=C` and an unset locale are
  fine, since Python then uses UTF-8. If cron's environment has a legacy
  locale, set `LANG=C.UTF-8` in the crontab.

### Unattended maintenance with --automatic/--yolo and --reboot-pending

`--automatic` and `--reboot-pending` split install and reboot into two
separate cron entries, on purpose — neither one ever sleeps or blocks
waiting for a specific moment, so neither can hold up a cron slot:

```
MAILTO=vibe-ops@foo.bar
# Daily: check for a newer hotfix, download/install it, prune old versions
0 2 * * * cd /opt/panos-tool && .venv/bin/python panos-tool.py --all-devices --automatic >> logs/automatic.log 2>&1

# Every 5 minutes: reboot anything --automatic marked pending, once the
# daily reboot window opens
*/5 * * * * cd /opt/panos-tool && .venv/bin/python panos-tool.py --all-devices --reboot-pending >> logs/reboot-pending.log 2>&1
```

`PANOS_AUTOMATIC_WEEKDAY` and `PANOS_AUTOMATIC_MIN_AGE_DAYS` are both
required for `--automatic`; `PANOS_AUTOMATIC_KEEP_VERSIONS` is optional
(default `3`). See `.env.sample`:

| Variable | Purpose |
|---|---|
| `PANOS_AUTOMATIC_WEEKDAY` | Day of week `--automatic` is allowed to act (e.g. `sunday`) — any other day it's a no-op, so the crontab entry above can safely fire every day |
| `PANOS_AUTOMATIC_MIN_AGE_DAYS` | How long a newer hotfix must have been out before it's auto-installed |
| `PANOS_AUTOMATIC_KEEP_VERSIONS` | Versions to keep per hotfix train when pruning (default `3`); the base version and the versions on the device's partitions are never pruned (see "Deleting firmware" in section 5) and are kept in addition to these |
| `PANOS_AUTOMATIC_HOP_MIN_HOTFIX` | Train hopping, off when empty (the default). Set to `N` to move to a newer maintenance release in the same major.minor once one of its hotfixes numbered `N` or above has baked; see below |
| `PANOS_AUTOMATIC_REBOOT_WINDOW_START` | Daily reboot window start, `HH:MM` (default `02:00`, also when empty). The window may run past midnight; on a day the clocks change, it still opens once and lasts its full length |
| `PANOS_AUTOMATIC_REBOOT_WINDOW_LENGTH` | Reboot window length — a number with a unit suffix: `30s`, `30m`, `1h` (default `30m`, also when empty); less than 24 hours |

On its scheduled day, `--automatic` refreshes the software list per
device and installs the newest hotfix for the running version's
maintenance release that has been out `PANOS_AUTOMATIC_MIN_AGE_DAYS`
(downloading it first if needed), even when a newer one exists that
hasn't baked yet. It then prunes old versions in that hotfix train, by the
rule in "Deleting firmware" (section 5), reading `debug swm status` first
— but never reboots. A successful install just leaves a
`.automatic-pending-reboot-<hostname>` marker for `--reboot-pending` to
pick up. `.gitignore` lists these markers and the per-device
`.automatic-lock-*` files both flags use (and `--yolo-next-hotfix`).

With `PANOS_AUTOMATIC_HOP_MIN_HOTFIX=N`, `--automatic` first looks for a
train to hop to: among the newer maintenance releases in the running
version's major.minor (never a new major.minor), those with a hotfix
numbered `N` or above that has baked `PANOS_AUTOMATIC_MIN_AGE_DAYS`. If
there is one, it installs the highest such hotfix of the newest such
release instead of the running train's own, announced with a
`[*] Hopping trains: <running> → <target> …` line; otherwise it behaves
as without the setting. A hop is a bigger change than a hotfix. PAN-OS
can refuse a hop's install (for example when the content version is too
old for the target); the install job then fails with its reason, and the
device is reported as failed. The old train is pruned this one last time
and then left on disk, so the image the device ran before stays as the
rollback on the other partition; `--yolo-delete-fw` cleans it up when
wanted.

`--reboot-pending` is the only thing that ever reboots. Each device with
a marker is in one of two phases:

- **Not yet sent**: is *now* inside a
  `[PANOS_AUTOMATIC_REBOOT_WINDOW_START, +PANOS_AUTOMATIC_REBOOT_WINDOW_LENGTH)`
  window (today's, or yesterday's if it runs past midnight)?
  If not — too early, or the window's already closed — nothing happens,
  and the marker is left for a later invocation to check again, including
  tomorrow's window if today's has passed. If it is in-window, it
  re-verifies live against the device (not just because the marker
  exists) that a reboot is still actually pending, and sends the reboot
  if so.
- **Already sent, awaiting confirmation**: rather than trusting the
  reboot request being *accepted* as proof it actually happened,
  `--reboot-pending` checks `show system info` on later invocations
  (not window-gated — confirming isn't a new action) and only clears the
  marker once both the running version matches what was expected *and*
  uptime has reset to less than the time since the reboot was sent
  (proof a reboot genuinely occurred, not just a device that happened to
  already be on the right version). Unconfirmed for over an hour prints
  a persistent warning instead of silently giving up or sending a second
  reboot at a device that might still be mid-cycle. While confirming, it
  doesn't fetch a key for a refused or missing one: a booting device refuses
  valid keys for a minute or two (HTTP 403 "API Error: Invalid Credential",
  or "API Error: API Key Certificate Not Configured" on a firewall with an
  API key certificate; both are treated alike), and would refuse the keygen
  too, which counts as a rejected login (three in a row stop the
  run). A refused key is kept and the device waits for the next run,
  inside the grace period and after it; one that stays refused (the message
  says how to fetch a new one, with `--fetch-key -u <user> -p <hostname>`)
  leaves the reboot unconfirmed until the warning above. A key the device
  says has expired ("Credential Expired": the device is up) is renewed with
  the password, as anywhere else; if that fails, it doesn't count as a
  rejected login, and the device waits for the next run.
- **No password prompt:** `--reboot-pending` is meant for cron, so it never
  prompts for the password, in either phase, also at a terminal (as
  `--reboot-at-time` never does after its wait). It uses `PANOS_PASSWORD`,
  or the password `-p` asked for at the start. Without one, a key that would
  need it (refused, expired, missing) isn't replaced and the device is left
  for a later run (while a reboot is being confirmed, with the
  `--fetch-key -u <user> -p <hostname>` advice); that isn't counted as a
  rejected login.

**An unreachable device and the exit status:** before the reboot is
sent, a device that doesn't answer inside the window makes every run exit
`3` until it answers again, so a cron job set up to mail on a non-zero
status mails every five minutes. After the reboot is sent, runs exit `0`
while the device is away, until the one-hour grace period passes; then
the warning below and `3`. During the grace period, a run that lands while
the device is booting prints only its one `[*]` line; errors from those
runs show only with `--debug` or once the grace period is past. See "Exit
status" in section 5.

**Invoke it more often than the window is long** — a coarser cadence
than the window risks missing it entirely some days if the two don't
happen to line up (e.g. an hourly cron firing on the hour would never
catch a `02:17`-start window at all).

**With the example times above, an install's reboot can slip a day.**
`--automatic` starts at 02:00, as the default window (02:00–02:30) opens.
A device's marker is written only after its download and install have
finished, and devices are handled one at a time, so on install day a
marker can appear after 02:30. That device then waits for the next
night's window. Nothing is lost; to reboot the same night, run
`--automatic` early enough to finish before the window closes.

**HA pairs: don't list both peers in one `.devices`.** The script doesn't
know about high availability, so `--reboot-pending` would reboot both
peers one right after the other in the same window. Run the second peer
from its own directory instead, with its own `.devices`, its own two cron
entries, and its own `.env` with a different
`PANOS_AUTOMATIC_REBOOT_WINDOW_START` (only one `.env` is read, so it
needs the credentials too). Likewise, don't give both peers to one
`--reboot-at-time` run: it reboots every device at the same time.

#### Clearing a stuck marker

A marker that `--reboot-pending` can't confirm is never cleared on its
own, and while it exists `--automatic` skips that device. Either of these
warnings in the `--reboot-pending` output means it needs a person:

- `Reboot sent …h ago, still not confirmed on <version>` — the reboot was
  sent over an hour ago and the device hasn't shown that it rebooted into
  that version.
- `<hostname> rebooted but came back on <version>, not <expected>` — the
  device rebooted into another version; it may have reverted on boot.

Check the device by hand (`--show-pending <hostname>`, or `show system
info` on the device). Once it's in the state you want, delete the marker
in the directory the cron entries run in, when no `--reboot-pending` run
is handling that device (no `.automatic-lock-<hostname>` file):

```bash
rm .automatic-pending-reboot-<hostname>
```

`--automatic` then handles the device as usual on its next scheduled day.
If a version is still pending on the device, reboot it by hand.

---

## 9. Updating the Virtual Environment

### In-place upgrade

Pull the latest script changes, then upgrade dependencies in the existing venv:

```bash
git pull
source .venv/bin/activate
pip install -r requirements.txt --upgrade
deactivate
```

### Fresh venv

If the in-place upgrade runs into dependency conflicts, or the venv is broken (see section 1, "Is an existing venv broken?"), rebuild the venv from scratch:

```bash
deactivate 2>/dev/null || true
rm -rf .venv
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
deactivate
```

Existing `.env`, `.devices`, and `.apikey-*` files are untouched by either approach — they live outside `.venv/`.
