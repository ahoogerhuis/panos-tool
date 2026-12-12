# PAN-OS Tool — Automatic Maintenance Flows

Lifecycle diagrams for the two unattended-maintenance flags, `--automatic`
and `--reboot-pending` — see [setup.md](setup.md#unattended-automatic-maintenance---automatic----reboot-pending)
for the cron/`.env` setup. Each is a per-device loop; a device that hits a
`Skip`/`Next device` outcome just waits for the next invocation. Last, the
interactive `--yolo-next-hotfix`, which installs and reboots in one run.

## `--automatic` (daily)

```mermaid
flowchart TD
    A["Start: for each device"] --> LK{"acquire_automatic_lock<br/>(before the marker check)"}
    LK -->|fail| LK1(["Another --automatic or --reboot-pending<br/>run is handling this device — skip"]) --> Z0["Next device"]
    LK -->|"folder not writable"| LK2(["Device failed: Permission denied,<br/>the folder isn't writable"]) --> Z0
    LK -->|ok| B{"Marker file exists?"}
    B -->|yes| B1(["Skip — reboot already pending,<br/>waiting for --reboot-pending"]) --> Z["release_automatic_lock,<br/>next device"]
    B -->|no| C{"Today == PANOS_AUTOMATIC_WEEKDAY?"}
    C -->|no| C1(["Skip — nothing to do today"]) --> Z
    C -->|yes| D{"Reachable on :443?"}
    D -->|no| D1(["Skip device"]) --> Z
    D -->|yes| E{"Resolve API key<br/>(stored or fetch)"}
    E -->|fail| E1(["Skip device"]) --> Z
    E -->|ok| F["refresh_software_list<br/>(request system software check)"]
    F --> G["get_available_firmware<br/>(request system software info)"]
    G -->|fail| G1(["Skip device"]) --> Z
    G -->|ok| H["filter_malformed_versions<br/>warn + drop unparseable entries"]
    H --> I{"Current version known?"}
    I -->|no| I1(["Skip device"]) --> Z
    I -->|yes| HP{"PANOS_AUTOMATIC_HOP_MIN_HOTFIX set and<br/>find_hop_candidate finds a target?<br/>same major.minor, higher maintenance,<br/>hotfix >= N, baked; newest release, highest hotfix"}
    HP -->|"yes: log Hopping trains"| SP
    HP -->|no| J["find_install_candidate<br/>same major.minor.maintenance, hotfix > current:<br/>target = highest baked >= PANOS_AUTOMATIC_MIN_AGE_DAYS<br/>(released-on, UTC); newest_unbaked = highest above it"]
    J --> K{"Any newer hotfix?<br/>(target or newest_unbaked)"}
    K -->|no| L["Log: nothing newer"] --> P
    K -->|yes| M{"target found?"}
    M -->|"no, only newest_unbaked"| M1["Log: newest_unbaked found but not baked yet"] --> P
    M -->|"yes (if newest_unbaked: log it isn't baked, installing target)"| SP{"debug swm status: target<br/>already PENDING-CHANGE?"}
    SP -->|"yes: counted as installed,<br/>no download or install"| O3["installed_version = target"] --> P
    SP -->|no| KR{"check_key_remaining<br/>(PANOS_API_KEY_MIN_REMAINING)"}
    KR -->|refused| Z
    KR -->|ok| N{"Already downloaded?"}
    N -->|no| N1["download_firmware<br/>(poll job to completion)"] --> O
    N -->|yes| O["install_firmware<br/>(poll job to completion)"]
    O -->|fail| OP{"debug swm status: target<br/>PENDING-CHANGE after all?<br/>(a poll that ran out of time,<br/>a lost connection)"}
    OP -->|"yes: counted as done"| O2
    OP -->|no| O1["Log error"] --> P
    O -->|ok| O2["installed_version = target<br/>re-fetch version list"] --> P
    P["prune_hotfix_train<br/>same hotfix train only, keep<br/>PANOS_AUTOMATIC_KEEP_VERSIONS,<br/>protects just-installed + deletion_guard:<br/>running, base, every swm partition's version"]
    P --> PG{"deletion_guard: debug swm status read,<br/>software list's running version ==<br/>RUNNING-ACTIVE? (only if there is<br/>something to prune)"}
    PG -->|"no: log, device failed,<br/>nothing deleted"| Q
    PG -->|yes| PD["Delete the candidates<br/>the guard doesn't keep"] --> Q
    Q{"Install succeeded this run?"}
    Q -->|yes| Q1["mark_pending_reboot<br/>(empty marker: reboot owed)"] --> Z
    Q -->|no| Z
```

## `--reboot-pending` (frequent, two-phase)

```mermaid
flowchart TD
    A["Start: for each device"] --> B{"Marker file exists?"}
    B -->|no| B1(["Nothing to do"]) --> Z["Next device"]
    B -->|yes| C{"acquire_automatic_lock"}
    C -->|fail| C1(["Another invocation is<br/>handling this device — skip"]) --> Z
    C -->|"folder not writable"| C2(["Device failed: Permission denied,<br/>the folder isn't writable"]) --> Z
    C -->|ok| D["read_pending_reboot_state"]
    D --> E{"State recorded<br/>(sent_at + expected_version)?"}

    E -->|"yes (Phase 2)"| F{"Reachable + stored API key ok?<br/>(Invalid Credential or API Key Certificate<br/>Not Configured: key kept, no keygen;<br/>Credential Expired: renewed, a failure<br/>not counted towards the stop; never a prompt)"}
    F -->|yes| G["reboot_confirmed:<br/>show system info —<br/>sw-version == expected AND<br/>uptime has wrapped"]
    G -->|confirmed| G1["Clear marker"] --> R
    G -->|not confirmed| H{"Elapsed > 1h grace?<br/>(REBOOT_CONFIRMATION_GRACE_SECONDS)"}
    F -->|no| H
    H -->|yes| H1(["WARNING: unconfirmed, check<br/>manually — marker kept<br/>(names unreachable / no auth)"]) --> R
    H -->|no| H2(["Log: unreachable, no auth or<br/>not confirmed yet — check next run"]) --> R

    E -->|"no (Phase 1)"| I{"Within the current reboot window?<br/>(WINDOW_START / WINDOW_LENGTH)"}
    I -->|no| I1(["Log: wait for window"]) --> R
    I -->|yes| J{"Reachable + API key ok?"}
    J -->|no| J1(["Skip, retry next run"]) --> R
    J -->|yes| K["get_swm_status<br/>(debug swm status)"]
    K -->|fail| K1(["Skip, retry next run"]) --> R
    K -->|ok| L{"find_pending_change_version:<br/>PENDING-CHANGE partition?"}
    L -->|no| L1["Clear stale marker"] --> R
    L -->|yes| M["reboot_device<br/>(request restart system)"]
    M -->|success| M1["mark_pending_reboot<br/>sent_at=now,<br/>expected_version=pending"] --> R
    M -->|failure| R

    R["release_automatic_lock"] --> Z
```

## `--yolo-next-hotfix` (one run, one device at a time)

```mermaid
flowchart TD
    A["Start: for each device, in order"] --> LK{"acquire_automatic_lock<br/>(shared with --automatic and<br/>--reboot-pending)"}
    LK -->|"held by another run, or<br/>the folder isn't writable"| X
    LK -->|ok| B{"Reachable + API key ok?"}
    B -->|no| X(["Device failed — stop the run:<br/>later devices not started"])
    B -->|yes| C{"--refresh given?"}
    C -->|yes| C1{"refresh_software_list"}
    C1 -->|fail| X
    C1 -->|ok| D
    C -->|no| D["get_available_firmware<br/>(request system software info)"]
    D -->|fail| X
    D -->|ok| E{"find_next_hotfix:<br/>highest hotfix of the running<br/>maintenance release (no age check)"}
    E -->|none| E1(["Skip: no newer hotfix<br/>(not a failure)"]) --> Z["Next device"]
    E -->|found| F{"check_key_remaining<br/>(PANOS_API_KEY_MIN_REMAINING)"}
    F -->|refused| X
    F -->|ok| G{"Already downloaded?"}
    G -->|no| G1{"download_firmware"}
    G1 -->|fail| X
    G1 -->|ok| H
    G -->|yes| H{"install_firmware"}
    H -->|fail| X
    H -->|ok| I{"reboot_device"}
    I -->|fail| X
    I -->|ok| J{"wait_for_reboot, every 30 s:<br/>sw-version == target AND uptime wrapped?<br/>(no answer, Invalid Credential or API Key<br/>Certificate Not Configured = not back yet,<br/>no keygen; Credential Expired: renewed, a failure<br/>not counted towards the stop)"}
    J -->|"yes"| Z
    J -->|"back on another version, or<br/>PANOS_YOLO_NEXT_HOTFIX_WAIT ran out"| X
    Z -->|"release_automatic_lock;<br/>more devices"| A
    Z -->|"after the last one"| S["Summary: updated / no newer hotfix /<br/>failed / not started"]
    X -->|"release_automatic_lock<br/>(if taken)"| S
```
