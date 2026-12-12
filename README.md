# panos-tool

A command-line tool for managing PAN-OS firmware and GlobalProtect client software on Palo Alto firewalls via the XML API. Tested on PAN-OS 11.2, 12.1 and 12.2.

No Panorama support — written for environments with individual firewalls managed directly.

## What it does

**Firmware lifecycle**
- List downloaded versions, check for newer hotfixes (and download the one found: `--check-for-next-hotfix --download`), download, install, reboot
- Schedule a reboot at a specific time (`--reboot-at-time HH:MM`) — with or without a preceding install — or reboot straight after the same checks (`--reboot-at-time now`)
- Bulk delete: by exact version, by wildcard pattern, or by age threshold (`--delete-lt-version`)
- Show which version is staged to activate on the next reboot (`--show-pending`)
- Install the highest hotfix and reboot straight away, one device at a time, waiting for each to come back on it (`--yolo-next-hotfix`)
- Unattended maintenance mode (`--automatic` / `--reboot-pending`) for cron-based fleet upkeep

**GlobalProtect client**
- List available client versions, download, activate

**Utilities**
- Refresh the software catalog from Palo Alto's update servers
- Refresh licenses
- Fetch and cache API keys per device/user

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Authenticate with `-u`. Fetch an API key once (you're prompted for the password), then reuse it:

```bash
./panos-tool.py firewall.example.com --fetch-key -u admin
./panos-tool.py firewall.example.com --list-downloaded-versions -u admin
```

The key is stored per device and user in `.apikey-<hostname>@<user>` and used automatically whenever you pass the same `-u`, until it expires or is revoked. No password is kept on disk.

## Coming from an earlier version

Key files are named `.apikey-<hostname>@<user>`, with the hostname in lower case and without a trailing dot. Earlier versions named them `.apikey-<hostname>-<user>`, or kept the hostname as typed, upper case included; those files are no longer read. Delete the old `.apikey-*` files and run `--fetch-key` again. [setup.md](setup.md#6-api-keys) has the details: how to list the [old key file names](setup.md#upgrading-to-101-key-file-names) and the [files under an upper-case hostname](setup.md#upgrading-to-102-hostnames-in-lower-case), and what to do with a pending reboot marked under one.

## Usage

To leave off `-u`, put credentials in `.env`:

```bash
cp .env.sample .env
chmod 600 .env
# Edit .env — set PANOS_USERNAME and PANOS_PASSWORD

./panos-tool.py --list-downloaded-versions firewall.example.com
```

Runs against multiple devices with a comma-separated list or a `.devices` file:

```bash
./panos-tool.py --list-downloaded-versions fw1.example.com,fw2.example.com
./panos-tool.py --list-downloaded-versions --all-devices
```

**Before you change anything:** there is no dry run. Before deleting or installing, list what's on the device with `--list-downloaded-versions` and check what's staged for the next reboot with `--show-pending`.

Clean up old firmware in bulk:

```bash
./panos-tool.py firewall.example.com --delete-lt-version 11.2.13-h2 -u admin
./panos-tool.py firewall.example.com --delete-wc-version "11.2.7*" -u admin
```

The first deletes every downloaded version older than 11.2.13-h2, the second every version matching `11.2.7*`. The running version, base versions and every version `debug swm status` shows on a partition (the rollback, a pending version, maint) are skipped, and nothing is deleted on a device whose partition status can't be read or disagrees with its software list.

## Security notes

- API keys are sent via `X-PAN-KEY` header, not URL query parameters
- API key files (`.apikey-*`) are created at `0600`; they and `.env` are checked: a wider `.env` stops the script, a wider key file skips that device
- TLS verification is on by default; `--allow-unverified-tls` to opt out

## Documentation

See [setup.md](setup.md) for full setup instructions, credential resolution order, cron examples, and the `--automatic` maintenance workflow.

See [flows.md](flows.md) for lifecycle diagrams.

## Requirements

Python 3.10+, `requests`, `python-dotenv`, `defusedxml`. See `requirements.txt`.

## License

GPL-3.0 — see [LICENSE](LICENSE).

Not affiliated with or endorsed by Palo Alto Networks. PAN-OS and GlobalProtect are trademarks of Palo Alto Networks, Inc.
