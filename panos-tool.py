#!/usr/bin/env python3
"""
PanOS tool
Supports single device (CLI argument) or multiple devices (via .devices file).
Uses the PAN-OS XML API for firmware operations.

No Panorama support: the .devices file is populated by hand or by
another process.
"""

import requests
import urllib3
import xml.etree.ElementTree as ET  # used for ET.tostring (serialisation only)
try:
    import defusedxml.ElementTree as SafeET
    from defusedxml import DefusedXmlException
except ImportError:
    print("[ERROR] defusedxml is required — it protects XML parsing against malicious responses.")
    print("        Install the requirements: pip install -r requirements.txt")
    raise SystemExit(1)
import argparse
import sys
import getpass
import os
import re
import time
import datetime
import errno
import socket
import stat
import tempfile
import urllib.parse
import xml.dom.minidom
import fnmatch
import ipaddress
import importlib.metadata
import inspect
import contextlib
import io
from pathlib import Path
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None


__version__ = "1.0.8"

DEVICES_FILE = ".devices"
ENV_KEY = "panos-tool"
DEBUG = False
DEBUG_LOG: str | None = None  # path to debug log file, or None
VERIFY_TLS = True           # set to False via --allow-unverified-tls

MAX_CONSECUTIVE_AUTH_FAILURES = 3  # abort the run rather than lock out the fleet
_consecutive_auth_failures = 0

REBOOT_CONFIRMATION_GRACE_SECONDS = 3600  # warn, don't re-fire, past this age unconfirmed

AUTOMATIC_LOCK_MAX_AGE_SECONDS = 6 * 3600  # reclaim a lock this old even if its PID looks alive

# API key lifetime, from PANOS_API_KEY_LIFETIME and PANOS_API_KEY_MIN_REMAINING in
# minutes: None when no lifetime is set, so neither early renewal nor the minimum applies
API_KEY_LIFETIME_MINUTES: int | None = None
API_KEY_MIN_REMAINING_MINUTES = 60
# Device-changing actions, which need PANOS_API_KEY_MIN_REMAINING minutes left on the key
DEVICE_CHANGING_ACTIONS = {"--delete", "--delete-lt-version", "--delete-wc-version", "--yolo-delete-fw",
                           "--download", "--install", "--gp-download", "--gp-activate", "--automatic",
                           "--reboot-pending", "--reboot-at-time", "--yolo-next-hotfix"}

# Exit statuses: 0 when everything requested succeeded or was skipped by
# design; 1 when the run is refused before any device (bad .env permissions,
# missing defusedxml, invalid settings); 2 for usage errors (argparse);
# EXIT_DEVICE_FAILED when the run reached devices and at least one device's
# requested work failed, as recorded by device_failed().
EXIT_DEVICE_FAILED = 3
_device_work_failed = False


# ---------------------------------------------------------------------------
# Exit status
# ---------------------------------------------------------------------------

def device_failed(message: str | None = None) -> None:
    """Record that a device's requested work failed, so the run exits with
    EXIT_DEVICE_FAILED. Prints message (the existing one) first, if given."""
    global _device_work_failed
    if message is not None:
        print(message)
    _device_work_failed = True


# ---------------------------------------------------------------------------
# Debug helpers
# ---------------------------------------------------------------------------

def redact_key(key: str) -> str:
    if len(key) <= 12:
        return "***"
    return f"{key[:6]}{'*' * (len(key) - 12)}{key[-6:]}"


def dbg(label: str, content: str) -> None:
    global DEBUG_LOG
    if not DEBUG and not DEBUG_LOG:
        return
    def _redact(m):
        return m.group(1) + redact_key(m.group(2))
    redacted = re.sub(r"(key[=: ]+)([^\s&\"'<]+)", _redact, content)
    lines = []
    lines.append(f"\n  [DEBUG] {label}")
    lines.append(f"  {'─'*66}")
    for line in redacted.splitlines():
        lines.append(f"    {line}")
    lines.append(f"  {'─'*66}")
    block = "\n".join(lines)
    if DEBUG:
        print(block)
    if DEBUG_LOG:
        # Open with O_CREAT|O_APPEND and mode 0o600 so the file is never world-readable,
        # and O_NOFOLLOW so a symlink planted at the path is refused, not written through
        try:
            fd = os.open(DEBUG_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a") as f:
                os.fchmod(fd, 0o600)
                f.write(block + "\n")
        except OSError as e:
            print(f"[ERROR] Could not write {DEBUG_LOG} ({e.strerror or e}) — "
                  f"not logging the API dialogue for the rest of the run.")
            DEBUG_LOG = None


# ---------------------------------------------------------------------------
# Progress lines
# ---------------------------------------------------------------------------

PROGRESS_MAX_DOTS = 60    # dots on one progress line at most
MAX_LINE_LENGTH = 100     # a progress line, with its dots and its time, is never longer
_TIME_WIDTH = len(" (99h 59m)")
_progress: dict | None = None  # the open progress line, if any (progress_line())


def format_duration(seconds: float) -> str:
    """A measured time as progress and wait lines show it: 47s, 3m 10s, 1h 02m."""
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {s // 60 % 60:02d}m"


class _EndsProgressLine:
    """Stands in for sys.stdout and sys.stderr while a progress line is
    open, so that anything else printed, from anywhere (a lost connection,
    a refused request, a key renewal, a TLS error), first ends the line
    (end_progress_line()) instead of landing after its dots."""

    def __init__(self, stream):
        self.stream = stream

    def write(self, text):
        if text:
            end_progress_line()
        return self.stream.write(text)

    def __getattr__(self, name):
        return getattr(self.stream, name)


def progress_line(state, label: str) -> None:
    """Show one poll's result as label (e.g. "  [*] ... 37% (status: ACT)").
    If an open line has the same state, this adds a dot to it, flushed at
    once; a line holds at most PROGRESS_MAX_DOTS dots, fewer where
    MAX_LINE_LENGTH needs it, and a full one ends with the time so far and
    goes on in a new line, its label followed by "still". Otherwise the open
    line ends (end_progress_line()) and label starts a new one, left open.
    No carriage returns or cursor control, so a terminal, a pipe and a log
    file read the same. Under --debug, where each poll also prints its
    request and response, every poll prints label on a line of its own."""
    global _progress
    if DEBUG:
        print(label)
        return
    p = _progress
    if p is not None and p["state"] == state:
        if p["line_dots"] >= p["max_dots"]:
            line = p["label"] + " still"
            p["out"].write(f" ({format_duration(time.monotonic() - p['since'])})\n{line}")
            p["line_dots"] = 0
            p["max_dots"] = max(1, min(PROGRESS_MAX_DOTS, MAX_LINE_LENGTH - len(line) - 1 - _TIME_WIDTH))
        p["out"].write(" ." if p["line_dots"] == 0 else ".")
        p["out"].flush()
        p["line_dots"] += 1
        p["dots"] += 1
        return
    end_progress_line()
    out = sys.stdout
    while isinstance(out, _EndsProgressLine):
        out = out.stream
    out.write(label)
    out.flush()
    _progress = {"state": state, "label": label, "since": time.monotonic(), "dots": 0, "line_dots": 0,
                 "max_dots": max(1, min(PROGRESS_MAX_DOTS, MAX_LINE_LENGTH - len(label) - 1 - _TIME_WIDTH)),
                 "out": out, "stdout": sys.stdout, "stderr": sys.stderr}
    sys.stdout, sys.stderr = _EndsProgressLine(out), _EndsProgressLine(sys.stderr)
    _progress["guards"] = (sys.stdout, sys.stderr)


def end_progress_line() -> None:
    """End the open progress line, if any: with " (<time on its state>)" if
    it has dots. The one step that runs before anything else is printed:
    the poll loops call it when the state changes and whenever they end,
    and every other print goes through it (_EndsProgressLine)."""
    global _progress
    p, _progress = _progress, None
    if p is None:
        return
    if sys.stdout is p["guards"][0]:
        sys.stdout = p["stdout"]
    if sys.stderr is p["guards"][1]:
        sys.stderr = p["stderr"]
    p["out"].write(f" ({format_duration(time.monotonic() - p['since'])})\n" if p["dots"] else "\n")
    p["out"].flush()


# ---------------------------------------------------------------------------
# HTTPS API transport
# ---------------------------------------------------------------------------

def _debug_request(method: str, url: str, fields: dict, api_key: str | None = None) -> None:
    """Under --debug/--debug-log, show a request's fields, with the
    password and the X-PAN-KEY header redacted."""
    if DEBUG or DEBUG_LOG:
        safe = {k: "<redacted>" if k == "password" else v for k, v in fields.items()}
        if api_key:
            safe["X-PAN-KEY"] = redact_key(api_key)
        dbg(f"REQUEST {method:<4} →  {url}", "\n".join(f"{k}: {v}" for k, v in safe.items()))


def _debug_response(r: requests.Response) -> None:
    """Under --debug/--debug-log, show a response body, pretty-printed if
    it parses as XML, with any <key> redacted."""
    if DEBUG or DEBUG_LOG:
        try:
            parsed = SafeET.fromstring(r.text)
            raw = ET.tostring(parsed, encoding="unicode")
            pretty = xml.dom.minidom.parseString(raw).toprettyxml(indent="  ")
            # Remove the XML declaration line minidom adds
            pretty = "\n".join(l for l in pretty.splitlines() if l.strip() and not l.startswith("<?xml"))
        except Exception:
            pretty = r.text
        pretty = re.sub(r"(<key>)([^<]+)(</key>)",
                        lambda m: m.group(1) + redact_key(m.group(2)) + m.group(3), pretty)
        dbg(f"RESPONSE ←  HTTP {r.status_code}", pretty)


def _send_api_request(hostname: str, send, return_rejected: bool) -> requests.Response | None:
    """Send a request (send() makes the requests call) and handle what
    api_get() and api_post() share: a redirect is refused, an HTTP 403 is
    reported, and any other HTTP error or request exception prints why
    and returns None. A 403 then returns None too, unless return_rejected.
    A 403 for an expired key (classify_rejection()) is counted in _key_events."""
    global _key_events
    try:
        r = send()
        if 300 <= r.status_code < 400:
            print(f"  [ERROR] {hostname} answered HTTP {r.status_code}; redirects are refused.")
            return None
        if r.status_code == 403:
            print(f"  [ERROR] {hostname} refused the request (HTTP 403: {r.reason}).")
            if classify_rejection(rejection_msg(r)) == "expired":
                _key_events += 1
        else:
            r.raise_for_status()
    except requests.exceptions.SSLError:
        print(f"  [ERROR] TLS error connecting to {hostname} (certificate verification or handshake failed).")
        return None
    except requests.exceptions.ConnectionError:
        print(f"  [ERROR] Unable to connect to {hostname}.")
        return None
    except requests.exceptions.Timeout:
        print(f"  [ERROR] Connection to {hostname} timed out.")
        return None
    except requests.exceptions.InvalidHeader:
        # Its text holds the header's value, the API key: never printed
        print(f"  [ERROR] Request to {hostname} not sent: the API key can't be sent as a header.")
        return None
    except requests.exceptions.RequestException as e:
        print(f"  [ERROR] Request failed: {e}")
        return None
    _debug_response(r)
    if r.status_code == 403 and not return_rejected:
        return None
    return r


def api_get(hostname: str, params: dict, timeout: int = 30, api_key: str | None = None,
            return_rejected: bool = False, renew_expired: bool = True) -> requests.Response | None:
    """`api_key`, if given, is sent via the X-PAN-KEY header rather than a
    `key` query parameter, so it never ends up in the device's own URL-based
    access logs. An HTTP 403 (PAN-OS's answer to rejected credentials)
    returns None like any other failure, or the response itself with
    return_rejected=True, for callers that must tell it apart.

    API key expiry: a key replaced earlier in the run is sent as its
    replacement (_renewed_keys). If the device answers that the key has
    expired (classify_rejection()), renew_expired_key() replaces the key,
    at most once per device per run, and the request is sent once more
    with the new key. An expired
    key that couldn't be replaced is not sent again: None, without a
    request. renew_expired=False (the key check in resolve_api_key(), which
    handles an expired key itself) sends the key as given, once."""
    url = f"https://{hostname}/api/"
    api_key = current_api_key(api_key)
    if renew_expired and api_key in _dead_keys:
        return None
    # Build URL manually to avoid double-encoding of XML tags in cmd parameter
    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    full_url = f"{url}?{query}"
    while True:
        headers = {"X-PAN-KEY": api_key} if api_key else {}
        _debug_request("GET", url, params, api_key)
        r = _send_api_request(
            hostname,
            lambda: requests.get(full_url, headers=headers, verify=VERIFY_TLS, timeout=timeout,
                                 allow_redirects=False),
            True)
        if not (renew_expired and api_key and r is not None and r.status_code == 403
                and classify_rejection(rejection_msg(r)) == "expired"):
            break
        api_key = renew_expired_key(hostname, api_key)
        if api_key is None:
            break
    if r is not None and r.status_code == 403 and not return_rejected:
        return None
    return r


def api_post(hostname: str, data: dict, timeout: int = 30,
             return_rejected: bool = False) -> requests.Response | None:
    """An HTTP 403 (PAN-OS's answer to rejected credentials) returns None
    like any other failure, or the response itself with
    return_rejected=True, for callers that must tell it apart."""
    url = f"https://{hostname}/api/"
    _debug_request("POST", url, data)
    # Build body manually to avoid double-encoding of XML tags in cmd parameter
    body = urllib.parse.urlencode(data, quote_via=urllib.parse.quote)
    return _send_api_request(
        hostname,
        lambda: requests.post(url, data=body, verify=VERIFY_TLS, timeout=timeout,
                              headers={"Content-Type": "application/x-www-form-urlencoded"},
                              allow_redirects=False),
        return_rejected)


def parse_response(hostname: str, r: requests.Response) -> ET.Element | None:
    """Parse an API response body as XML. A body that isn't (a proxy error
    page, an HTML login page, a truncated reply), or that defusedxml refuses
    as unsafe (entity declarations, external references), prints an error
    and returns None, which callers treat like no response at all, rather
    than ending the whole run. Under --debug, api_get()/api_post() have
    already printed the raw body."""
    try:
        return SafeET.fromstring(r.text)
    except ET.ParseError:
        print(f"  [ERROR] Non-XML response from {hostname} (HTTP {r.status_code}).")
        return None
    except DefusedXmlException:
        print(f"  [ERROR] Unsafe XML refused from {hostname} (HTTP {r.status_code}).")
        return None


def element_text(el: ET.Element | None, default: str = "") -> str:
    """el's text, including text nested inside it: PAN-OS sometimes wraps
    a message or a job's details in <line> elements
    (<msg><line>version 12.2.4 not available for download</line></msg>),
    leaving the element's own text as whitespace. Returns default if el is
    None or holds no text."""
    if el is None:
        return default
    return " ".join(t.strip() for t in el.itertext() if t.strip()) or default


def response_msg(root: ET.Element, default: str = "Unknown error") -> str:
    """A response's <msg> text, including text nested inside it (see
    element_text()). Returns default if there is no <msg> or it holds no
    text."""
    return element_text(root.find(".//msg"), default)


def rejection_msg(r: requests.Response) -> str:
    """A rejected request's <msg> text, or "" if its body doesn't parse."""
    try:
        return response_msg(SafeET.fromstring(r.text), default="")
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# API key management
# ---------------------------------------------------------------------------

# A device's answers to a key it refuses, each an HTTP 403 with this <msg> (measured on PAN-OS 12.2):
# - a key that isn't valid, and a valid key while the device boots:
INVALID_CREDENTIAL = "API Error: Invalid Credential"
# - a valid key while a device with an API key certificate configured boots:
KEY_CERTIFICATE_NOT_CONFIGURED = "API Error: API Key Certificate Not Configured"
# - an expired key, from a device that is up, in one of two wordings:
#   <msg>API Error: Credential Expired: XXXX...XXXX has expired.</msg> (the key's first and last
#   four characters), seen on PAN-OS 12.2.4-h1, and
#   <msg>API Error: Invalid Credential - Credential expired.</msg>, seen on PAN-OS 12.2.4-h5.
#   Any message holding this phrase, in any case and anywhere, is an expired key (classify_rejection()).
CREDENTIAL_EXPIRED = "credential expired"
# The two a booting device answers. While a reboot is being confirmed (--reboot-pending's phase 2)
# and during --yolo-next-hotfix's wait, both mean "not back yet": the key is kept, with no keygen.
BOOT_REFUSALS = (INVALID_CREDENTIAL, KEY_CERTIFICATE_NOT_CONFIGURED)


def classify_rejection(msg: str, confirming: bool = False) -> str:
    """What a 403's <msg> (rejection_msg()) says about the key, the one
    rule for every place that handles one: "expired" if it contains
    CREDENTIAL_EXPIRED, in any case and anywhere, checked first, since one
    wording of it also starts with INVALID_CREDENTIAL; "refused" if it is
    exactly INVALID_CREDENTIAL, or, while a reboot is being confirmed
    (confirming), either of BOOT_REFUSALS; "other" for anything else (e.g.
    a role not allowed the request)."""
    if CREDENTIAL_EXPIRED in msg.lower():
        return "expired"
    if msg == INVALID_CREDENTIAL or (confirming and msg in BOOT_REFUSALS):
        return "refused"
    return "other"

_renewed_keys: dict[str, str] = {}   # old key -> the key that replaced it this run
_dead_keys: set[str] = set()         # expired keys that couldn't be replaced: never sent again
_renewed_mid_task: set[str] = set()  # devices whose key renew_expired_key() replaced this run
_key_sources: dict = {}              # hostname -> (username, password_fn, key file), from resolve_api_key()
_early_renewal_warned: set[str] = set()
_key_events = 0                      # expired-key answers and key renewals so far
DISCOVER_KEY_USERS = False           # no -u: a device may use a key stored for another user
OTHER_USER = False                   # -u names a user other than PANOS_USERNAME: PANOS_PASSWORD isn't theirs
_found_key_users: set[str] = set()   # devices using a key found that way, never renewed with a password
_found_key_announced: set[tuple[str, str]] = set()  # (device, user) whose "Using the stored key for" line is out


def apikey_file(hostname: str, username: str | None = None) -> str:
    """.apikey-<host>@<user>. A hostname never contains "@" (nor does its
    escaped form), so the host is everything before the first "@"."""
    safe_host = re.sub(r"[^\w\-.]", "_", hostname)
    if username:
        safe_user = re.sub(r"[^\w\-.]", "_", username)
        return f".apikey-{safe_host}@{safe_user}"
    return f".apikey-{safe_host}"


def find_stored_key_files(hostname: str) -> list[tuple[str, str]]:
    """(user, file) for each key stored for hostname in the working
    directory, whatever the user: regular files (not symlinks) named
    .apikey-<host>@<user>, with a non-empty user not ending in .stale.
    The user is the file's escaped form, and only ever shown."""
    prefix = f".apikey-{re.sub(r'[^\w\-.]', '_', hostname)}@"  # apikey_file()'s escaping
    found = []
    for name in sorted(os.listdir(".")):
        user = name[len(prefix):]
        if not name.startswith(prefix) or not user or user.endswith(".stale"):
            continue
        try:
            if not stat.S_ISREG(os.lstat(name).st_mode):
                continue
        except OSError:
            continue
        found.append((user, name))
    return found


def key_source(hostname: str, username: str | None, password_fn) -> tuple:
    """The user, password function and key file in effect for hostname: as
    resolve_api_key() recorded them, a found user's included, or the
    ones given if it hasn't resolved hostname's key."""
    return _key_sources.get(hostname, (username, password_fn, apikey_file(hostname, username)))


def renew_by_hand(hostname: str, password: str = "") -> str | None:
    """For a key the script doesn't renew itself, the advice; None for any
    other. That is a key found under another user: PANOS_PASSWORD and
    -p belong to PANOS_USERNAME. Hostname's key while a reboot is being
    confirmed, when it is refused ("Invalid Credential" or "API
    Key Certificate Not Configured") rather than expired, or missing:
    no key is fetched then (the caller passes no password). And, with no
    password (the caller's), the key of a -u user other than PANOS_USERNAME,
    whose password is never PANOS_PASSWORD."""
    user, password_fn = _key_sources.get(hostname, (None, None))[:2]
    if user is None or (hostname not in _found_key_users and not (confirming_reboot(password_fn) and not password)
                        and not (OTHER_USER and not password)):
        return None
    return f"fetch a new one with --fetch-key -u {user} -p {hostname}"


def _no_password() -> str:
    """The password function for a found user's key: there is none, and nothing is prompted for."""
    return ""


def confirming_reboot(password_fn) -> bool:
    """Whether password_fn is password_fn_for()'s "confirm" one, used while a
    reboot is being confirmed: --reboot-pending's phase 2 and
    --yolo-next-hotfix's wait. Then a key the device refuses with
    either of BOOT_REFUSALS, "API Error: Invalid Credential" or "API Error:
    API Key Certificate Not Configured" (what a booting device answers to a
    valid key for a minute or two), is kept, with no keygen, and so is
    a missing key; there is no early renewal by age. Only a key the device
    says has expired (classify_rejection()), which only a device that is up
    answers, is renewed with the password, and a renewal that fails
    doesn't count towards MAX_CONSECUTIVE_AUTH_FAILURES."""
    return getattr(password_fn, "confirming_reboot", False)


def password_fn_for(get_password, call: str = ""):
    """The password function a key resolution uses, chosen here only: for
    "confirm" (a reboot being confirmed, see confirming_reboot()),
    get_password marked as such; for
    "after-wait" (--reboot-at-time after its sleep), one that never
    prompts and holds the password known when this is called, before the
    sleep: PANOS_PASSWORD, -p's answer or an answer given at pre-flight; for
    "no-prompt" (--reboot-pending, a cron tool), one that never prompts,
    also at a terminal, and gives what is known (PANOS_PASSWORD or -p's
    answer, or nothing); for anything else, get_password, which may prompt
    at a terminal."""
    if call == "no-prompt":
        def _never_prompting() -> str:
            return get_password(prompt=False)
        return _never_prompting
    if call == "confirm":
        def _confirming_reboot() -> str:
            return get_password()
        _confirming_reboot.confirming_reboot = True
        return _confirming_reboot
    if call == "after-wait":
        known = get_password(prompt=False)

        def _known_before_the_wait() -> str:
            return known
        return _known_before_the_wait
    return get_password


def temp_file_beside(path: str, prefix: str) -> tuple[int, str]:
    """tempfile.mkstemp() in path's folder, for a write renamed over path.
    The rename needs the folder to be writable, whatever the file's
    own mode, so a folder the user can't write to fails with an OSError
    that says so ("Permission denied: the folder ... isn't writable"), and
    nothing is created."""
    folder = os.path.dirname(path) or "."
    try:
        return tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=folder)
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise OSError(e.errno, f"{e.strerror}: the folder {os.path.abspath(folder)} isn't writable", path) from None
        raise


def write_private_file(path: str, content: str, tmp_prefix: str) -> None:
    """Write content to path at mode 0600, atomically: into a
    temporary file in the same directory, created 0600 whatever the umask,
    then os.replace()d onto path, so an interrupt leaves the old file or the
    new one, never an empty or half-written one. A path that is a symlink or
    a directory is refused before anything is written, as O_NOFOLLOW refused
    it when the file was written in place: OSError, with the same strerror.
    So is an existing file the user can't write to (mode 0400, say), as
    opening it for writing refused it ("Permission denied"), rather than
    being replaced by the rename. The temporary file is
    <tmp_prefix>@<random>.tmp, which never reads as a key file or a marker
    (no hostname is empty or holds an "@"), and is removed if anything
    fails before the rename."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and stat.S_ISLNK(mode):
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
    if mode is not None and stat.S_ISDIR(mode):
        raise OSError(errno.EISDIR, os.strerror(errno.EISDIR), path)
    if mode is not None and not os.access(path, os.W_OK):
        raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
    fd, tmp_path = temp_file_beside(path, f"{tmp_prefix}@")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(fd, 0o600)
            f.write(content)
            f.flush()
            os.fsync(fd)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp_path)
        raise


def automatic_marker_file(hostname: str) -> str:
    """Per-device marker written by --automatic after a successful
    install, so --reboot-pending knows a reboot is owed. The marker only
    triggers a check — the device itself is always re-verified live as
    the source of truth, never the marker's mere existence."""
    safe_host = re.sub(r"[^\w\-.]", "_", hostname)
    return f".automatic-pending-reboot-{safe_host}"


def mark_pending_reboot(hostname: str, sent_at: datetime.datetime | None = None,
                         expected_version: str | None = None) -> None:
    """Create (or overwrite) hostname's --automatic marker at 0600,
    matching every other file this script creates (.apikey-*, debug.log)
    — the marker holds no secret, but there's no reason for it to be the
    one file that follows the process umask instead. It is written to a
    temporary file and renamed over the marker (write_private_file()),
    so a marker that pre-existed at a looser mode is replaced by a
    0600 one, and a marker that is a symlink or a directory, or that the
    user can't write to, is refused.

    With no arguments, marks "install done, reboot not yet attempted"
    (used by --automatic). With both sent_at and expected_version, marks
    "reboot sent, awaiting confirmation" (used by --reboot-pending right
    after firing the reboot) — read back by read_pending_reboot_state()."""
    path = automatic_marker_file(hostname)
    content = ""
    if sent_at is not None and expected_version is not None:
        content = f"sent_at={sent_at.isoformat()}\nexpected_version={expected_version}\n"
    write_private_file(path, content, ".automatic-pending-reboot-")


def read_pending_reboot_state(hostname: str) -> tuple[datetime.datetime, str] | None:
    """Return (sent_at, expected_version) if hostname's marker records a
    reboot that was already sent, or None if the marker is empty (install
    done, reboot not yet attempted), missing, or doesn't parse."""
    try:
        with open(automatic_marker_file(hostname)) as f:
            content = f.read()
    except OSError:
        return None
    sent_at = None
    expected_version = None
    for line in content.splitlines():
        if line.startswith("sent_at="):
            try:
                sent_at = datetime.datetime.fromisoformat(line[len("sent_at="):])
            except ValueError:
                return None
            if sent_at.tzinfo is None:
                # Written before markers carried an offset: naive local time
                sent_at = sent_at.astimezone()
        elif line.startswith("expected_version="):
            expected_version = line[len("expected_version="):]
    if sent_at is None or expected_version is None:
        return None
    return sent_at, expected_version


def automatic_lock_file(hostname: str) -> str:
    """Per-device lock shared by --automatic, --reboot-pending and
    --yolo-next-hotfix, guarding
    against two runs working on the same device at once: overlapping cron
    runs, or a run that takes longer than the interval between invocations."""
    safe_host = re.sub(r"[^\w\-.]", "_", hostname)
    return f".automatic-lock-{safe_host}"


def automatic_lock_is_stale(lock_path: str, st: os.stat_result) -> bool:
    """A lock is stale when the process whose PID it holds no longer exists
    on this host, or when it is older than AUTOMATIC_LOCK_MAX_AGE_SECONDS (a
    backstop for PID reuse and for a lock without a readable PID). A PID
    that exists keeps the lock alive however long its holder takes —
    including another user's process, which os.kill() refuses to signal
    with PermissionError."""
    if time.time() - st.st_mtime > AUTOMATIC_LOCK_MAX_AGE_SECONDS:
        return True
    try:
        with open(lock_path) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except (OSError, OverflowError):
        return False
    return False


class LockFolderNotWritable(OSError):
    """acquire_automatic_lock() couldn't create or reclaim the lock because
    the working folder isn't writable; its strerror says so ("Permission
    denied: the folder ... isn't writable")."""


def acquire_automatic_lock(hostname: str) -> bool:
    """Atomically acquire hostname's per-device lock, writing this
    process's PID into it. Returns True if acquired (caller must release
    with release_automatic_lock()) or False if another run holds it. A
    stale lock (see automatic_lock_is_stale()) — e.g. left behind by a
    process that crashed mid-install or mid-reboot — is reclaimed rather
    than honored forever, since nothing else will ever clear it otherwise.
    Reclaiming renames the stale lock aside first, so that of two
    processes judging it stale at once, only one gets the lock. A folder
    the user can't write to, where the lock can't be created or a stale
    one renamed aside, raises LockFolderNotWritable, with nothing created."""
    lock_path = automatic_lock_file(hostname)

    def _folder_not_writable(e: OSError) -> OSError:
        if e.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
            folder = os.path.dirname(lock_path) or "."
            return LockFolderNotWritable(e.errno, f"{e.strerror}: the folder {os.path.abspath(folder)} isn't writable",
                                         lock_path)
        return e

    def _try_create() -> bool:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            return False
        except OSError as e:
            refused = _folder_not_writable(e)
            if refused is e:
                raise
            raise refused from None
        with os.fdopen(fd, "w") as f:
            f.write(f"{os.getpid()}\n")
        return True

    if _try_create():
        return True
    try:
        judged = os.stat(lock_path)
    except OSError:
        return False
    if not automatic_lock_is_stale(lock_path, judged):
        return False
    # Rename rather than remove: of two processes reclaiming at once, only
    # one rename can take the stale file
    aside = f"{lock_path}.stale-{os.getpid()}-{os.urandom(4).hex()}"
    try:
        os.rename(lock_path, aside)
    except OSError as e:
        refused = _folder_not_writable(e)
        if refused is e:
            return False
        raise refused from None
    try:
        moved = os.stat(aside)
        if (moved.st_dev, moved.st_ino, moved.st_mtime_ns) != (judged.st_dev, judged.st_ino, judged.st_mtime_ns):
            # Another process reclaimed it first and this rename took its new
            # lock instead: put that back and leave the lock to it
            try:
                os.link(aside, lock_path)
            except OSError:
                pass
            return False
    finally:
        try:
            os.remove(aside)
        except OSError:
            pass
    return _try_create()


def release_automatic_lock(hostname: str) -> None:
    """Remove hostname's lock only if it still holds this process's PID. A
    lock reclaimed from this run (past the 6 h backstop) belongs to its new
    holder; a missing, unreadable or foreign lock is left alone, silently."""
    lock_path = automatic_lock_file(hostname)
    try:
        with open(lock_path) as f:
            if f.read().strip() != str(os.getpid()):
                return
        os.remove(lock_path)
    except (OSError, ValueError):
        pass


class ApiKeyFileRefused(Exception):
    """A stored .apikey-* file is readable beyond its owner, or holds
    something that isn't an API key. Distinct from "no stored key",
    so the device is skipped rather than re-keyed, which would overwrite the
    file and hide the problem."""


def load_stored_api_key(hostname: str, username: str | None = None, path: str | None = None) -> str | None:
    path = path or apikey_file(hostname, username)
    if os.path.exists(path):
        if os.stat(path).st_mode & 0o177:
            mode = oct(os.stat(path).st_mode & 0o777)
            print(f"  [ERROR] {path} has permissions {mode} — should be 600 or stricter.")
            print(f"          This file contains a live API key and is readable beyond its owner.")
            print(f"          Skipping this device until this is fixed. Run: chmod 600 {path}")
            raise ApiKeyFileRefused(path)
        try:
            with open(path) as f:
                key = f.read().strip()
        except UnicodeDecodeError:
            key = None
        # A key is one line of printable ASCII without spaces: anything else can't go in the X-PAN-KEY
        # header, and requests' error about it would print the whole value
        if key is None or (key and not re.fullmatch(r"[!-~]+", key)):
            print(f"  [ERROR] {path} holds something that isn't an API key.")
            print(f"          Skipping this device until this is fixed: fetch a new key with --fetch-key, "
                  f"or remove the file.")
            raise ApiKeyFileRefused(path)
        if key:
            return key
    return None


def save_api_key(hostname: str, api_key: str, username: str | None = None, for_this_run: bool = True) -> bool:
    """Store api_key in its key file at 0600. Returns whether it was stored.
    If it couldn't be, says so, and with for_this_run that the key is
    used for this run only."""
    path = apikey_file(hostname, username)
    # Written to a temporary file created 0600, never world-readable, and renamed into place, so an
    # interrupt never leaves an empty or half-written key file; a symlink or a directory at the path
    # is refused, not written through
    try:
        write_private_file(path, api_key, ".apikey-")
    except OSError as e:
        print(f"  [ERROR] Could not store the API key in {path} ({e.strerror or e})"
              + (" — using it for this run only." if for_this_run else "."))
        return False
    print(f"  [✓] API key saved to {path}")
    return True


def fetch_api_key(hostname: str, username: str, password: str, must_store: bool = False,
                  count_failure: bool = True) -> str | None:
    """Fetch a key for username with password (keygen) and store it. With
    must_store (--fetch-key, where storing is the point), a key that
    can't be stored is a failure: None. Otherwise it is used for this run.
    Without count_failure (renewing an expired key while a reboot is being
    confirmed), a rejected keygen doesn't count towards
    MAX_CONSECUTIVE_AUTH_FAILURES."""
    global _consecutive_auth_failures
    if not password and OTHER_USER:
        print(f"  [ERROR] No password for {username} (PANOS_PASSWORD is PANOS_USERNAME's): run --fetch-key -u "
              f"{username} -p {hostname} at a terminal — skipping.")
        return None
    if not password:
        print(f"  [ERROR] No password available to authenticate {username}@{hostname} — skipping.")
        return None
    print(f"  [*] Fetching API key for {username}@{hostname} ...")
    r = api_post(hostname, {"type": "keygen", "user": username, "password": password}, timeout=15,
                 return_rejected=True)
    if r is None:
        return None
    if r.status_code == 403:
        # Rejected credentials; the body's shape isn't known yet, so it's optional
        try:
            msg = response_msg(SafeET.fromstring(r.text), default="")
        except Exception:
            msg = None
        failed, msg = True, msg or r.reason or "HTTP 403"
    else:
        root = parse_response(hostname, r)
        if root is None:
            return None
        failed = root.attrib.get("status") != "success"
        msg = response_msg(root)
    if failed:
        print(f"  [ERROR] Authentication failed: {msg}")
        if not count_failure:
            return None
        _consecutive_auth_failures += 1
        if _consecutive_auth_failures >= MAX_CONSECUTIVE_AUTH_FAILURES:
            print(
                f"  [FATAL] {_consecutive_auth_failures} consecutive authentication "
                f"failures — aborting before this locks out the account across the "
                f"rest of the fleet. Check the username/password and try again."
            )
            sys.exit(EXIT_DEVICE_FAILED)
        return None
    api_key = root.findtext(".//key")
    if not api_key:
        print(f"  [ERROR] No API key found in response.")
        return None
    print(f"  [✓] API key retrieved for {username}.")
    _consecutive_auth_failures = 0
    if not save_api_key(hostname, api_key, username, for_this_run=not must_store) and must_store:
        return None
    return api_key


def current_api_key(api_key: str | None) -> str | None:
    """api_key, or the key that replaced it this run."""
    while api_key in _renewed_keys:
        api_key = _renewed_keys[api_key]
    return api_key


def api_key_age_seconds(path: str) -> float | None:
    """How long ago the key file at path was written (its modification
    time, which is when the script saved the key), or None without one."""
    try:
        return time.time() - os.stat(path).st_mtime
    except OSError:
        return None


def replace_api_key(hostname: str, username: str, password: str, old_key: str,
                    count_failure: bool = True) -> tuple[str | None, bool]:
    """Fetch a new key with the password (fetch_api_key() saves it in the
    key file), keep old_key in <file>.stale, as for a rejected key,
    and have api_get() send the new key wherever old_key is still held.
    Returns the new key, or None if it couldn't be fetched, and whether the
    old key was kept. count_failure as for fetch_api_key()."""
    global _key_events
    api_key = fetch_api_key(hostname, username, password, count_failure=count_failure)
    if not api_key:
        return None, False
    _key_events += 1
    if api_key != old_key:
        _renewed_keys.pop(api_key, None)
        _renewed_keys[old_key] = api_key
    path = apikey_file(hostname, username)
    try:
        write_private_file(f"{path}.stale", old_key, ".apikey-")  # as the key file itself
    except OSError as e:
        print(f"  [ERROR] Could not keep the old API key in {path}.stale ({e.strerror or e}).")
        return api_key, False
    return api_key, True


def renew_expired_key(hostname: str, old_key: str) -> str | None:
    """A request made while working on hostname got an expired-key 403.
    With a password, and if this run hasn't replaced hostname's key
    this way before, fetch a new key (the old one to <file>.stale) and
    return it, for the request to be repeated. Otherwise print why not and
    return None; the old key is then never sent again in this run."""
    username, password_fn, path = _key_sources.get(hostname, (None, None, apikey_file(hostname)))
    password = password_fn() if username is not None and hostname not in _renewed_mid_task else ""
    if hostname in _renewed_mid_task:
        print(f"  [ERROR] {hostname}: the API key expired again, after this run had already replaced it "
              f"once — not replacing it again.")
    elif advice := renew_by_hand(hostname, password):
        print(f"  [ERROR] {hostname}: the stored key for {username} in {path} has expired: {advice}.")
    elif not password:
        print(f"  [ERROR] {hostname}: the API key in {path} has expired, and there's no password to fetch "
              f"a new one — set PANOS_PASSWORD in .env or run --fetch-key.")
    else:
        api_key, kept = replace_api_key(hostname, username, password, old_key,
                                        count_failure=not confirming_reboot(password_fn))
        if api_key:
            _renewed_mid_task.add(hostname)
            kept_text = f", old key kept in {path}.stale" if kept else ""
            print(f"  [WARN] {hostname}: the API key in {path} expired during the run — fetched a new "
                  f"one{kept_text}; repeating the request.")
            return api_key
        print(f"  [ERROR] {hostname}: the API key in {path} has expired, and a new one couldn't be fetched.")
    _dead_keys.add(old_key)
    return None


def renew_old_api_key(hostname: str, username: str, password_fn, stored: str) -> str | None:
    """With PANOS_API_KEY_LIFETIME set, replace a stored key whose file is
    older than half the lifetime before any work on the device, if a
    password is available. Without one, warn once per device. Returns
    the new key, or None to carry on with the stored one."""
    path = key_source(hostname, username, password_fn)[2]
    age = api_key_age_seconds(path)
    if API_KEY_LIFETIME_MINUTES is None or age is None or age <= API_KEY_LIFETIME_MINUTES * 30:
        return None
    if confirming_reboot(password_fn):
        return None  # not while a reboot is being confirmed: the next run renews it
    old = f"stored API key is {int(age // 60)} min old (lifetime {API_KEY_LIFETIME_MINUTES} min)"
    password = password_fn()
    if not password:
        if hostname not in _early_renewal_warned:
            _early_renewal_warned.add(hostname)
            if advice := renew_by_hand(hostname, password):
                print(f"  [WARN] {hostname}: {old.replace('key is', f'key for {username} is', 1)} — "
                      f"using it; {advice} before it expires.")
            else:
                print(f"  [WARN] {hostname}: {old}, and there's no password to fetch a new one — using it. "
                      f"Set PANOS_PASSWORD in .env so the script can renew it.")
        return None
    print(f"  [*] {hostname}: {old} — fetching a new one.")
    api_key, kept = replace_api_key(hostname, username, password, stored)
    if not api_key:
        print(f"  [WARN] {hostname}: a new API key couldn't be fetched — using the stored one.")
        return None
    if kept:
        print(f"  [*] Old API key kept in {path}.stale.")
    return api_key


def check_key_remaining(hostname: str, username: str, password_fn, api_key: str, action: str) -> str | None:
    """Before a device-changing action, with PANOS_API_KEY_LIFETIME set:
    the key needs PANOS_API_KEY_MIN_REMAINING minutes left, the lifetime
    minus its file's age. If it hasn't, fetch a new one with the
    password (the old one to <file>.stale); without one, refuse the device
    (device_failed()). Returns the key to carry on with, or None if the
    device is refused."""
    if API_KEY_LIFETIME_MINUTES is None:
        return api_key
    username, password_fn, path = key_source(hostname, username, password_fn)
    age = api_key_age_seconds(path)
    if age is None:
        return api_key
    remaining = API_KEY_LIFETIME_MINUTES * 60 - age
    if remaining >= API_KEY_MIN_REMAINING_MINUTES * 60:
        return api_key
    left = (f"the API key has {max(0, int(remaining // 60))} min left, less than "
            f"PANOS_API_KEY_MIN_REMAINING ({API_KEY_MIN_REMAINING_MINUTES})")
    password = password_fn()
    if advice := renew_by_hand(hostname, password):
        device_failed(f"  [ERROR] {hostname}: {left} — not starting {action}. The stored key is for "
                      f"{username}: {advice}.\n")
        return None
    if not password:
        device_failed(f"  [ERROR] {hostname}: {left} — not starting {action}. Set PANOS_PASSWORD in .env "
                      f"so the script can renew it, or run --fetch-key.\n")
        return None
    print(f"  [*] {hostname}: {left} — fetching a new one before {action}.")
    new_key, kept = replace_api_key(hostname, username, password, current_api_key(api_key))
    if not new_key:
        device_failed(f"  [ERROR] {hostname}: a new API key couldn't be fetched — not starting {action}.\n")
        return None
    if kept:
        print(f"  [*] Old API key kept in {path}.stale.")
    return new_key


def resolve_api_key(hostname: str, username: str, password_fn, early_password_fn=None,
                    discover: bool = True) -> str | None:
    """Resolve an API key for the given username: use a stored key if one
    exists, otherwise fetch a fresh one via password_fn(). None if the
    stored key file is refused for its permissions, or if a rejected
    stored key can't be replaced.

    A stored key is checked first with one read-only request
    (type=version). If the device rejects it (HTTP 403 with <msg> "API
    Error: Invalid Credential", INVALID_CREDENTIAL), a new key is fetched
    with the password, and only once that works is the old key kept in
    <file>.stale. Without a password, or if the fetch fails, the file is
    left as it is and the device is skipped: a device that is booting
    rejects valid keys like this for a minute or two. The rejection itself
    doesn't count as an authentication failure. Any other 403 (e.g. a role not allowed that
    request) or other failure of that request leaves the file alone and
    uses the key. While a reboot is being confirmed (confirming_reboot()),
    "API Error: API Key Certificate Not Configured", the other answer a
    booting device gives, is treated as "Invalid Credential" is: the
    key is kept, with no keygen, and the device waits.

    An expired key (a <msg> holding "credential expired", in any case:
    classify_rejection()) is rejected the same way, with a warning that
    names the expiry. Before the check, a key file older than half of
    PANOS_API_KEY_LIFETIME is replaced if a password is available
    (renew_old_api_key(), which asks early_password_fn, by default
    password_fn). password_fn is kept for renewing hostname's key
    mid-task (renew_expired_key()).

    Without -u (DISCOVER_KEY_USERS) and with discover, if username has no
    key file for hostname, a key stored for one other user is used as that
    user, and never renewed: its password function returns nothing, and
    the messages say how to fetch a new one. Several are refused."""
    path = apikey_file(hostname, username)
    _found_key_users.discard(hostname)
    if discover and DISCOVER_KEY_USERS and not os.path.exists(path):
        found = find_stored_key_files(hostname)
        if len(found) > 1:
            print(f"  [ERROR] There are several stored keys for {hostname} "
                  f"({', '.join(user for user, _ in found)}): pick one with -u.")
            device_failed()  # a setup error, not a booting device: shown even in --reboot-pending's phase 2
            return None
        if found:
            username, path = found[0]
            password_fn = early_password_fn = _no_password
            if (hostname, username) not in _found_key_announced:
                _found_key_announced.add((hostname, username))
                print(f"  [*] Using the stored key for {username} ({path})")
            _found_key_users.add(hostname)
    _key_sources[hostname] = (username, password_fn, path)
    try:
        stored = load_stored_api_key(hostname, username, path)
    except ApiKeyFileRefused:
        return None
    if stored:
        renewed = renew_old_api_key(hostname, username, early_password_fn or password_fn, stored)
        if renewed:
            return renewed
        r = api_get(hostname, {"type": "version"}, timeout=15, api_key=stored, return_rejected=True,
                    renew_expired=False)
        if r is None or r.status_code != 403:
            print(f"  [*] Using stored API key from {path}")
            return stored
        msg = rejection_msg(r)
        # While a reboot is being confirmed, both boot wordings mean "not back yet"
        confirming = confirming_reboot(password_fn)
        kind = classify_rejection(msg, confirming)
        expired, refused = kind == "expired", kind == "refused"
        if not refused and not expired:
            print(f"  [WARN] {hostname} refused the key check (HTTP 403: {msg or r.reason}); "
                  f"keeping {path} and using the stored key.")
            return stored
        refusal = msg.removeprefix("API Error: ")  # "Invalid Credential" or "API Key Certificate Not Configured"
        # While a reboot is being confirmed, only an expired key is renewed
        password = "" if confirming and not expired else password_fn()
        if advice := renew_by_hand(hostname, password):
            if expired:
                print(f"  [WARN] {hostname}: the stored key for {username} in {path} has expired: {advice}; "
                      f"skipping this device.")
            else:
                print(f"  [WARN] {hostname} rejected the stored key for {username} in {path} (HTTP 403: {refusal}) "
                      f"— keeping it: a device that is booting does this for a minute or two. If "
                      f"it goes on, {advice}. Skipping this device.")
            return None
        if not password:
            if expired:
                print(f"  [WARN] {hostname}: the stored API key in {path} has expired. No password to fetch "
                      f"a new one — set PANOS_PASSWORD in .env or run --fetch-key; skipping this device.")
            else:
                print(f"  [WARN] {hostname} rejected the stored API key in {path} (HTTP 403: {refusal}) "
                      f"— keeping it: a device that is booting does this for a minute or two. No password to "
                      f"fetch a new key — skipping this device.")
            return None
        api_key, kept = replace_api_key(hostname, username, password, stored, count_failure=not confirming)
        if not api_key:
            if expired:
                print(f"  [WARN] {hostname}: the stored API key in {path} has expired, and a new one "
                      f"couldn't be fetched — keeping {path}.")
            else:
                print(f"  [WARN] {hostname} rejected the stored API key and a new one couldn't be fetched — "
                      f"keeping {path}.")
            return None
        if not kept:
            return api_key
        if expired:
            print(f"  [WARN] {hostname}: the stored API key in {path} has expired. Fetched a new one, "
                  f"old key kept in {path}.stale.")
        else:
            print(f"  [WARN] Stored API key in {path} was rejected by {hostname} (HTTP 403); "
                  f"fetched a new one, old key kept in {path}.stale.")
        return api_key
    # No usable stored key — fall back to fetching for the provided username (never while a reboot is being
    # confirmed)
    password = "" if confirming_reboot(password_fn) else password_fn()
    if advice := renew_by_hand(hostname, password):
        print(f"  [ERROR] No stored API key for {username} in {path}: {advice.replace('a new one', 'one', 1)}. "
              f"Skipping this device.")
        return None
    if not password:
        print(f"  [ERROR] No stored API key in {apikey_file(hostname, username)} and no password "
              f"given — can't authenticate {hostname}.")
        return None
    return fetch_api_key(hostname, username, password)


# ---------------------------------------------------------------------------
# Firmware operations
# ---------------------------------------------------------------------------

def _parse_firmware_entries(root) -> list[dict]:
    """Parse <sw-updates><versions><entry> elements from a software info XML
    response into a deduplicated list of version dicts, unfiltered by
    downloaded status."""
    versions = []
    for entry in root.findall(".//sw-updates/versions/entry"):
        # PAN-OS sometimes returns the literal string "(null)" instead of an
        # empty/missing element for filename and size — treat it as missing.
        raw_filename = entry.findtext("filename")
        raw_size = entry.findtext("size")
        info = {
            "version":      entry.findtext("version") or "N/A",
            "filename":     "" if raw_filename in (None, "", "(null)") else raw_filename,
            "size":         "0" if raw_size in (None, "", "(null)") else raw_size,
            "downloaded":   entry.findtext("downloaded") or "no",
            "current":      entry.findtext("current") or "no",
            "latest":       entry.findtext("latest") or "no",
            "release-type": entry.findtext("release-type") or "",
            "released":     entry.findtext("released-on") or "",
        }
        versions.append(info)
    # Deduplicate — PAN-OS sometimes returns duplicate entries in the XML response
    seen = set()
    return [v for v in versions if not (v["version"] in seen or seen.add(v["version"]))]


def get_downloaded_firmware(hostname: str, api_key: str) -> list[dict] | None:
    params = {
        "type": "op",
        "cmd": "<request><system><software><info></info></software></system></request>",
    }
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return None
    root = parse_response(hostname, r)
    if root is None:
        return None
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] API query failed: {msg}")
        return None
    return [v for v in _parse_firmware_entries(root) if v["downloaded"].lower() == "yes"]


def get_available_firmware(hostname: str, api_key: str) -> list[dict] | None:
    """Like get_downloaded_firmware(), but returns every version PAN-OS
    reports, including ones not yet downloaded — used to check for a newer
    hotfix that hasn't been pulled down yet."""
    params = {
        "type": "op",
        "cmd": "<request><system><software><info></info></software></system></request>",
    }
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return None
    root = parse_response(hostname, r)
    if root is None:
        return None
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] API query failed: {msg}")
        return None
    return _parse_firmware_entries(root)


def format_size(size_str: str) -> str:
    try:
        mb = int(size_str)
    except (ValueError, TypeError):
        return size_str
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{mb} MB"


def is_base_version(version: str, versions: list[dict]) -> bool:
    return any(v["version"] == version and v["release-type"].lower() == "base" for v in versions)


def has_dependents_of_base(base_version: str, versions: list[dict]) -> list[str]:
    parts = base_version.split(".")
    if len(parts) < 2:
        return []
    series = f"{parts[0]}.{parts[1]}."
    return [v["version"] for v in versions
            if v["version"] != base_version and v["version"].startswith(series)]


DELETE_ATTEMPTS = 3  # delete calls per version at most, while the device still lists it after a success answer


def delete_firmware(hostname: str, api_key: str, version: str) -> bool:
    """Delete one version and check that it's gone. PAN-OS can answer a
    delete with success and still list the version as downloaded (deleting
    an image pushed from Panorama sometimes takes two rounds), so after each
    success answer the software info is read again, with the same request
    as get_downloaded_firmware(). Still listed (downloaded): the delete is
    sent again, DELETE_ATTEMPTS calls in all. True once the version is no
    longer listed, with the number of calls on the success line when it took
    more than one. False when PAN-OS answers a delete with an error (not
    retried), when no answer comes, when the version is still listed after
    the last call, or when the software info can't be read afterwards (then
    no further delete is sent)."""
    params = {
        "type": "op",
        "cmd": f"<delete><software><version>{version}</version></software></delete>",
    }
    for attempt in range(1, DELETE_ATTEMPTS + 1):
        r = api_get(hostname, params, timeout=30, api_key=api_key)
        if r is None:
            return False
        root = parse_response(hostname, r)
        if root is None:
            return False
        if root.attrib.get("status") != "success":
            msg = response_msg(root)
            print(f"    [ERROR] Delete failed for {version}: {msg}")
            return False
        listed = get_downloaded_firmware(hostname, api_key)
        if listed is None:
            print(f"    [✗] PAN-OS {version} deleted, but could not confirm: the software list couldn't be "
                  f"read afterwards.")
            return False
        if not any(v["version"] == version for v in listed):
            print(f"    [✓] Successfully deleted PAN-OS {version}" + (f" ({attempt} attempts)" if attempt > 1 else ""))
            return True
    print(f"    [✗] The device still lists PAN-OS {version} after {DELETE_ATTEMPTS} deletes — not deleted.")
    return False


def deletion_guard(hostname: str, api_key: str,
                   versions: list[dict]) -> tuple[dict[str, list[str]], str] | None:
    """The one rule of every delete path: --delete, --delete-lt-version,
    --delete-wc-version, --yolo-delete-fw and --automatic's prune. Reads debug
    swm status and returns the versions none of them deletes, each with why
    ("running", "other partition sysroot1", "pending", "maint", "base"), and
    the swm status text. Kept: base versions in versions (the software list),
    the running version, and the version in every partition row: another
    system partition (the image the device ran before, the rollback), a version
    installed and waiting for a reboot (PAN-OS accepts deleting it and leaves a
    pending change with no image), and maint. None, with the device failed and
    nothing deleted, when the partition status can't be read, or when the
    software list marks nothing as running or disagrees with the RUNNING-ACTIVE
    partition."""
    swm_status = get_swm_status(hostname, api_key)
    if swm_status is None:
        device_failed(f"  [SKIP] Could not read the partition status — not deleting anything on "
                      f"this device.\n")
        return None
    rows = parse_swm_status_rows(swm_status)
    current_version = next((v["version"] for v in versions if v["current"].lower() == "yes"), None)
    running = [version for _, state, version in rows if state == "RUNNING-ACTIVE"]
    if current_version is None or running != [current_version]:
        device_failed(f"  [WARNING] The software list says {current_version or 'nothing'} is running, "
                      f"but debug swm status says {', '.join(str(v) for v in running) or 'nothing'} — "
                      f"not deleting anything on this device.\n")
        return None
    pending_version = find_pending_change_version(swm_status)
    kept: dict[str, list[str]] = {}
    kept.setdefault(current_version, []).append("running")
    for name, state, version in rows:
        if version and name.startswith("sysroot") and state != "RUNNING-ACTIVE":
            kept.setdefault(version, []).append(f"other partition {name}")
    if pending_version:
        kept.setdefault(pending_version, []).append("pending")
    for name, _, version in rows:
        if version and not name.startswith("sysroot"):
            kept.setdefault(version, []).append(name if name == "maint" else f"partition {name}")
    for v in versions:
        if v["release-type"].lower() == "base":
            kept.setdefault(v["version"], []).append("base")
    return kept, swm_status


def base_in_use(base_version: str, kept: dict[str, list[str]]) -> str | None:
    """Why base_version is in use on the device, or None: a version that
    deletion_guard() keeps for a partition row (running, pending, other
    partition, maint) is in its release, the same major.minor series as
    has_dependents_of_base() uses (12.2.2's release is every 12.2.x). E.g.
    "running 12.2.4-h5 is in its release"."""
    parts = base_version.split(".")
    if len(parts) < 2:
        return None
    series = f"{parts[0]}.{parts[1]}."
    for version, reasons in sorted(kept.items()):
        rows = [r for r in reasons if r != "base"]
        if version != base_version and version.startswith(series) and rows:
            why = next((r for r in ("running", "pending") if r in rows), rows[0])
            return f"{why} {version} is in its release"
    return None


def process_deletion_candidates(hostname: str, api_key: str, candidates: list[str],
                                 versions: list[dict], downloaded_versions: set[str],
                                 kept: dict[str, list[str]], explicit: bool = False,
                                 matched: bool = False) -> tuple[int, int, int]:
    """Delete each candidate version, except one deletion_guard() keeps (kept)
    or that isn't downloaded, saying why it skips it. With explicit
    (--delete, which names its versions), a base version is deleted when it
    is unused: no partition row's version is in its release (base_in_use())
    and no downloaded version (versions) depends on it. With matched
    (--delete-lt-version and --delete-wc-version, whose candidates are every
    downloaded version that matches, base versions included), a kept base
    version is skipped for one reason: running, pending or its partition
    when it has one, otherwise base, with how to remove it. Returns
    (succeeded, failed, skipped) counts."""
    succeeded, failed, skipped = 0, 0, 0
    for version in candidates:
        reasons = kept.get(version, [])
        if matched and "base" in reasons and len(reasons) > 1:
            reasons = [r for r in reasons if r != "base"]
        if "running" in reasons:
            print(f"    [SKIP] {version} is the currently running version — cannot delete.")
            skipped += 1
        elif "pending" in reasons:
            print(f"    [SKIP] {version} is installed and waiting for a reboot — not deleting it.")
            skipped += 1
        elif version not in downloaded_versions:
            print(f"    [SKIP] {version} is not present on this device.")
            skipped += 1
        elif reasons == ["base"] and explicit and (use := base_in_use(version, kept)):
            print(f"    [SKIP] {version} is a base version in use ({use}) — not deleting it.")
            skipped += 1
        elif reasons == ["base"] and matched:
            print(f"    [SKIP] {version} is kept (base) — not deleting it; remove it with "
                  f"--delete {version} if nothing uses it.")
            skipped += 1
        elif reasons == ["base"] and (dependents := has_dependents_of_base(version, versions)):
            print(f"    [SKIP] {version} is a base version required by: {', '.join(dependents)} — delete dependents first.")
            skipped += 1
        elif reasons and not (explicit and reasons == ["base"]):
            print(f"    [SKIP] {version} is kept ({', '.join(reasons)}) — not deleting it.")
            skipped += 1
        elif delete_firmware(hostname, api_key, version):
            succeeded += 1
        else:
            failed += 1
    return succeeded, failed, skipped


def prune_hotfix_train(hostname: str, api_key: str, versions: list[dict],
                        current_version: str, keep_count: int,
                        protect_version: str | None = None) -> None:
    """For --automatic: delete downloaded versions in current_version's
    exact hotfix train (same major.minor.maintenance, not the whole
    major.minor family) beyond the keep_count most recent. What
    deletion_guard() keeps is never deleted, so a base version
    (release-type Base) and the versions on the device's partitions are kept
    in addition to keep_count, and nothing is pruned when the partition
    status can't be read or disagrees with the software list. A maintenance
    release of another type (e.g. 12.2.4, Feature) is pruned like its
    hotfixes. protect_version additionally shields a version this run just
    installed but hasn't rebooted into yet, since its `current` flag won't
    flip until reboot: when it is beyond keep_count it is skipped as waiting
    for a reboot, and when it is the only candidate the partition status
    isn't read."""
    try:
        current_triple = parse_version(current_version)[:3]
    except ValueError:
        return
    downloaded_versions = {v["version"] for v in versions if v["downloaded"].lower() == "yes"}
    train = []
    for version in downloaded_versions:
        try:
            if parse_version(version)[:3] != current_triple:
                continue
        except ValueError:
            continue
        train.append(version)
    train.sort(key=parse_version)
    if len(train) <= keep_count:
        return
    candidates = train[:-keep_count]
    if not candidates:
        return
    major, minor, maint = current_triple
    print(f"  [*] Pruning hotfix train {major}.{minor}.{maint} — keeping "
          f"{keep_count} most recent, {len(candidates)} candidate(s) for deletion.")
    if candidates == [protect_version]:
        kept: dict[str, list[str]] = {}
    else:
        guard = deletion_guard(hostname, api_key, versions)
        if guard is None:
            return
        kept = guard[0]
    if protect_version in candidates:
        kept[protect_version] = ["pending"]
    succeeded, failed, skipped = process_deletion_candidates(
        hostname, api_key, candidates, versions, downloaded_versions, kept
    )
    print(f"  Pruning complete — Succeeded: {succeeded}  Failed: {failed}  Skipped: {skipped}")
    if failed:
        device_failed()


def refresh_software_list(hostname: str, api_key: str) -> bool:
    params = {
        "type": "op",
        "cmd": "<request><system><software><check></check></software></system></request>",
    }
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Refresh failed: {msg}")
        return False
    print(f"  [✓] Software list refreshed successfully")
    return True


def _poll_firmware_job(hostname: str, api_key: str, job_id: str, *, max_attempts: int,
                        interval: float, show_loading_transition: bool = False) -> tuple[str, str]:
    """Poll a PAN-OS job until it finishes or the attempt budget runs out.

    Returns ("ok", ""), ("failed", details), or ("timeout", ""). Only prints
    progress/connection-retry lines — the caller prints its own
    action-specific success/failure/timeout message. A poll the device
    refuses (HTTP 403, e.g. an expired key that couldn't be replaced)
    is not a lost connection: it prints why polling stops and returns
    ("stopped", "").

    Progress goes through progress_line(): a poll with the same percentage
    and status as the one before adds a dot to the open line. However the
    polling ends, the line is ended (end_progress_line()) before anything
    else is printed.

    show_loading_transition prints a distinct message when progress resets
    from 99% to 0% (seen during download, when the file moves into the
    software manager) instead of a plain "0% (status: ...)" line."""
    prev_progress = "?"
    for attempt in range(max_attempts):
        time.sleep(interval)
        poll_params = {
            "type": "op",
            "cmd": f"<show><jobs><id>{job_id}</id></jobs></show>",
        }
        pr = api_get(hostname, poll_params, timeout=30, api_key=api_key, return_rejected=True)
        if pr is None:
            print(f"  [WARNING] Lost connection while polling job {job_id} — retrying ...")
            continue
        if pr.status_code == 403:
            end_progress_line()
            if classify_rejection(rejection_msg(pr)) == "expired":
                print(f"  [ERROR] {hostname}: the API key expired during job {job_id}; the device may still "
                      f"be running it — check with --show-pending.")
            else:
                print(f"  [ERROR] {hostname} refused the poll of job {job_id} (HTTP 403); the device may "
                      f"still be running it — check with --show-pending.")
            return "stopped", ""
        proot = parse_response(hostname, pr)
        if proot is None:
            continue
        # XML API returns structured fields under <result><job>
        job_el   = proot.find(".//job")
        status   = (job_el.findtext("status")   or "").strip() if job_el is not None else ""
        result   = (job_el.findtext("result")   or "").strip() if job_el is not None else ""
        progress = (job_el.findtext("progress") or "?").strip() if job_el is not None else "?"
        details  = element_text(job_el.find("details")) if job_el is not None else ""
        if status == "FIN":
            end_progress_line()
            if result == "OK":
                return "ok", ""
            return "failed", (details or result or "Unknown error")
        if show_loading_transition and progress == "0" and prev_progress == "99":
            progress_line((progress, status), f"  [*] ... loading into software manager (status: {status})")
        else:
            progress_line((progress, status), f"  [*] ... {progress}% (status: {status})")
        prev_progress = progress
    end_progress_line()
    return "timeout", ""


def download_firmware(hostname: str, api_key: str, version: str) -> bool:
    """Download a specific PAN-OS version to the device and poll for job completion."""
    params = {
        "type": "op",
        "cmd": f"<request><system><software><download><version>{version}</version></download></software></system></request>",
    }
    print(f"  [*] Requesting download of PAN-OS {version} ...")
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Download request failed: {msg}")
        return False

    job_id = root.findtext(".//job")
    if not job_id:
        print(f"  [ERROR] No job ID returned for download request.")
        return False
    if not job_id.strip().isdigit():
        print(f"  [ERROR] Invalid job ID returned: {job_id!r}")
        return False

    print(f"  [*] Download job {job_id} started — polling for completion ...")
    outcome, details = _poll_firmware_job(
        hostname, api_key, job_id, max_attempts=120, interval=5, show_loading_transition=True
    )
    if outcome == "ok":
        print(f"  [\u2713] PAN-OS {version} downloaded successfully.")
        return True
    if outcome == "timeout":
        print(f"  [ERROR] Download job {job_id} timed out after polling.")
    elif outcome == "failed":
        print(f"  [ERROR] Download job failed: {details}")
    return False



def install_firmware(hostname: str, api_key: str, version: str) -> bool:
    """Install a specific PAN-OS version on the device. Version must already be downloaded."""
    params = {
        "type": "op",
        "cmd": f"<request><system><software><install><version>{version}</version></install></software></system></request>",
    }
    print(f"  [*] Requesting install of PAN-OS {version} ...")
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Install request failed: {msg}")
        return False

    job_id = root.findtext(".//job")
    if not job_id:
        print(f"  [ERROR] No job ID returned for install request.")
        return False
    if not job_id.strip().isdigit():
        print(f"  [ERROR] Invalid job ID returned: {job_id!r}")
        return False

    print(f"  [*] Install job {job_id} started — polling for completion ...")
    # Progress can decrease during install — always show current value
    outcome, details = _poll_firmware_job(hostname, api_key, job_id, max_attempts=180, interval=10)
    if outcome == "ok":
        print(f"  [\u2713] PAN-OS {version} installed successfully. Reboot to activate.")
        return True
    if outcome == "timeout":
        print(f"  [ERROR] Install job {job_id} timed out after polling.")
    elif outcome == "failed":
        print(f"  [ERROR] Install job failed: {details}")
    return False


def reboot_device(hostname: str, api_key: str) -> bool:
    """Initiate a reboot of the device via the XML API.

    A PAN-OS reboot takes minutes, not seconds — the device answers this
    call normally before it starts shutting anything down, so a dropped
    connection here means something went wrong (auth, network), not that
    the reboot happened too fast to see.

    Once the request is confirmed accepted, does one quick TCP:443 check as
    corroborating evidence — informational only. Port 443 typically answers
    for a few seconds more and is gone within 5-10s, so the check (after 3s)
    may see either state, and both are normal. Kept short (~5s) so it
    doesn't meaningfully slow down rebooting many devices in sequence."""
    params = {
        "type": "op",
        "cmd": "<request><restart><system></system></restart></request>",
    }
    print(f"  [*] Sending reboot request ...")
    r = api_get(hostname, params, timeout=15, api_key=api_key, return_rejected=True)
    if r is None:
        print(f"  [ERROR] No response to reboot request — could not confirm the device is rebooting.")
        return False
    if r.status_code == 403:
        print(f"  [ERROR] The reboot request was refused (HTTP 403) — the device is not rebooting.")
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Reboot request failed: {msg}")
        return False
    print(f"  [✓] Reboot initiated — firewall is restarting.")

    time.sleep(3)
    if check_host_reachable(hostname, timeout=2):
        print(f"  [*] {hostname} still reachable on port 443 — normal this early, a PAN-OS reboot takes 5-10 minutes (10-15 after an upgrade or downgrade).")
    else:
        print(f"  [✓] {hostname} is already unreachable on port 443 — reboot confirmed.")
    return True


def get_swm_status(hostname: str, api_key: str) -> str | None:
    """Query partition status via the `debug swm status` op command.
    Returns the raw plain-text table from the response, or None on failure."""
    params = {
        "type": "op",
        "cmd": "<debug><swm><status/></swm></debug>",
    }
    r = api_get(hostname, params, timeout=15, api_key=api_key)
    if r is None:
        return None
    root = parse_response(hostname, r)
    if root is None:
        return None
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Could not retrieve swm status: {msg}")
        return None
    return root.findtext(".//result") or ""


def find_pending_change_version(swm_status_text: str) -> str | None:
    """Parse `debug swm status` output for a partition in state
    PENDING-CHANGE and return its version, or None if none is staged."""
    for line in swm_status_text.splitlines():
        if "PENDING-CHANGE" in line:
            match = re.search(r'\d+\.\d+\.\d+(?:-h\d{1,2})?', line)
            if match:
                return match.group(0)
    return None


def find_pending_change_without_image(swm_status_text: str) -> str | None:
    """Parse `debug swm status` output for a partition in state
    PENDING-CHANGE with no version behind it (PAN-OS shows "None", as after
    the pending image is deleted) and return the partition's name, or None
    if there is none. find_pending_change_version() returns None for that
    state, so callers treat it as nothing to reboot into; this lets them
    say so instead of reporting that nothing is pending."""
    for line in swm_status_text.splitlines():
        fields = line.split()
        if "PENDING-CHANGE" in fields and not re.search(r'\d+\.\d+\.\d+', line):
            return fields[0]
    return None


def parse_swm_status_rows(swm_status_text: str) -> list[tuple[str, str, str | None]]:
    """Parse `debug swm status` output into (name, state, version) rows, one
    per partition line (sysroot0, sysroot1, maint, ...). A row with no
    version behind it, as PAN-OS's "None", has version None. The header and
    the separator line are skipped."""
    rows = []
    for line in swm_status_text.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] == "Partition" or set(line.strip()) <= {"-"}:
            continue
        match = re.search(r'\d+\.\d+\.\d+(?:-h\d{1,2})?', line)
        rows.append((fields[0], fields[1], match.group(0) if match else None))
    return rows


def pending_change_without_image_warning(partition: str) -> str:
    return (f"[WARNING] The device reports a pending change on {partition} with no image "
            f"behind it; what a reboot does in this state is unverified.")


def get_system_info(hostname: str, api_key: str, renew_expired: bool = True) -> dict | None:
    """Query `show system info` for the currently running software
    version and uptime, used by --reboot-pending to confirm a device
    actually rebooted rather than trusting reboot_device()'s "request
    accepted" alone. XML shape (a <system> element with named children
    including <sw-version> and <uptime>) verified via --debug against a
    real PA-440 on PAN-OS 12.1.10. renew_expired=False
    never replaces an expired key (api_get())."""
    params = {
        "type": "op",
        "cmd": "<show><system><info></info></system></show>",
    }
    r = api_get(hostname, params, timeout=15, api_key=api_key, renew_expired=renew_expired)
    if r is None:
        return None
    root = parse_response(hostname, r)
    if root is None:
        return None
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Could not retrieve system info: {msg}")
        return None
    return {
        "sw-version": root.findtext(".//sw-version") or "",
        "uptime": root.findtext(".//uptime") or "",
    }


def parse_uptime(uptime_str: str) -> int | None:
    """Parse PAN-OS's `show system info` uptime string ("5 days,
    7:15:50", or just "7:15:50" for under a day) into total seconds.
    Returns None on anything that doesn't match, rather than raising —
    an unparseable uptime should mean "can't confirm a reboot happened,"
    not crash the caller."""
    match = re.match(r'^(?:(\d+)\s+days?,\s+)?(\d{1,2}):(\d{2}):(\d{2})$', uptime_str.strip())
    if not match:
        return None
    days, hours, minutes, seconds = match.groups()
    return (int(days) if days else 0) * 86400 + int(hours) * 3600 + int(minutes) * 60 + int(seconds)


def reboot_confirmed(hostname: str, api_key: str, expected_version: str,
                      sent_at: datetime.datetime) -> bool:
    """True if the device has confirmed rebooting into expected_version
    since sent_at: sw-version matches AND uptime has "wrapped" — the
    reported uptime is less than the time elapsed since the reboot was
    sent, which can only happen if the device's uptime counter reset
    sometime after that, i.e. a genuine reboot occurred (not just a
    device that coincidentally already showed the right version for an
    unrelated reason). False — not yet confirmed — on any missing or
    unparseable data; never assumed confirmed by default.

    If uptime has wrapped but sw-version is not expected_version, the
    device rebooted back into another version: that prints a [WARNING]
    naming both, and is still False, so the marker stays."""
    info = get_system_info(hostname, api_key)
    if info is None:
        return False
    uptime_seconds = parse_uptime(info["uptime"])
    if uptime_seconds is None:
        return False
    elapsed_seconds = (datetime.datetime.now(datetime.timezone.utc) - sent_at).total_seconds()
    rebooted = uptime_seconds < elapsed_seconds
    if info["sw-version"] != expected_version:
        if rebooted:
            device_failed(f"  [WARNING] {hostname} rebooted but came back on {info['sw-version']}, not "
                          f"{expected_version} — it may have reverted on boot; check the device.")
        return False
    return rebooted


def format_swm_status_line(line: str) -> str:
    """PAN-OS returns the literal string "None" as the version for a
    REVERTABLE partition with no installed version. Replace it with
    "(empty)" so the output isn't confusing."""
    return re.sub(r'(?i)\bNone\b', '(empty)', line)


def parse_reboot_time(hhmm: str, now: datetime.datetime | None = None, min_minutes: int = 2) -> datetime.datetime:
    """Parse HH:MM and return the next local occurrence of that time as a
    UTC instant placed by reboot_window_start(): a time the clock skips
    means the moment it jumps, a time it passes twice means the first. A
    naive now is local time. Today's occurrence is used unless it is
    already past, in which case tomorrow's is. Raises ValueError if the
    format is invalid, if that occurrence is less than min_minutes away
    (a too-soon time today is never pushed to tomorrow), or if it is more
    than 24 hours away (possible only across a DST change)."""
    match = re.match(r'^([01]?\d|2[0-3]):([0-5]\d)$', hhmm)
    if not match:
        raise ValueError(f"Invalid time format: {hhmm!r} — expected HH:MM")
    hour, minute = int(match.group(1)), int(match.group(2))
    now = (now or datetime.datetime.now()).astimezone(datetime.timezone.utc)
    today = now.astimezone().date()
    candidate = reboot_window_start(today, hour, minute)
    if candidate < now:
        candidate = reboot_window_start(today + datetime.timedelta(days=1), hour, minute)
    if (candidate - now).total_seconds() < min_minutes * 60:
        raise ValueError(
            f"{hhmm} is less than {min_minutes} minutes away — pick a time at "
            f"least {min_minutes} minutes from now"
        )
    if (candidate - now).total_seconds() > 24 * 3600:
        raise ValueError(
            f"{hhmm} is more than 24 hours away — --reboot-at-time only "
            f"supports scheduling within the next 24 hours"
        )
    return candidate


def parse_duration(value: str) -> int:
    """Parse a duration like '30s', '30m', '1h' into total seconds.
    Rejects a zero amount — a zero-length window would make
    is_within_reboot_window() return False for every possible `now`
    (start <= now < end is never true when end == start), silently and
    permanently disabling --reboot-pending with no error at startup.
    Rejects 24 hours or more too: the window opens once a day, and
    is_within_reboot_window() only looks back to yesterday's."""
    match = re.match(r'^(\d+)(s|m|h)$', value)
    if not match:
        raise ValueError(f"Invalid duration: {value!r} — expected a number followed by s/m/h, e.g. '30m'")
    amount, unit = int(match.group(1)), match.group(2)
    if amount == 0:
        raise ValueError(f"Invalid duration: {value!r} — must be greater than zero")
    multiplier = {"s": 1, "m": 60, "h": 3600}[unit]
    if amount * multiplier >= 24 * 3600:
        raise ValueError(f"Invalid duration: {value!r} — must be less than 24 hours")
    return amount * multiplier


def reboot_window_start(day: datetime.date, hour: int, minute: int) -> datetime.datetime:
    """The UTC instant at which a window starting at hour:minute local time
    on day begins. A wall time the clock passes twice (DST fall-back) starts
    at its first occurrence; one the clock skips (spring-forward) starts at
    the first instant after it that exists, i.e. the moment the clock jumps."""
    wall = datetime.datetime.combine(day, datetime.time(hour, minute))
    start = wall.astimezone(datetime.timezone.utc)
    if start.astimezone().replace(tzinfo=None) == wall:
        return start
    # Skipped: fold=1 and fold=0 map it to either side of the jump
    lo, hi = sorted((int(wall.replace(fold=1).timestamp()), int(start.timestamp())))
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if datetime.datetime.fromtimestamp(mid) > wall:
            hi = mid
        else:
            lo = mid
    return datetime.datetime.fromtimestamp(hi, datetime.timezone.utc)


def is_within_reboot_window(window_start: str, window_length_seconds: int,
                             now: datetime.datetime | None = None) -> bool:
    """True if now falls within today's or yesterday's [window_start,
    window_start + window_length_seconds), yesterday's covering a window
    that crosses midnight. The start is placed by reboot_window_start() and
    the length is elapsed time, so on DST days the window still opens once
    and lasts its full length. A naive now is local time. Unlike a single
    fixed instant, a window naturally absorbs devices needing a few
    seconds/minutes to process without treating them as "missed" — and a
    device that doesn't get processed before the window closes just waits
    for tomorrow's occurrence, no separate recovery/overshoot handling
    needed."""
    match = re.match(r'^([01]?\d|2[0-3]):([0-5]\d)$', window_start)
    if not match:
        raise ValueError(f"Invalid time format: {window_start!r} — expected HH:MM")
    hour, minute = int(match.group(1)), int(match.group(2))
    now = (now or datetime.datetime.now()).astimezone(datetime.timezone.utc)
    today = now.astimezone().date()
    for days_back in (0, 1):
        start = reboot_window_start(today - datetime.timedelta(days=days_back), hour, minute)
        end = start + datetime.timedelta(seconds=window_length_seconds)
        if start <= now < end:
            return True
    return False


# ---------------------------------------------------------------------------
# License operations
# ---------------------------------------------------------------------------

def refresh_licenses(hostname: str, api_key: str) -> bool:
    """Trigger a license refresh (`request license fetch`), telling the
    device to check in with the Palo Alto licensing server and pull any
    newly-activated or renewed licenses."""
    params = {
        "type": "op",
        "cmd": "<request><license><fetch></fetch></license></request>",
    }
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] License refresh failed: {msg}")
        return False
    print(f"  [✓] Licenses refreshed successfully")
    return True


# ---------------------------------------------------------------------------
# GlobalProtect client operations
# ---------------------------------------------------------------------------

def validate_gp_client_version(version: str) -> bool:
    """Return True if version looks like a valid GlobalProtect client
    version string. Valid examples: 6.3.3, 6.3.3-c1121 — the `-cNNNN`
    suffix is PAN-OS's own build counter for this product, not a hotfix
    number, so unlike validate_version() there's no digit-count cap."""
    return bool(re.match(r'^\d+\.\d+\.\d+(-c\d+)?$', version))


# The GlobalProtect client catalog's word for a version that is downloaded (<downloaded>) or the
# activated one (<current>): "yes", as in the firmware catalog. A device with no client answers
# "no" in both for every version (seen on PAN-OS 12.2.5); "yes" itself is assumed from firmware's.
GP_CATALOG_YES = "yes"


def _parse_gp_client_entries(root) -> list[dict] | None:
    """Parse the GlobalProtect client catalog (`info`): <sw-updates>
    <versions><entry> elements, the shape of the firmware catalog
    (_parse_firmware_entries()), into a list of version dicts: version,
    size (in MB), released (released-on), and downloaded and current,
    each "yes" if the device answers GP_CATALOG_YES, else "no". None if
    the answer holds no <sw-updates> catalog; [] for an empty one."""
    catalog = root.find(".//sw-updates")
    if catalog is None:
        return None
    def flag(entry, name: str) -> str:
        return "yes" if (entry.findtext(name) or "").strip().lower() == GP_CATALOG_YES else "no"
    return [{
        "version":    entry.findtext("version") or "N/A",
        "size":       entry.findtext("size") or "",
        "released":   entry.findtext("released-on") or "",
        "downloaded": flag(entry, "downloaded"),
        "current":    flag(entry, "current"),
    } for entry in catalog.findall("versions/entry")]


def refresh_gp_client_software(hostname: str, api_key: str) -> bool:
    """Trigger a GlobalProtect client software catalog refresh (`check`),
    checking in with Palo Alto's update servers for newly-released
    versions."""
    params = {
        "type": "op",
        "cmd": "<request><global-protect-client><software><check></check></software></global-protect-client></request>",
    }
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Refresh failed: {msg}")
        return False
    print(f"  [✓] GlobalProtect client software list refreshed successfully")
    return True


def get_gp_client_versions(hostname: str, api_key: str) -> list[dict] | None:
    """Return the GlobalProtect client software catalog (`info` — cached,
    doesn't contact Palo Alto's update servers), as
    _parse_gp_client_entries() reads it. Use
    refresh_gp_client_software() first to pull in newly-released
    versions. None, having said why, if the request fails or the answer
    isn't a catalog."""
    params = {
        "type": "op",
        "cmd": "<request><global-protect-client><software><info></info></software></global-protect-client></request>",
    }
    r = api_get(hostname, params, timeout=30, api_key=api_key)
    if r is None:
        return None
    root = parse_response(hostname, r)
    if root is None:
        return None
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] API query failed: {msg}")
        return None
    versions = _parse_gp_client_entries(root)
    if versions is None:
        print(f"  [ERROR] No GlobalProtect client catalog in the answer (no <sw-updates>).")
    return versions


def download_gp_client_software(hostname: str, api_key: str, version: str) -> bool:
    """Download a specific GlobalProtect client version to the device and
    poll for job completion."""
    params = {
        "type": "op",
        "cmd": f"<request><global-protect-client><software><download><version>{version}</version></download></software></global-protect-client></request>",
    }
    print(f"  [*] Requesting download of GlobalProtect client {version} ...")
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Download request failed: {msg}")
        return False
    job_id = root.findtext(".//job")
    if not job_id:
        print(f"  [ERROR] No job ID returned for download request.")
        return False
    if not job_id.strip().isdigit():
        print(f"  [ERROR] Invalid job ID returned: {job_id!r}")
        return False
    print(f"  [*] Download job {job_id} started — polling for completion ...")
    outcome, details = _poll_firmware_job(hostname, api_key, job_id, max_attempts=120, interval=5)
    if outcome == "ok":
        print(f"  [✓] GlobalProtect client {version} downloaded successfully.")
        return True
    if outcome == "timeout":
        print(f"  [ERROR] Download job {job_id} timed out after polling.")
    elif outcome == "failed":
        print(f"  [ERROR] Download job failed: {details}")
    return False


def activate_gp_client_software(hostname: str, api_key: str, version: str) -> bool:
    """Activate a specific GlobalProtect client version — sets which
    package end-user devices receive on their next VPN connection. Version
    must already be downloaded."""
    params = {
        "type": "op",
        "cmd": f"<request><global-protect-client><software><activate><version>{version}</version></activate></software></global-protect-client></request>",
    }
    print(f"  [*] Requesting activation of GlobalProtect client {version} ...")
    r = api_get(hostname, params, timeout=60, api_key=api_key)
    if r is None:
        return False
    root = parse_response(hostname, r)
    if root is None:
        return False
    if root.attrib.get("status") != "success":
        msg = response_msg(root)
        print(f"  [ERROR] Activate request failed: {msg}")
        return False
    job_id = root.findtext(".//job")
    if not job_id:
        print(f"  [ERROR] No job ID returned for activate request.")
        return False
    if not job_id.strip().isdigit():
        print(f"  [ERROR] Invalid job ID returned: {job_id!r}")
        return False
    print(f"  [*] Activate job {job_id} started — polling for completion ...")
    outcome, details = _poll_firmware_job(hostname, api_key, job_id, max_attempts=180, interval=10)
    if outcome == "ok":
        print(f"  [✓] GlobalProtect client {version} activated successfully.")
        return True
    if outcome == "timeout":
        print(f"  [ERROR] Activate job {job_id} timed out after polling.")
    elif outcome == "failed":
        print(f"  [ERROR] Activate job failed: {details}")
    return False


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def has_details(version: dict) -> bool:
    """False for a version the device lists without details: no file name
    (PAN-OS sends "(null)" or nothing, which _parse_firmware_entries() makes
    ""), and with it no size or checksum, as for images pushed to the device
    from Panorama. Only the list shows such a version differently; it is
    present on the device like any other."""
    return bool(version["filename"])


def print_firmware_table(versions: list[dict]) -> None:
    if not versions:
        print("  [INFO] No firmware versions are currently downloaded on this device.")
        return
    def _sort_key(v: dict) -> tuple[int, int, int, int]:
        # parse_version() raises on a malformed string — one bad entry from
        # the device shouldn't crash the whole table, so fall back to
        # sorting it first rather than propagating the exception.
        try:
            return parse_version(v["version"])
        except ValueError:
            return (0, 0, 0, 0)
    versions = sorted(versions, key=_sort_key)
    print(f"  {'VERSION':<18} {'SIZE':<10} {'CURRENT':<10} {'LATEST':<8} {'BASE':<6} {'PREFERRED':<11} FILENAME")
    print(f"  {'-'*18} {'-'*10} {'-'*10} {'-'*8} {'-'*6} {'-'*11} {'-'*30}")
    for v in versions:
        current_flag   = "YES" if v["current"].lower() == "yes" else "no"
        latest_flag    = "YES" if v["latest"].lower() == "yes" else "no"
        base_flag      = "YES" if v["release-type"].lower() == "base" else "no"
        preferred_flag = "YES" if v["release-type"].lower() == "preferred" else "no"
        if has_details(v):
            size, filename = format_size(v["size"]), v["filename"]
        else:
            size, filename = "—", "(no details from device)"
        print(f"  {v['version']:<18} {size:<10} {current_flag:<10} {latest_flag:<8} {base_flag:<6} {preferred_flag:<11} {filename}")
    base_vers      = [v["version"] for v in versions if v["release-type"].lower() == "base"]
    preferred_vers = [v["version"] for v in versions if v["release-type"].lower() == "preferred"]
    without_details = sum(1 for v in versions if not has_details(v))
    print(f"  Total downloaded: {len(versions)} version(s)", end="")
    if without_details:
        print(f", {without_details} without details", end="")
    if base_vers:
        print(f"  —  Base: {', '.join(base_vers)}", end="")
    if preferred_vers:
        print(f"  —  Preferred: {', '.join(preferred_vers)}", end="")
    print()


def print_gp_client_table(versions: list[dict]) -> None:
    if not versions:
        print("  [INFO] No GlobalProtect client version information available.")
        return
    def _sort_key(v: dict) -> datetime.datetime:
        # Sort by release date rather than parsing the version string —
        # GP client's "-cNNNN" build-counter suffix isn't a hotfix number
        # (validate_version()/parse_version() don't understand it), and
        # release date is both always well-formed here and more useful.
        try:
            return datetime.datetime.strptime(v["released"], "%Y/%m/%d %H:%M:%S")
        except ValueError:
            return datetime.datetime.min
    versions = sorted(versions, key=_sort_key)
    print(f"  {'VERSION':<20} {'SIZE':<8} {'RELEASED':<20} DOWNLOADED")
    print(f"  {'-'*20} {'-'*8} {'-'*20} {'-'*10}")
    for v in versions:
        downloaded_flag = "YES" if v["downloaded"].lower() == "yes" else "no"
        print(f"  {v['version']:<20} {v['size']:<8} {v['released']:<20} {downloaded_flag}")
    downloaded_count = sum(1 for v in versions if v["downloaded"].lower() == "yes")
    print(f"  Total: {len(versions)} version(s), {downloaded_count} downloaded")


# ---------------------------------------------------------------------------
# Device file loader
# ---------------------------------------------------------------------------

def validate_hostname(hostname: str) -> bool:
    """Return True if hostname looks like a valid hostname or IP address,
    optionally with ":port", or is a bracketed IPv6 literal ("[::1]",
    "[::1]:8443"). Rejects anything with spaces, slashes, angle brackets,
    quotes, etc. A bare, unbracketed IPv6 literal is rejected: its colons
    can't be told apart from a port."""
    match = re.fullmatch(r'\[([0-9a-fA-F:.]+)\](:[0-9]+)?', hostname)
    if match:
        try:
            ipaddress.IPv6Address(match.group(1))
        except ValueError:
            return False
        return True
    return bool(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.\-]{0,252}(:\d+)?', hostname))


def normalise_hostname(hostname: str) -> str:
    """hostname as key files, locks, markers and requests use it:
    lower-cased, and a trailing dot removed from the name, before any :port
    ("FW1.Example.com." gives "fw1.example.com", "fw1.example.com.:8443"
    gives "fw1.example.com:8443"). A bracketed IPv6 literal, with or without
    a :port, is only lower-cased."""
    name = hostname.lower()
    if name.startswith("["):
        return name
    host, colon, port = name.partition(":")
    if host.endswith("."):
        host = host[:-1]
    return host + colon + port


def unique_hostnames(hostnames: list[str]) -> list[str]:
    """hostnames normalised (normalise_hostname()) with duplicates dropped,
    keeping the first one's position, so a device listed twice, in
    any case, is handled once, under one key file, lock and marker. Each
    hostname that was listed more than once is mentioned once."""
    counts: dict[str, int] = {}
    for hostname in hostnames:
        name = normalise_hostname(hostname)
        counts[name] = counts.get(name, 0) + 1
    for name, count in counts.items():
        if count > 1:
            times = "twice" if count == 2 else f"{count} times"
            print(f"[WARNING] {name} listed {times}; using it once.")
    return list(counts)


def check_host_reachable(hostname: str, port: int = 443, timeout: float = 5.0) -> bool:
    """Return True if hostname:port is reachable via TCP.

    Accepts the forms validate_hostname() lets through: a bare hostname/IPv4
    (optionally "host:port"), or a bracketed IPv6 literal ("[::1]" or
    "[::1]:8443"). A bare, unbracketed IPv6 literal never gets here."""
    host = hostname
    try:
        if hostname.startswith("["):
            end = hostname.find("]")
            if end != -1:
                host = hostname[1:end]
                rest = hostname[end + 1:]
                if rest.startswith(":"):
                    port = int(rest[1:])
        elif hostname.count(":") == 1:
            host, _, port_str = hostname.partition(":")
            port = int(port_str)
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, socket.error, ValueError):
        return False


def validate_version(version: str) -> bool:
    """Return True if version looks like a valid PAN-OS version string.
    Valid examples: 11.2.1, 10.1.10-h21, 11.2.1-h3"""
    return bool(re.match(r'^\d+\.\d+\.\d+(-h\d{1,2})?$', version))


def parse_version(version: str) -> tuple[int, int, int, int]:
    """Parse a PAN-OS version string into a comparable tuple.
    '11.2.10-h3' -> (11, 2, 10, 3); '11.2.10' -> (11, 2, 10, 0)."""
    match = re.match(r'^(\d+)\.(\d+)\.(\d+)(?:-h(\d{1,2}))?$', version)
    if not match:
        raise ValueError(f"Cannot parse version string: {version!r}")
    major, minor, maint, hotfix = match.groups()
    return (int(major), int(minor), int(maint), int(hotfix or 0))


def version_lt(a: str, b: str) -> bool:
    """Return True if version `a` is strictly older than version `b`."""
    return parse_version(a) < parse_version(b)


def filter_malformed_versions(versions: list[dict]) -> tuple[list[dict], int]:
    """Drop any entry whose "version" field isn't a valid PAN-OS version
    string, so callers that compare/sort with version_lt()/parse_version()
    (which raise on bad input) don't crash on a malformed device-reported
    entry. Returns (filtered list, number of entries dropped)."""
    valid = [v for v in versions if validate_version(v["version"])]
    return valid, len(versions) - len(valid)


def find_next_hotfix(current_version: str, versions: list[dict]) -> dict | None:
    """Return the highest-hotfix entry sharing current_version's exact
    major.minor.maintenance triple with a strictly higher hotfix number,
    or None if none exists. Raises ValueError if current_version itself
    doesn't parse (entries that don't parse are silently skipped, same
    as elsewhere)."""
    current_tuple = parse_version(current_version)
    candidates = []
    for v in versions:
        try:
            v_tuple = parse_version(v["version"])
        except ValueError:
            continue
        if v_tuple[:3] == current_tuple[:3] and v_tuple[3] > current_tuple[3]:
            candidates.append((v_tuple, v))
    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0])
    return candidates[-1][1]


def find_install_candidate(current_version: str, versions: list[dict],
                           min_age_days: int) -> tuple[dict | None, dict | None]:
    """For --automatic: among the entries sharing current_version's exact
    major.minor.maintenance triple with a strictly higher hotfix number,
    return (target, newest_unbaked). target is the highest-hotfix entry
    that is_baked_long_enough(), or None. newest_unbaked is the
    highest-hotfix entry above target (above current_version when target
    is None) that isn't, or None. Raises ValueError if current_version
    itself doesn't parse (entries that don't parse are silently skipped),
    as find_next_hotfix() does."""
    current_tuple = parse_version(current_version)
    candidates = []
    for v in versions:
        try:
            v_tuple = parse_version(v["version"])
        except ValueError:
            continue
        if v_tuple[:3] == current_tuple[:3] and v_tuple[3] > current_tuple[3]:
            candidates.append((v_tuple, v))
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    newest_unbaked = None
    for _, v in candidates:
        if is_baked_long_enough(v["released"], min_age_days):
            return v, newest_unbaked
        if newest_unbaked is None:
            newest_unbaked = v
    return None, newest_unbaked


def find_hop_candidate(current_version: str, versions: list[dict], min_age_days: int,
                       min_hotfix: int) -> dict | None:
    """For --automatic with PANOS_AUTOMATIC_HOP_MIN_HOTFIX: among the entries
    sharing current_version's major.minor with a higher maintenance number,
    keep those whose hotfix number is at least min_hotfix and that
    is_baked_long_enough(); return the highest-hotfix entry of the highest
    maintenance release among them, or None. Never a different major.minor.
    Raises ValueError if current_version itself doesn't parse (entries that
    don't parse are silently skipped), as find_install_candidate() does."""
    current_tuple = parse_version(current_version)
    candidates = []
    for v in versions:
        try:
            v_tuple = parse_version(v["version"])
        except ValueError:
            continue
        if (v_tuple[:2] == current_tuple[:2] and v_tuple[2] > current_tuple[2]
                and v_tuple[3] >= min_hotfix and is_baked_long_enough(v["released"], min_age_days)):
            candidates.append((v_tuple, v))
    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0])
    return candidates[-1][1]


def parse_released_on(released: str) -> datetime.datetime | None:
    """A version's released-on timestamp as an aware UTC datetime, or None
    when it doesn't parse. PAN-OS writes it as "2026/07/06 16:01:08", and
    some devices add fractional seconds ("2026/07/06 16:01:08.284090").
    An image pushed from Panorama has "Unknown"; that, an empty value and
    anything else give None. PAN-OS reports released-on in UTC — verified
    by comparing output across devices with no timezone configured, CEST,
    and EEST, all of which returned identical timestamps for the same
    catalog entries."""
    for fmt in ("%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M:%S.%f"):
        try:
            return datetime.datetime.strptime(released, fmt).replace(tzinfo=datetime.timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def is_baked_long_enough(released: str, min_age_days: int) -> bool:
    """Return True if a version's released-on timestamp is at least
    min_age_days old. This compares against UTC now, not local time (see
    parse_released_on()), to avoid an error of up to the host's UTC offset
    on a gate that decides whether firmware installs itself automatically.
    False when the timestamp doesn't parse — an unknown release date is
    never automatically ready."""
    released_dt = parse_released_on(released)
    if released_dt is None:
        return False
    return (datetime.datetime.now(datetime.timezone.utc) - released_dt).days >= min_age_days


def read_devices_lines(path: str) -> list[str]:
    """path's lines, stripped, for every reader of the devices file:
    read as UTF-8, a byte-order mark at the start ignored. A file that can't
    be read (a directory, no permission) or isn't UTF-8 ends the run here,
    with an "[ERROR] Devices file ..." line and exit status 1."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            return [line.strip() for line in f]
    except UnicodeDecodeError as e:
        print(f"[ERROR] Devices file '{path}' isn't UTF-8 text (byte {e.start}: {e.reason}).")
        sys.exit(1)
    except OSError as e:
        print(f"[ERROR] Devices file '{path}' can't be read: {e.strerror or e}.")
        sys.exit(1)


def load_devices_file(path: str) -> list[str]:
    if not os.path.exists(path):
        print(f"[ERROR] Devices file '{path}' not found.")
        sys.exit(1)
    devices = []
    for line in read_devices_lines(path):
        if line and not line.startswith("#"):
            if not validate_hostname(line):
                print(f"[WARNING] Skipping invalid hostname in '{path}': {line!r}")
                continue
            if "." not in normalise_hostname(line) and not line.startswith("["):
                print(f"[WARNING] '{line}' in '{path}' appears to be a bare hostname — connections may fail if DNS search domain is not configured.")
            devices.append(line)
    if not devices:
        print(f"[ERROR] No devices found in '{path}'.")
        sys.exit(1)
    return unique_hostnames(devices)  # lower-cased, trailing dot removed, each once


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

def load_env_file() -> str | None:
    """Load credentials, checking three fixed locations in order (first
    match wins, no directory traversal): a plain .env in the current
    directory, a script-specific ~/.env.<ENV_KEY>, then a generic ~/.env.
    Returns the path actually loaded, or None if nothing was loaded."""
    if load_dotenv is None:
        print("WARNING: python-dotenv not installed — skipping .env",
              file=sys.stderr)
        return None
    candidates = [
        Path.cwd() / ".env",
        Path.home() / f".env.{ENV_KEY}",
        Path.home() / ".env",
    ]
    for candidate in candidates:
        if candidate.is_file():
            if "interpolate" not in inspect.signature(load_dotenv).parameters:
                try:
                    installed = f" {importlib.metadata.version('python-dotenv')}"
                except importlib.metadata.PackageNotFoundError:
                    installed = ""
                print(f"[ERROR] python-dotenv{installed} is older than 0.11.0, the minimum in "
                      f"requirements.txt — run: pip install -r requirements.txt")
                sys.exit(1)
            load_dotenv(candidate, interpolate=False)
            return str(candidate)
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def print_device_header(hostname: str) -> None:
    """The banner that opens each device's part of the output."""
    print(f"\n{'='*70}")
    print(f"  Device: {hostname}")
    print(f"{'='*70}")


def connect_device(hostname: str, username: str, get_password) -> str | None:
    """Check that hostname answers on port 443, then resolve its API key.
    Either failure prints the skip line and records the device as failed
    (device_failed()). Returns the key, or None if the device is skipped."""
    if not check_host_reachable(hostname):
        device_failed(f"  [SKIP] {hostname} is not reachable on port 443 — skipping.\n")
        return None
    api_key = resolve_api_key(hostname, username, get_password)
    if not api_key:
        device_failed(f"  [SKIP] Could not authenticate — skipping device.\n")
        return None
    return api_key


def run_reboot_at_time(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--reboot-at-time, optionally with --install: pre-flight, install, sleep, reboot.
    With "now" (any case; main() refuses it with --install): pre-flight, then reboot."""
    reboot_now = args.reboot_at_time.lower() == "now"
    install_version = None
    if args.install:
        install_version = args.install.strip()
        if not validate_version(install_version):
            print(f"[ERROR] Invalid version string: {install_version!r} — expected format: 11.2.1 or 11.2.1-h3")
            sys.exit(1)

    # Combining with --install needs enough margin for install to finish
    # before the reboot fires. Installs run sequentially, one device at
    # a time, so the floor scales with device count: 30 minutes per
    # device, a margin over an install that can take 15-20 minutes on
    # slower hardware (e.g. a PA-440).
    min_minutes = 30 * len(devices) if install_version else 2
    if reboot_now:
        print(f"[*] Rebooting now on {len(devices)} device(s).")
    else:
        try:
            scheduled = parse_reboot_time(args.reboot_at_time, min_minutes=min_minutes)
        except ValueError as e:
            print(f"[ERROR] {e}")
            sys.exit(1)

        delta = scheduled.astimezone() - datetime.datetime.now(datetime.timezone.utc)
        hours, remainder = divmod(int(delta.total_seconds()), 3600)
        minutes = remainder // 60
        print(f"[*] Reboot scheduled for {args.reboot_at_time} (in {hours}h {minutes}m) on {len(devices)} device(s).")
        print(f"[!] Run this in screen or tmux — this process must stay alive until then.")
    print()

    device_api_keys = {}
    for hostname in devices:
        if not check_host_reachable(hostname):
            device_failed(f"  {hostname} — [SKIP] not reachable on port 443, will not be rebooted.")
            continue
        api_key = resolve_api_key(hostname, username, get_password)
        if not api_key:
            device_failed(f"  {hostname} — [SKIP] could not authenticate, will not be rebooted.")
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key,
                                      "--install" if install_version else "--reboot-at-time")
        if not api_key:
            continue
        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  {hostname} — [SKIP] could not retrieve firmware info, will not be rebooted.")
            continue
        current_version = next((v["version"] for v in versions if v["current"].lower() == "yes"), None)

        if install_version:
            downloaded = any(
                v["version"] == install_version and v["downloaded"].lower() == "yes" for v in versions
            )
            if not downloaded:
                device_failed(f"  {hostname} — [SKIP] PAN-OS {install_version} is not downloaded, will not be installed or rebooted.")
                continue
            print(f"  {hostname} — currently {current_version}, will install {install_version} before reboot")
        else:
            swm_status = get_swm_status(hostname, api_key)
            pending_version = find_pending_change_version(swm_status) if swm_status else None
            empty_partition = find_pending_change_without_image(swm_status) if swm_status else None
            if pending_version:
                print(f"  {hostname} — currently {current_version}, will activate on reboot: {pending_version} (PENDING-CHANGE)")
            elif empty_partition:
                print(f"  {hostname} — currently {current_version}, "
                      f"{pending_change_without_image_warning(empty_partition)}")
            else:
                print(f"  {hostname} — currently {current_version}, no version pending — reboot may not activate anything new")
        device_api_keys[hostname] = api_key

    if not device_api_keys:
        print(f"\n[ERROR] No devices passed pre-flight checks — aborting {'' if reboot_now else 'scheduled '}reboot.")
        sys.exit(EXIT_DEVICE_FAILED)

    if install_version:
        print(f"\n[*] Installing PAN-OS {install_version} on {len(device_api_keys)} device(s) before the scheduled reboot ...")
        installed = {}
        for hostname, api_key in device_api_keys.items():
            print(f"\n{'='*70}")
            print(f"  Device: {hostname}")
            print(f"{'='*70}")
            if install_firmware(hostname, api_key, install_version):
                installed[hostname] = api_key
            else:
                device_failed(f"  [ERROR] Install failed on {hostname} — will not be rebooted.")
        device_api_keys = installed
        if not device_api_keys:
            print(f"\n[ERROR] Install failed on all devices — aborting scheduled reboot.")
            sys.exit(EXIT_DEVICE_FAILED)

    # "now": no wait to outlive, so the keys resolved at pre-flight are used directly.
    if reboot_now:
        for hostname, api_key in device_api_keys.items():
            print(f"\n{'='*70}")
            print(f"  Device: {hostname}")
            print(f"{'='*70}")
            if not reboot_device(hostname, api_key):
                device_failed()
        return

    # Don't carry resolved API keys across the sleep — it can run for up
    # to ~24 hours. Remember only which devices are ready, and resolve a
    # fresh key for each right before rebooting it. Usually this is a cheap
    # on-disk key-file read: resolving a key during pre-flight/install above
    # already persisted it to .apikey-<hostname>@<user> (0600), or found it
    # stored there for another user. If the device refuses that key
    # by then, a new one is fetched only with the password known before the
    # sleep, and nothing is ever prompted for: the run is unattended
    # by now, and a prompt would hold up the reboot until someone answers.
    # Without a password the device is skipped.
    ready_devices = list(device_api_keys.keys())
    del device_api_keys
    after_wait = password_fn_for(get_password, "after-wait")

    print(f"\n[*] Sleeping until {args.reboot_at_time} ...")
    seconds_to_wait = (scheduled.astimezone() - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    if seconds_to_wait > 0:
        time.sleep(seconds_to_wait)

    print(f"[*] {args.reboot_at_time} reached — rebooting device(s) ...")
    for hostname in ready_devices:
        print(f"\n{'='*70}")
        print(f"  Device: {hostname}")
        print(f"{'='*70}")
        api_key = resolve_api_key(hostname, username, after_wait)
        if not api_key:
            device_failed(f"  [ERROR] Could not re-authenticate after the wait — skipping reboot.")
            continue
        api_key = check_key_remaining(hostname, username, after_wait, api_key, "--reboot-at-time")
        if not api_key:
            continue
        if not reboot_device(hostname, api_key):
            device_failed()


def run_fetch_key(devices: list[str], username: str, get_password) -> None:
    """--fetch-key: fetch and save an API key for each device."""
    print(f"[*] Fetching API key for {username} on {len(devices)} device(s) ...")
    for hostname in devices:
        print(f"\n{'='*70}")
        print(f"  Device: {hostname}")
        print(f"{'='*70}")
        if not check_host_reachable(hostname):
            device_failed(f"  [SKIP] {hostname} is not reachable on port 443 — skipping.\n")
            continue
        if not fetch_api_key(hostname, username, get_password(), must_store=True):
            device_failed()
        print()


def run_refresh_licenses(devices: list[str], username: str, get_password) -> None:
    """--refresh-licenses: trigger a license refresh on each device."""
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if not refresh_licenses(hostname, api_key):
            device_failed()
        print()


def run_gp_refresh(devices: list[str], username: str, get_password) -> None:
    """--gp-refresh: refresh each device's GlobalProtect client catalog."""
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if not refresh_gp_client_software(hostname, api_key):
            device_failed()
        print()


def run_gp_list(devices: list[str], username: str, get_password) -> None:
    """--gp-list: print each device's GlobalProtect client catalog."""
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        versions = get_gp_client_versions(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve GlobalProtect client info — skipping device.\n")
            continue
        print_gp_client_table(versions)
        print()


def run_gp_download(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--gp-download VERSION: download a GlobalProtect client version to each device."""
    version = args.gp_download.strip()
    if not validate_gp_client_version(version):
        print(f"[ERROR] Invalid version string: {version!r} — expected format: 6.3.3 or 6.3.3-c1121")
        sys.exit(1)
    print(f"[*] Downloading GlobalProtect client {version} on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--gp-download")
        if not api_key:
            continue
        if not download_gp_client_software(hostname, api_key, version):
            device_failed()
        print()


def run_gp_activate(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--gp-activate VERSION: activate a downloaded GlobalProtect client version on each device."""
    version = args.gp_activate.strip()
    if not validate_gp_client_version(version):
        print(f"[ERROR] Invalid version string: {version!r} — expected format: 6.3.3 or 6.3.3-c1121")
        sys.exit(1)
    print(f"[*] Activating GlobalProtect client {version} on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--gp-activate")
        if not api_key:
            continue
        versions = get_gp_client_versions(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve GlobalProtect client info — skipping device.\n")
            continue
        if not any(v["version"] == version and v["downloaded"].lower() == "yes" for v in versions):
            device_failed(f"  [SKIP] GlobalProtect client {version} is not downloaded — run --gp-download {version} first.\n")
            continue
        if not activate_gp_client_software(hostname, api_key, version):
            device_failed()
        print()


def run_automatic(devices: list[str], username: str, get_password) -> None:
    """--automatic / --yolo: install the newest baked hotfix and prune the train, per device."""
    weekday_raw = os.getenv("PANOS_AUTOMATIC_WEEKDAY")
    valid_weekdays = {"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}
    weekday = (weekday_raw or "").strip().lower()
    if weekday not in valid_weekdays:
        print(f"[ERROR] PANOS_AUTOMATIC_WEEKDAY must be set in .env to a day name "
              f"like 'sunday' — got {weekday_raw!r}.")
        sys.exit(1)

    min_age_raw = (os.getenv("PANOS_AUTOMATIC_MIN_AGE_DAYS") or "").strip()
    if not min_age_raw.isdigit():
        print(f"[ERROR] PANOS_AUTOMATIC_MIN_AGE_DAYS must be set in .env to a "
              f"non-negative integer — got {min_age_raw!r}.")
        sys.exit(1)
    min_age_days = int(min_age_raw)

    keep_versions_raw = (os.getenv("PANOS_AUTOMATIC_KEEP_VERSIONS") or "3").strip()
    if not keep_versions_raw.isdigit() or int(keep_versions_raw) < 1:
        print(f"[ERROR] PANOS_AUTOMATIC_KEEP_VERSIONS must be a positive integer "
              f"— got {keep_versions_raw!r}.")
        sys.exit(1)
    keep_versions = int(keep_versions_raw)

    hop_min_hotfix_raw = (os.getenv("PANOS_AUTOMATIC_HOP_MIN_HOTFIX") or "").strip()
    if hop_min_hotfix_raw and (not hop_min_hotfix_raw.isdecimal() or int(hop_min_hotfix_raw) < 1):
        print(f"[ERROR] PANOS_AUTOMATIC_HOP_MIN_HOTFIX must be a positive integer or empty "
              f"— got {hop_min_hotfix_raw!r}.")
        sys.exit(1)
    hop_min_hotfix = int(hop_min_hotfix_raw) if hop_min_hotfix_raw else None

    # weekday() rather than strftime("%A"), whose day name follows the locale
    today = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday",
             "sunday"][datetime.datetime.now().weekday()]

    for hostname in devices:
        print(f"\n{'='*70}")
        print(f"  Device: {hostname}")
        print(f"{'='*70}")

        try:
            locked = acquire_automatic_lock(hostname)
        except LockFolderNotWritable as e:
            device_failed(f"  [ERROR] Could not take the lock {automatic_lock_file(hostname)} ({e.strerror}) "
                          f"— skipping {hostname}.\n")
            continue
        if not locked:
            print(f"  [*] Another --automatic, --reboot-pending or --yolo-next-hotfix run appears to be "
                  f"handling this device — skipping.\n")
            continue
        try:
            if os.path.exists(automatic_marker_file(hostname)):
                print(f"  [*] A reboot is already pending from a previous run — "
                      f"skipping until --reboot-pending handles it.\n")
                continue

            if today != weekday:
                print(f"  [*] Today ({today}) is not {weekday} — nothing to do.\n")
                continue

            if not check_host_reachable(hostname):
                device_failed(f"  [SKIP] {hostname} is not reachable on port 443 — skipping.\n")
                continue
            api_key = resolve_api_key(hostname, username, get_password)
            if not api_key:
                device_failed(f"  [SKIP] Could not authenticate — skipping device.\n")
                continue

            if not refresh_software_list(hostname, api_key):
                device_failed()
            versions = get_available_firmware(hostname, api_key)
            if versions is None:
                device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
                continue
            versions, num_malformed = filter_malformed_versions(versions)
            if num_malformed:
                print(f"  [WARNING] Ignoring {num_malformed} entr{'y' if num_malformed == 1 else 'ies'} "
                      f"with a malformed version string.")
            current_version = next((v["version"] for v in versions if v["current"].lower() == "yes"), None)
            if not current_version:
                device_failed(f"  [SKIP] Could not determine the currently running version.\n")
                continue

            installed_version = None
            hop = None
            try:
                # A newer maintenance release's baked hotfix takes precedence over the running train's
                if hop_min_hotfix is not None:
                    hop = find_hop_candidate(current_version, versions, min_age_days, hop_min_hotfix)
                if hop is not None:
                    next_hotfix, newest_unbaked = hop, None
                else:
                    next_hotfix, newest_unbaked = find_install_candidate(current_version, versions, min_age_days)
            except ValueError:
                device_failed(f"  [SKIP] Could not parse currently running version {current_version!r}.\n")
                continue
            if next_hotfix is None and newest_unbaked is None:
                print(f"  [*] No newer hotfix available for {current_version}.")
            elif next_hotfix is None and parse_released_on(newest_unbaked["released"]) is None:
                print(f"  [*] Newer hotfix {newest_unbaked['version']} found, but its release date is unknown "
                      f"(released-on {newest_unbaked['released']!r}) — not installing it automatically.")
            elif next_hotfix is None:
                print(f"  [*] Newer hotfix {newest_unbaked['version']} found but not baked "
                      f"{min_age_days}+ day(s) yet (released {newest_unbaked['released']}).")
            else:
                target = next_hotfix["version"]
                if hop is not None:
                    print(f"  [*] Hopping trains: {current_version} → {target} (released "
                          f"{hop['released']}; PANOS_AUTOMATIC_HOP_MIN_HOTFIX={hop_min_hotfix}).")
                if newest_unbaked is not None and parse_released_on(newest_unbaked["released"]) is None:
                    print(f"  [*] {newest_unbaked['version']}'s release date is unknown (released-on "
                          f"{newest_unbaked['released']!r}) — installing {target}, the newest baked hotfix.")
                elif newest_unbaked is not None:
                    print(f"  [*] {newest_unbaked['version']} (released {newest_unbaked['released']}) "
                          f"isn't baked yet — installing {target}, the newest baked hotfix.")
                # A target already waiting for a reboot (an earlier run's install
                # whose poll timed out, or a manual install) counts as installed:
                # PAN-OS would otherwise run the whole install again.
                swm_status = get_swm_status(hostname, api_key)
                if swm_status is not None and find_pending_change_version(swm_status) == target:
                    print(f"  [*] {target} is already installed and waiting for a reboot — "
                          f"not downloading or installing it again.")
                    installed_version = target
                else:
                    api_key = check_key_remaining(hostname, username, get_password, api_key, "--automatic")
                    if not api_key:
                        continue
                    ok = True
                    if next_hotfix["downloaded"].lower() != "yes":
                        ok = download_firmware(hostname, api_key, target)
                    if ok:
                        ok = install_firmware(hostname, api_key, target)
                        if not ok:
                            # The install may still have completed on the device (a
                            # poll that ran out of time, a lost connection)
                            swm_status = get_swm_status(hostname, api_key)
                            if swm_status is not None and find_pending_change_version(swm_status) == target:
                                print(f"  [*] {target} is waiting for a reboot after all — "
                                      f"treating the install as done.")
                                ok = True
                    if ok:
                        installed_version = target
                        versions = get_available_firmware(hostname, api_key) or versions
                    else:
                        device_failed(f"  [ERROR] Automatic download or install of {target} failed.")
                        if current_api_key(api_key) in _dead_keys:
                            print()
                            continue

            prune_hotfix_train(hostname, api_key, versions, current_version, keep_versions,
                                protect_version=installed_version)

            if installed_version:
                try:
                    mark_pending_reboot(hostname)
                except OSError as e:
                    device_failed(f"  [ERROR] Could not write {automatic_marker_file(hostname)} "
                                  f"({e.strerror or e}): {hostname} installed {installed_version} "
                                  f"but will not be rebooted by --reboot-pending.")
                else:
                    print(f"  [*] Marked pending reboot for --reboot-pending to handle.")
            print()
        finally:
            release_automatic_lock(hostname)


def run_reboot_pending(devices: list[str], username: str, get_password) -> None:
    """--reboot-pending: reboot, or confirm the reboot of, each device --automatic marked."""
    global _device_work_failed
    # A cron tool: it never prompts for a password, also at a terminal, in either phase (as
    # --reboot-at-time doesn't after its sleep). Without PANOS_PASSWORD (or -p's answer at the start), a key that needs one isn't
    # renewed: the device waits, with the --fetch-key advice, and nothing counts as a rejected login.
    get_password = password_fn_for(get_password, "no-prompt")
    # Empty means the default, as for the other optional settings
    window_start_raw = os.getenv("PANOS_AUTOMATIC_REBOOT_WINDOW_START") or "02:00"
    window_start = window_start_raw.strip()
    if not re.match(r'^([01]?\d|2[0-3]):([0-5]\d)$', window_start):
        print(f"[ERROR] PANOS_AUTOMATIC_REBOOT_WINDOW_START must be HH:MM "
              f"— got {window_start_raw!r}.")
        sys.exit(1)

    window_length_raw = (os.getenv("PANOS_AUTOMATIC_REBOOT_WINDOW_LENGTH") or "30m").strip()
    try:
        window_length_seconds = parse_duration(window_length_raw)
    except ValueError as e:
        print(f"[ERROR] {e}")
        sys.exit(1)

    for hostname in devices:
        marker_path = automatic_marker_file(hostname)
        if not os.path.exists(marker_path):
            continue

        print(f"\n{'='*70}")
        print(f"  Device: {hostname}")
        print(f"{'='*70}")

        try:
            locked = acquire_automatic_lock(hostname)
        except LockFolderNotWritable as e:
            device_failed(f"  [ERROR] Could not take the lock {automatic_lock_file(hostname)} ({e.strerror}) "
                          f"— skipping {hostname}.\n")
            continue
        if not locked:
            print(f"  [*] Another --automatic, --reboot-pending or --yolo-next-hotfix run appears to be "
                  f"handling this device — skipping.\n")
            continue
        try:
            state = read_pending_reboot_state(hostname)
            if state is not None:
                # Phase 2: a reboot was already sent — confirm it actually
                # landed rather than firing another one at a device that
                # might still be mid-boot from the first. Not window-gated:
                # confirming isn't a new maintenance action, so there's no
                # reason to delay it until tomorrow's window.
                #
                # elapsed_seconds/grace_exceeded are computed up front,
                # before the reachability/auth checks below, so a device
                # stuck unreachable or unauthenticatable past the grace
                # period still escalates to the same persistent [WARNING]
                # as one that's reachable but never confirms — rather
                # than that being masked by an endlessly-repeating
                # routine "not reachable"/"could not authenticate" line.
                sent_at, expected_version = state
                elapsed_seconds = (datetime.datetime.now(datetime.timezone.utc) - sent_at).total_seconds()
                grace_exceeded = elapsed_seconds > REBOOT_CONFIRMATION_GRACE_SECONDS

                reachable = check_host_reachable(hostname)
                # A booting device answers with transport errors and refused
                # keys for a minute or two, so what the checks print is
                # shown only if the reboot is confirmed, the grace period is
                # past, a device failure was recorded, or under --debug.
                # _device_work_failed is cleared around them to see whether
                # they record one, then restored. An expired-key answer
                # (classify_rejection()) or a key renewal is always shown: a
                # booting device answers "Invalid Credential" or "API Key
                # Certificate Not Configured" (BOOT_REFUSALS), never that.
                failed_before, _device_work_failed = _device_work_failed, False
                key_events_before = _key_events
                captured = io.StringIO()
                try:
                    with contextlib.redirect_stdout(captured):
                        # No keygen for a refused or missing key while confirming: a booting device
                        # refuses the key ("Invalid Credential" or "API Key Certificate Not Configured")
                        # and the keygen. An expired key is renewed.
                        api_key = (resolve_api_key(hostname, username, password_fn_for(get_password, "confirm"))
                                   if reachable else None)
                        confirmed = bool(reachable and api_key
                                         and reboot_confirmed(hostname, api_key, expected_version, sent_at))
                except BaseException:
                    print(captured.getvalue(), end="")
                    raise
                finally:
                    failed_here = _device_work_failed
                    _device_work_failed = failed_before or failed_here
                if confirmed or grace_exceeded or failed_here or DEBUG or _key_events != key_events_before:
                    print(captured.getvalue(), end="")

                if confirmed:
                    print(f"  [✓] Confirmed rebooted into {expected_version} — clearing marker.\n")
                    os.remove(marker_path)
                    continue

                if grace_exceeded:
                    detail = ""
                    if not reachable:
                        detail = " — device is also currently unreachable"
                    elif not api_key:
                        detail = " — could not authenticate to check"
                    device_failed(f"  [WARNING] Reboot sent {elapsed_seconds / 3600:.1f}h ago, still not "
                                  f"confirmed on {expected_version}{detail} — check the device manually.\n")
                elif not reachable:
                    print(f"  [*] {hostname} is not reachable — will check again next run.\n")
                elif not api_key:
                    print(f"  [*] Could not authenticate — will check again next run.\n")
                else:
                    print(f"  [*] Reboot sent, not confirmed yet — will check again next run.\n")
                continue

            # Phase 1: no reboot sent yet — verify one is still actually
            # pending, and fire it if we're in the current reboot window.
            if not is_within_reboot_window(window_start, window_length_seconds):
                print(f"  [*] Outside the current reboot window ({window_start}, "
                      f"{window_length_raw}) — will check again next run.\n")
                continue

            if not check_host_reachable(hostname):
                device_failed(f"  [SKIP] {hostname} is not reachable — will retry next run.\n")
                continue
            api_key = resolve_api_key(hostname, username, get_password)
            if not api_key:
                device_failed(f"  [SKIP] Could not authenticate — will retry next run.\n")
                continue
            swm_status = get_swm_status(hostname, api_key)
            if swm_status is None:
                device_failed(f"  [SKIP] Could not retrieve partition status — will retry next run.\n")
                continue
            pending_version = find_pending_change_version(swm_status)
            if not pending_version:
                empty_partition = find_pending_change_without_image(swm_status)
                if empty_partition:
                    print(f"  {pending_change_without_image_warning(empty_partition)}")
                print(f"  [*] Nothing pending anymore — clearing stale marker.\n")
                os.remove(marker_path)
                continue
            api_key = check_key_remaining(hostname, username, get_password, api_key, "--reboot-pending")
            if not api_key:
                continue
            print(f"  [*] {pending_version} is pending — rebooting.")
            sent_at = datetime.datetime.now(datetime.timezone.utc)
            success = reboot_device(hostname, api_key)
            if not success:
                device_failed()
            else:
                try:
                    mark_pending_reboot(hostname, sent_at=sent_at, expected_version=pending_version)
                except OSError as e:
                    device_failed(f"  [ERROR] Could not write {marker_path} ({e.strerror or e}): "
                                  f"the reboot of {hostname} was sent, but --reboot-pending can't "
                                  f"confirm it.")
            print()
        finally:
            release_automatic_lock(hostname)


def run_list_downloaded_versions(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--list-downloaded-versions, optionally after --refresh: print each device's downloaded versions."""
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if args.refresh:
            if not refresh_software_list(hostname, api_key):
                device_failed()
        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        print_firmware_table(versions)
        print()


def run_check_for_next_hotfix(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--check-for-next-hotfix, optionally after --refresh: report a newer hotfix per device.
    With a bare --download, also download it on each device that hasn't got it yet."""
    download = args.download is True
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if args.refresh:
            if not refresh_software_list(hostname, api_key):
                device_failed()
        versions = get_available_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        current_version = next((v["version"] for v in versions if v["current"].lower() == "yes"), None)
        if not current_version:
            device_failed(f"  [SKIP] Could not determine the currently running version.\n")
            continue
        try:
            highest = find_next_hotfix(current_version, versions)
        except ValueError:
            device_failed(f"  [SKIP] Could not parse currently running version {current_version!r}.\n")
            continue
        print(f"  Currently running: {current_version}")
        if highest and download:
            if highest["downloaded"].lower() == "yes":
                print(f"  [*] Newer hotfix available: {highest['version']} (already downloaded — nothing to download)")
            else:
                print(f"  [*] Newer hotfix available: {highest['version']} (not downloaded — downloading it)")
                api_key = check_key_remaining(hostname, username, get_password, api_key, "--download")
                if api_key and not download_firmware(hostname, api_key, highest["version"]):
                    device_failed()
        elif highest:
            status = "already downloaded" if highest["downloaded"].lower() == "yes" else "not downloaded — use --download to fetch it"
            print(f"  [*] Newer hotfix available: {highest['version']} ({status})")
        else:
            print(f"  [*] No newer hotfix available for the running version's maintenance release.")
        print()


YOLO_NEXT_HOTFIX_POLL_SECONDS = 30  # --yolo-next-hotfix: how often the reboot wait checks the device


def format_wait(seconds: int) -> str:
    """A wait such as PANOS_YOLO_NEXT_HOTFIX_WAIT's, as "30 min" or "45 s"."""
    return f"{seconds // 60} min" if seconds >= 60 and seconds % 60 == 0 else f"{seconds} s"


def wait_for_reboot(hostname: str, api_key: str, expected_version: str, sent_at: datetime.datetime,
                    wait_seconds: int, username: str, get_password) -> bool:
    """--yolo-next-hotfix: after a reboot sent at sent_at, check the
    device every YOLO_NEXT_HOTFIX_POLL_SECONDS until it answers on
    expected_version with an uptime shorter than the time since sent_at (as
    reboot_confirmed() judges), for at most wait_seconds after sent_at. A
    booting device refuses valid keys for a minute or two: any answer short
    of that, a 403 "API Error: Invalid Credential" or "API Error: API Key
    Certificate Not Configured" (BOOT_REFUSALS) included, means "not
    back yet", with no keygen. A 403 saying the key has expired
    (classify_rejection(); the device is up) is renewed with the password,
    once, as everywhere else, and the wait goes on with the new key; a
    renewal that fails doesn't count towards MAX_CONSECUTIVE_AUTH_FAILURES
    (password_fn_for()'s "confirm" function). Each state the checks see
    (no answer on port 443; the port open but no answer from the API; still
    answering on the old version) gets one progress line (progress_line()),
    with a dot per further check in that state; under --debug each check
    prints its own line, with the time since the reboot. What the requests
    print is shown under --debug, or when a key expired or was renewed. True
    once the device is back on expected_version, saying how long after the
    reboot; False, with why, when it came back on another version or the
    wait ran out."""
    user, _, path = key_source(hostname, username, get_password)
    _key_sources[hostname] = (user, password_fn_for(get_password, "confirm"), path)
    while True:
        elapsed = (datetime.datetime.now(datetime.timezone.utc) - sent_at).total_seconds()
        if elapsed >= wait_seconds:
            end_progress_line()
            print(f"  [ERROR] {hostname} isn't back on {expected_version} {format_wait(wait_seconds)} after the "
                  f"reboot (PANOS_YOLO_NEXT_HOTFIX_WAIT) — check the device.")
            return False
        time.sleep(min(YOLO_NEXT_HOTFIX_POLL_SECONDS, wait_seconds - elapsed))
        elapsed = (datetime.datetime.now(datetime.timezone.utc) - sent_at).total_seconds()
        captured = io.StringIO()
        key_events_before = _key_events
        with contextlib.redirect_stdout(captured):
            reachable = check_host_reachable(hostname, timeout=5)
            info = get_system_info(hostname, api_key) if reachable else None
        if DEBUG or _key_events != key_events_before:
            print(captured.getvalue(), end="")
        uptime_seconds = parse_uptime(info["uptime"]) if info else None
        rebooted = uptime_seconds is not None and uptime_seconds < elapsed
        if rebooted:
            end_progress_line()
        if rebooted and info["sw-version"] == expected_version:
            print(f"  [✓] {hostname} is back on {expected_version} ({format_duration(elapsed)} "
                  f"after the reboot was sent).")
            return True
        if rebooted:
            print(f"  [ERROR] {hostname} rebooted but came back on {info['sw-version']}, not {expected_version} — "
                  f"it may have reverted on boot; check the device.")
            return False
        if info is not None:
            state = f"still answering on {info['sw-version'] or '?'}, not rebooted yet"
        elif reachable:
            state = "not back yet: port 443 open, no answer from the API"
        else:
            state = "not back yet: no answer on port 443"
        progress_line(state, f"  [*] ... {state}" + (f" ({format_duration(elapsed)})" if DEBUG else ""))


def yolo_next_hotfix_device(args: argparse.Namespace, hostname: str, username: str, get_password,
                            wait_seconds: int) -> str | None:
    """--yolo-next-hotfix on one device: pick the highest hotfix for the
    running maintenance release as --check-for-next-hotfix does (no bake
    check), download it if needed, install it, reboot, and wait until the
    device is back on it. Returns what happened ("no newer hotfix (...)",
    "updated: X → Y"), or None when anything failed, having said why."""
    api_key = connect_device(hostname, username, get_password)
    if not api_key:
        return None
    if args.refresh and not refresh_software_list(hostname, api_key):
        return None
    versions = get_available_firmware(hostname, api_key)
    if versions is None:
        print(f"  [ERROR] Could not retrieve firmware info.")
        return None
    current_version = next((v["version"] for v in versions if v["current"].lower() == "yes"), None)
    if not current_version:
        print(f"  [ERROR] Could not determine the currently running version.")
        return None
    try:
        target = find_next_hotfix(current_version, versions)
    except ValueError:
        print(f"  [ERROR] Could not parse currently running version {current_version!r}.")
        return None
    print(f"  Currently running: {current_version}")
    if target is None:
        print(f"  [*] No newer hotfix available for the running version's maintenance release — nothing to do.")
        return f"no newer hotfix (on {current_version})"
    version = target["version"]
    downloaded = target["downloaded"].lower() == "yes"
    print(f"  [*] Newer hotfix: {version} ({'already downloaded' if downloaded else 'not downloaded — downloading it'}); "
          f"installing it and rebooting.")
    api_key = check_key_remaining(hostname, username, get_password, api_key, "--yolo-next-hotfix")
    if not api_key:
        return None
    if not downloaded and not download_firmware(hostname, api_key, version):
        return None
    if not install_firmware(hostname, api_key, version):
        return None
    sent_at = datetime.datetime.now(datetime.timezone.utc)
    if not reboot_device(hostname, api_key):
        return None
    print(f"  [*] Waiting up to {format_wait(wait_seconds)} for {hostname} to come back on {version} ...")
    if not wait_for_reboot(hostname, api_key, version, sent_at, wait_seconds, username, get_password):
        return None
    return f"updated: {current_version} → {version}"


def run_yolo_next_hotfix(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--yolo-next-hotfix, optionally after --refresh: one device at a
    time, install the highest hotfix for its running maintenance release and
    reboot, then wait until it is back on it before the next. Each device is
    worked on under its --automatic/--reboot-pending lock, so none of
    them runs alongside on it; a lock held by another run is a failure. Any
    failure stops the run: the devices after it aren't touched. Prunes nothing
    and leaves no marker for --reboot-pending."""
    wait_raw = (os.getenv("PANOS_YOLO_NEXT_HOTFIX_WAIT") or "30m").strip()
    try:
        wait_seconds = parse_duration(wait_raw)
    except ValueError as e:
        print(f"[ERROR] PANOS_YOLO_NEXT_HOTFIX_WAIT: {e}")
        sys.exit(1)
    print(f"[*] Installing the next hotfix and rebooting, one device at a time, on {len(devices)} device(s) ...")
    outcomes: dict[str, str] = {}
    for hostname in devices:
        print_device_header(hostname)
        try:
            locked = acquire_automatic_lock(hostname)
        except LockFolderNotWritable as e:
            print(f"  [ERROR] Could not take the lock {automatic_lock_file(hostname)} ({e.strerror}) "
                  f"— not touching {hostname}.")
            locked = False
        else:
            if not locked:
                print(f"  [ERROR] Another --automatic, --reboot-pending or --yolo-next-hotfix run holds "
                      f"{automatic_lock_file(hostname)} — not touching {hostname}.")
        if not locked:
            outcome = None
        else:
            try:
                outcome = yolo_next_hotfix_device(args, hostname, username, get_password, wait_seconds)
            finally:
                release_automatic_lock(hostname)
        if outcome is None:
            device_failed(f"  [ERROR] {hostname} failed — stopping here: the devices after it aren't touched.\n")
            outcomes[hostname] = "failed"
            break
        outcomes[hostname] = outcome
        print()
    print(f"{'='*70}")
    print(f"  Summary")
    print(f"{'='*70}")
    for hostname in devices:
        print(f"  {hostname} — {outcomes.get(hostname, 'not started')}")


def run_show_pending(devices: list[str], username: str, get_password) -> None:
    """--show-pending: print each device's partition state and the version pending a reboot."""
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        swm_status = get_swm_status(hostname, api_key)
        if swm_status is None:
            device_failed(f"  [SKIP] Could not retrieve partition status — skipping device.\n")
            continue
        for line in swm_status.splitlines():
            print(f"  {format_swm_status_line(line)}")
        pending_version = find_pending_change_version(swm_status)
        empty_partition = find_pending_change_without_image(swm_status)
        if pending_version:
            print(f"\n  [*] Pending activation on reboot: {pending_version}")
        elif empty_partition:
            print(f"\n  {pending_change_without_image_warning(empty_partition)}")
        else:
            print(f"\n  [*] No version pending — reboot will not change the running version.")
        print()


def run_refresh(devices: list[str], username: str, get_password) -> None:
    """--refresh alone: refresh each device's software list."""
    print(f"[*] Refreshing software list on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if not refresh_software_list(hostname, api_key):
            device_failed()
        print()


def run_download(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--download VERSION, optionally after --refresh: download a PAN-OS version to each device."""
    version = args.download.strip()
    if not validate_version(version):
        print(f"[ERROR] Invalid version string: {version!r} — expected format: 11.2.1 or 11.2.1-h3")
        sys.exit(1)
    print(f"[*] Downloading PAN-OS {version} on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--download")
        if not api_key:
            continue
        if args.refresh:
            if not refresh_software_list(hostname, api_key):
                device_failed()
        if not download_firmware(hostname, api_key, version):
            device_failed()
        print()


def run_delete_lt_version(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--delete-lt-version VERSION, optionally after --refresh: delete older non-base versions."""
    threshold = args.delete_lt_version.strip()
    if not validate_version(threshold):
        print(f"[ERROR] Invalid version string: {threshold!r} — expected format: 11.2.1 or 11.2.1-h3")
        sys.exit(1)
    print(f"[*] Deleting versions older than {threshold} on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--delete-lt-version")
        if not api_key:
            continue
        if args.refresh:
            if not refresh_software_list(hostname, api_key):
                device_failed()
        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        versions, num_malformed = filter_malformed_versions(versions)
        if num_malformed:
            print(f"  [WARNING] Ignoring {num_malformed} entr{'y' if num_malformed == 1 else 'ies'} "
                  f"with a malformed version string.")
        downloaded_versions = {v["version"] for v in versions}
        candidates = sorted(
            {v["version"] for v in versions if version_lt(v["version"], threshold)},
            key=parse_version
        )
        if not candidates:
            print(f"  [INFO] No downloaded non-base versions older than {threshold}.")
            print()
            continue
        if all(is_base_version(version, versions) for version in candidates):
            # Base versions are never deleted here, so the partition status
            # isn't read: the software list says which one is running
            kept = {v["version"]: ["running" if v["current"].lower() == "yes" else "base"] for v in versions}
            print(f"  [INFO] Every downloaded version older than {threshold} is kept — nothing to delete.")
        else:
            guard = deletion_guard(hostname, api_key, versions)
            if guard is None:
                continue
            kept = guard[0]
            print(f"  Deletion candidates (< {threshold}): {', '.join(candidates)}")
        print(f"  {'-'*66}")
        succeeded, failed, skipped = process_deletion_candidates(
            hostname, api_key, candidates, versions, downloaded_versions, kept, matched=True
        )
        print(f"  Deletion complete — Succeeded: {succeeded}  Failed: {failed}  Skipped: {skipped}")
        if failed:
            device_failed()
        print()


def run_delete_wc_version(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--delete-wc-version PATTERN, optionally after --refresh: delete matching non-base versions."""
    pattern = args.delete_wc_version.strip()
    print(f"[*] Deleting versions matching '{pattern}' on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--delete-wc-version")
        if not api_key:
            continue
        if args.refresh:
            if not refresh_software_list(hostname, api_key):
                device_failed()
        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        versions, num_malformed = filter_malformed_versions(versions)
        if num_malformed:
            print(f"  [WARNING] Ignoring {num_malformed} entr{'y' if num_malformed == 1 else 'ies'} "
                  f"with a malformed version string.")
        downloaded_versions = {v["version"] for v in versions}
        candidates = sorted(
            {v["version"] for v in versions if fnmatch.fnmatch(v["version"], pattern)},
            key=parse_version
        )
        if not candidates:
            print(f"  [INFO] No downloaded non-base versions matching '{pattern}'.")
            print()
            continue
        if all(is_base_version(version, versions) for version in candidates):
            # Base versions are never deleted here, so the partition status
            # isn't read: the software list says which one is running
            kept = {v["version"]: ["running" if v["current"].lower() == "yes" else "base"] for v in versions}
            print(f"  [INFO] Every downloaded version matching '{pattern}' is kept — nothing to delete.")
        else:
            guard = deletion_guard(hostname, api_key, versions)
            if guard is None:
                continue
            kept = guard[0]
            print(f"  Deletion candidates ({pattern}): {', '.join(candidates)}")
        print(f"  {'-'*66}")
        succeeded, failed, skipped = process_deletion_candidates(
            hostname, api_key, candidates, versions, downloaded_versions, kept, matched=True
        )
        print(f"  Deletion complete — Succeeded: {succeeded}  Failed: {failed}  Skipped: {skipped}")
        if failed:
            device_failed()
        print()


def run_yolo_delete_fw(devices: list[str], username: str, get_password) -> None:
    """--yolo-delete-fw: delete every downloaded version except base versions, the
    running version, the versions on the other system partitions and in maint,
    and any pending version. No confirmation; never deletes without the partitions."""
    print(f"[*] Deleting every downloaded version that isn't kept on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--yolo-delete-fw")
        if not api_key:
            continue
        versions = get_available_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        versions, num_malformed = filter_malformed_versions(versions)
        if num_malformed:
            print(f"  [WARNING] Ignoring {num_malformed} entr{'y' if num_malformed == 1 else 'ies'} "
                  f"with a malformed version string.")
        guard = deletion_guard(hostname, api_key, versions)
        if guard is None:
            continue
        reasons, swm_status = guard
        empty_partition = find_pending_change_without_image(swm_status)
        if empty_partition:
            print(f"  {pending_change_without_image_warning(empty_partition)}")

        downloaded_versions = {v["version"] for v in versions if v["downloaded"].lower() == "yes"}
        kept = sorted((v for v in reasons if v in downloaded_versions), key=parse_version)
        candidates = sorted(downloaded_versions - set(reasons), key=parse_version)

        keeping = ", ".join(f"{v} ({', '.join(reasons[v])})" for v in kept)
        print(f"  Keeping: {keeping or 'nothing'}")
        if not candidates:
            print(f"  [*] Nothing to delete.")
            print()
            continue
        print(f"  Deleting: {', '.join(candidates)}")
        print(f"  {'-'*66}")
        succeeded, failed, skipped = process_deletion_candidates(
            hostname, api_key, candidates, versions, downloaded_versions, reasons
        )
        print(f"  Deletion complete — Succeeded: {succeeded}  Failed: {failed}  Skipped: {skipped}")
        if failed:
            device_failed()
        print()


def run_install(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """--install VERSION, optionally with --reboot: install a downloaded PAN-OS version on each device."""
    version = args.install.strip()
    if not validate_version(version):
        print(f"[ERROR] Invalid version string: {version!r} — expected format: 11.2.1 or 11.2.1-h3")
        sys.exit(1)
    print(f"[*] Installing PAN-OS {version} on {len(devices)} device(s) ...")
    for hostname in devices:
        print_device_header(hostname)
        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        api_key = check_key_remaining(hostname, username, get_password, api_key, "--install")
        if not api_key:
            continue
        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue
        if not any(v["version"] == version for v in versions):
            device_failed(f"  [SKIP] PAN-OS {version} is not downloaded — run --download {version} first.\n")
            continue
        success = install_firmware(hostname, api_key, version)
        if not success:
            device_failed()
        elif args.reboot and not reboot_device(hostname, api_key):
            device_failed()
        print()


def run_list_or_delete(args: argparse.Namespace, devices: list[str], username: str, get_password) -> None:
    """No action switch, or --delete VERSION[,VERSION,...]: list the downloaded versions, or delete the given ones."""
    to_delete = [v.strip() for v in args.delete.split(",") if v.strip()] if args.delete else []
    for version in to_delete:
        if not validate_version(version):
            print(f"[ERROR] Invalid version string: {version!r} — expected format: 11.2.1 or 11.2.1-h3")
            sys.exit(1)

    for hostname in devices:
        print_device_header(hostname)

        api_key = connect_device(hostname, username, get_password)
        if not api_key:
            continue
        if to_delete:
            api_key = check_key_remaining(hostname, username, get_password, api_key, "--delete")
            if not api_key:
                continue

        versions = get_downloaded_firmware(hostname, api_key)
        if versions is None:
            device_failed(f"  [SKIP] Could not retrieve firmware info — skipping device.\n")
            continue

        if not to_delete:
            print_firmware_table(versions)
        else:
            downloaded_versions = {v["version"] for v in versions}
            guard = deletion_guard(hostname, api_key, versions)
            if guard is None:
                continue

            print(f"  Deletion request: {', '.join(to_delete)}")
            print(f"  {'-'*66}")

            succeeded, failed, skipped = process_deletion_candidates(
                hostname, api_key, to_delete, versions, downloaded_versions, guard[0], explicit=True
            )

            print(f"  Deletion complete — Succeeded: {succeeded}  Failed: {failed}  Skipped: {skipped}")
            if failed:
                device_failed()

        print()


class _StoreTrueNotingEarlier(argparse.Action):
    """store_true that also records, as given_before_<dest>, which options were already set
    when it was seen, so main() can word a conflict as argparse would."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=False, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, f"given_before_{self.dest}",
                {name for name, value in vars(namespace).items() if value not in (None, False)})
        setattr(namespace, self.dest, True)


# ---------------------------------------------------------------------------
# Which options combine
# ---------------------------------------------------------------------------

# One table holds the combination rules. main()'s argument checks (check_action_switches(),
# check_modifiers_and_devices()) and --help (its groups, each modifier's "works with" and the
# "Allowed combinations" section) are built from it, so the checks, --help and setup.md, which points
# to --help, can't disagree. A refusal is a usage error: exit status 2, before .env is read or any
# device is contacted.

# The action switches: exactly one per run, apart from the pairs in ACTION_PAIRS.
ACTION_SWITCHES = (
    "--delete", "--delete-lt-version", "--delete-wc-version", "--yolo-delete-fw", "--download", "--install",
    "--list-downloaded-versions", "--show-pending", "--fetch-key", "--refresh-licenses", "--gp-refresh",
    "--gp-list", "--gp-download", "--gp-activate", "--automatic", "--reboot-pending", "--yolo-next-hotfix",
    "--check-for-next-hotfix",
)
# The pairs of action switches allowed together. In a pair the second takes no value: --download without
# a VERSION downloads the hotfix --check-for-next-hotfix finds. Any other pair is refused.
ACTION_PAIRS = (
    ("--check-for-next-hotfix", "--download"),
)
# The modifiers: for each, the action switches it works with, and whether it also runs alone, as the
# run's only action (--refresh refreshes and exits; --reboot-at-time reboots). A modifier is refused
# with any action switch it doesn't work with, and with another modifier that runs alone unless it works
# with that one; one that doesn't run alone is refused without an action it works with.
MODIFIERS = {
    "--reboot": (("--install",), False),
    "--refresh": (("--download", "--delete-lt-version", "--delete-wc-version", "--list-downloaded-versions",
                   "--check-for-next-hotfix", "--yolo-next-hotfix"), True),
    "--reboot-at-time": (("--install",), True),
}
# A value that narrows a modifier: (modifier, value in any case, action switch, what to do instead).
# --reboot-at-time now reboots straight away, so it doesn't go with --install, which has --reboot.
VALUE_RULES = (
    ("--reboot-at-time", "now", "--install", "use --install VERSION --reboot"),
)
# Action switches that need a modifier: none here.
REQUIRES: dict[str, str] = {}
# Action switches that take no hostname or --all-devices: none here, so every one needs one or the other.
NO_DEVICES: tuple[str, ...] = ()


def in_argparse_group(flag: str) -> bool:
    """Whether an action switch goes in argparse's mutually exclusive group, which refuses a second
    switch from the group as it parses ("argument X: not allowed with argument Y"). The first of each
    pair stays out, so that the pair parses, and so do the action switches that take no device, as
    they always did; check_action_switches() refuses every other pair they're in, after parsing, in the
    same words. Keeping the group as it was keeps -h and --version as they were: given after a pair the
    group refuses, they're refused with it (exit 2); otherwise they print and exit 0."""
    return flag not in NO_DEVICES and flag not in {first for first, _ in ACTION_PAIRS}


def _join_or(flags) -> str:
    flags = list(flags)
    return flags[0] if len(flags) == 1 else f"{', '.join(flags[:-1])} or {flags[-1]}"


def works_with(modifier: str) -> str:
    """The end of a modifier's --help, from MODIFIERS: "works with: A, B, or alone"."""
    actions, alone = MODIFIERS[modifier]
    shown = []
    for action in actions:
        narrowed = [value for mod, value, act, _ in VALUE_RULES if mod == modifier and act == action]
        shown.append(f"{action} (not {', '.join(narrowed)})" if narrowed else action)
        if REQUIRES.get(action) == modifier:
            shown[-1] += ", which needs it"
    return "works with: " + ", ".join(shown + (["or alone"] if alone else []))


def combinations_epilog(parser: argparse.ArgumentParser) -> str:
    """--help's closing "Allowed combinations" section, from the table: every allowed pairing, with
    each action switch's or pair's optional modifiers in brackets, except that modifiers which exclude
    each other get a line each; then the modifiers that run alone."""
    options = {a.option_strings[0]: a for a in parser._actions if a.option_strings}

    def shown(flag, bare=False, action=None):
        metavar = None if bare else options[flag].metavar
        if metavar and action:
            for mod, value, act, _ in VALUE_RULES:
                if mod == flag and act == action:
                    metavar = "|".join(m for m in metavar.split("|") if m.lower() != value)
        return f"{flag} {metavar}" if metavar else flag

    def excludes(m1, m2):
        return (MODIFIERS[m2][1] and m2 not in MODIFIERS[m1][0]) or (MODIFIERS[m1][1] and m1 not in MODIFIERS[m2][0])

    lines = []
    groups = [(pair, " ".join(shown(f, bare=True) for f in pair)) for pair in ACTION_PAIRS]
    groups += [((action,), shown(action)) for action in ACTION_SWITCHES if action in options]
    for actions, text in groups:
        mods = [m for m in MODIFIERS if m in options and all(a in MODIFIERS[m][0] for a in actions)]
        needed = [m for m in mods if any(REQUIRES.get(a) == m for a in actions)]
        optional = [m for m in mods if m not in needed]
        text += "".join(f" {shown(m)}" for m in needed)
        if any(excludes(m1, m2) for m1 in optional for m2 in optional if m1 != m2):
            lines += [f"{text} {shown(m, action=actions[0])}" for m in optional]
        elif optional or needed:
            lines.append(text + "".join(f" [{shown(m, action=actions[0])}]" for m in optional))
    lines += [shown(m) for m in MODIFIERS if m in options and MODIFIERS[m][1]]
    return ("Notes:\n"
            "  The general options go with every action.\n"
            "  A combination that isn't allowed is refused with exit status 2, before any device is contacted.\n"
            "  A value that starts with \"-\" is written with \"=\": --delete-wc-version='-p*'. As a separate\n"
            "  word (--delete-wc-version '-p*') it is read as an option, and refused (exit 2).\n"
            "\n"
            "Allowed combinations:\n"
            + "".join(f"  {line}\n" for line in lines)
            + "Every other action switch runs on its own. Any other pair of actions is refused (exit 2).")


def _given(parser: argparse.ArgumentParser, args: argparse.Namespace):
    """The parser's options by their first name, and a test of whether one was given."""
    options = {a.option_strings[0]: a for a in parser._actions if a.option_strings}

    def given(flag):
        return flag in options and getattr(args, options[flag].dest) not in (None, False)
    return options, given


def check_action_switches(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """main()'s check of two action switches given together, from the table above, after
    argparse has refused a second switch from its group: any pair not in ACTION_PAIRS is refused as
    argparse words it, parser.error(), exit status 2."""
    options, given = _given(parser, args)

    def name(flag):
        return "/".join(options[flag].option_strings)

    def earlier(a, b):
        """Whether a was given before b, from the given_before_<dest> of the one outside argparse's group."""
        if hasattr(args, f"given_before_{options[b].dest}"):
            return options[a].dest in getattr(args, f"given_before_{options[b].dest}")
        return options[b].dest not in getattr(args, f"given_before_{options[a].dest}", set())

    # As argparse words it: "argument <the later one>: not allowed with argument <the earlier one>"
    actions = [flag for flag in ACTION_SWITCHES if given(flag)]
    pairs = {frozenset(pair) for pair in ACTION_PAIRS}
    for i, a in enumerate(actions):
        for b in actions[i + 1:]:
            if frozenset((a, b)) not in pairs:
                first, later = (a, b) if earlier(a, b) else (b, a)
                parser.error(f"argument {name(later)}: not allowed with argument {name(first)}")


def check_modifiers_and_devices(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """main()'s checks of the modifiers against the action switches given and against each other, and
    of the devices, from the table above. Any refusal is parser.error(), exit status 2."""
    options, given = _given(parser, args)
    actions = [flag for flag in ACTION_SWITCHES if given(flag)]

    # A modifier against the action switches given, and the other modifiers that run alone
    for modifier, (works, alone) in MODIFIERS.items():
        if not given(modifier):
            continue
        value = getattr(args, options[modifier].dest)
        for mod, rule_value, action, instead in VALUE_RULES:
            if mod == modifier and isinstance(value, str) and value.lower() == rule_value and given(action):
                parser.error(f"{modifier} {rule_value} cannot be combined with {action}: {instead}")
        if not alone and not any(flag in works for flag in actions):
            parser.error(f"{modifier} can only be used together with {_join_or(works)}")
        others = actions + [m for m in MODIFIERS if m != modifier and MODIFIERS[m][1] and given(m)]
        refused = [flag for flag in others if flag not in works]
        if refused:
            parser.error(f"{modifier} cannot be combined with {', '.join(refused)}: it only works "
                         f"{'alone or ' if alone else ''}with {_join_or(works)}")

    # The devices: an action switch in NO_DEVICES takes none, and needs its modifier; any other run
    # needs a hostname or --all-devices
    for action in actions:
        if action in NO_DEVICES:
            ignored = [f"hostname {args.hostname!r}"] if args.hostname else []
            ignored += ["--all-devices"] if args.all_devices else []
            if ignored:
                parser.error(f"{action} cannot be combined with {', '.join(ignored)}")
            if action in REQUIRES and not given(REQUIRES[action]):
                parser.error(f"{action} requires {REQUIRES[action]} {options[REQUIRES[action]].metavar}")
    if not any(action in NO_DEVICES for action in actions) and not args.hostname and not args.all_devices:
        parser.error("one of the arguments hostname --all-devices is required")


def main():
    global DEBUG

    # --help groups the options as the combination table does, and ends with its "Allowed
    # combinations"
    parser = argparse.ArgumentParser(
        description="PanOS tool", allow_abbrev=False, add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    action_options = parser.add_argument_group("Actions (choose exactly one)")
    action_group = action_options.add_mutually_exclusive_group()
    modifier_options = parser.add_argument_group("Modifiers")
    general = parser.add_argument_group("General options")
    general.add_argument("-h", "--help", action="help", help="show this help message and exit")

    def add_option(flag, *aliases, **kwargs):
        """Add an option to the group the combination table puts it in: an action switch to
        argparse's mutually exclusive group (in_argparse_group()) or beside it, recording what was
        given before it, a modifier with its "works with" from MODIFIERS, anything else to the
        general options."""
        if flag in MODIFIERS:
            kwargs["help"] = f"{kwargs['help'].rstrip('.')}; {works_with(flag)}."
            return modifier_options.add_argument(flag, *aliases, **kwargs)
        if flag in ACTION_SWITCHES and in_argparse_group(flag):
            return action_group.add_argument(flag, *aliases, **kwargs)
        if flag in ACTION_SWITCHES:
            assert kwargs.pop("action") == "store_true", flag
            return action_options.add_argument(flag, *aliases, action=_StoreTrueNotingEarlier, **kwargs)
        return general.add_argument(flag, *aliases, **kwargs)

    device_group = general.add_mutually_exclusive_group()
    device_group.add_argument("hostname", nargs="?",
                              help="Firewall IP address or hostname. Comma-separated for multiple "
                                   "devices, e.g. fw1,fw2,fw3.")
    device_group.add_argument("--all-devices", action="store_true",
                              help=f"Run against all devices listed in '{DEVICES_FILE}'")

    add_option("-u", "--username", default=None,
               help="Username to authenticate as. Required, either here or via "
                    "PANOS_USERNAME in .env — there is no implicit default, so "
                    "routine runs don't fall back to using admin unconsciously.")
    add_option("-p", "--password", action="store_true",
               help="Prompt for the password for -u/--username at start, even if PANOS_PASSWORD "
                    "is set. Takes no value: a password is never given on the command line.")
    add_option("--allow-unverified-tls", action="store_true",
               help="Disable TLS certificate verification for HTTPS API calls. "
                    "Use only if the firewall uses a self-signed certificate and you accept the risk.")
    add_option("--version", action="version",
               version=f"panos-tool {__version__}")
    add_option("--debug", action="store_true",
               help="Print all API requests. Keys and passwords are redacted.")
    add_option("--debug-log", action="store_true",
               help="Append the full API dialogue to debug.log. Keys and passwords are redacted.")

    add_option(
        "--delete", metavar="VERSION[,VERSION,...]",
        help="Comma-separated list of firmware versions to delete. "
             "Skips the running version, every version debug swm status shows on a partition, and a "
             "base version that is in use (a partition's version in its release, or a downloaded "
             "version depending on it); deletes nothing if those can't be read or disagree."
    )
    add_option(
        "--delete-lt-version", metavar="VERSION",
        help="Delete all downloaded non-base versions strictly older than VERSION. "
             "Skips the running version, base versions and every version debug swm status shows on a "
             "partition; deletes nothing if those can't be read or disagree."
    )
    add_option(
        "--delete-wc-version", metavar="PATTERN",
        help="Delete all downloaded non-base versions matching a shell wildcard pattern, "
             "e.g. '11.2.7*'. Skips the running version, base versions and every version debug swm "
             "status shows on a partition; deletes nothing if those can't be read or disagree."
    )
    add_option(
        "--yolo-delete-fw", action="store_true",
        help="Delete every downloaded PAN-OS image except base versions, the running version, "
             "the version on the other partition, any pending version and the version in the "
             "maint partition. No confirmation: lists what it keeps and deletes, then deletes."
    )
    add_option(
        "--download", metavar="VERSION", nargs="?", const=True,
        help="Download a specific PAN-OS version to the device(s). "
             "Version must match the format 11.2.1 or 11.2.1-h3. "
             "Without a VERSION only together with "
             "--check-for-next-hotfix, which then downloads the hotfix it finds on each device "
             "(put the hostname before the options, or end with --all-devices: a word right "
             "after --download is read as its VERSION)."
    )
    add_option(
        "--install", metavar="VERSION",
        help="Install a specific PAN-OS version on the device(s). "
             "The version must already be downloaded. "
             "Use --reboot to automatically reboot after install."
    )
    add_option(
        "--list-downloaded-versions", action="store_true",
        help="List firmware versions already downloaded on the device(s). "
             "Does not contact Palo Alto update servers unless combined with --refresh."
    )
    add_option(
        "--show-pending", action="store_true",
        help="Show partition state and which version (if any) is staged to activate on the "
             "next reboot. Read-only."
    )
    add_option(
        "--fetch-key", action="store_true",
        help="Fetch an API key for -u/--username via HTTPS POST and save it to "
             ".apikey-<hostname>@<user>. The password is prompted for at start with -p, "
             "otherwise read from PANOS_PASSWORD, or prompted for. "
             "Other actions use the stored key; if the firewalls set an API key lifetime, they "
             "replace a key that has expired, mid-task too, when a password is available "
             "(PANOS_PASSWORD in .env for unattended runs), and PANOS_API_KEY_LIFETIME and "
             "PANOS_API_KEY_MIN_REMAINING renew it early (see setup.md). Without -u, a device "
             "with no key for PANOS_USERNAME uses the key stored for one other user, as that "
             "user, never renewed with the password: fetch it with --fetch-key -u USER -p HOST. "
             "Older key file names (.apikey-<hostname>-<user>) are no longer read."
    )
    add_option(
        "--refresh-licenses", action="store_true",
        help="Trigger a license refresh on the device(s), checking in with the Palo "
             "Alto licensing server for newly-activated or renewed licenses."
    )
    add_option(
        "--gp-refresh", action="store_true",
        help="Check in with Palo Alto's update servers for newly-released "
             "GlobalProtect client versions."
    )
    add_option(
        "--gp-list", action="store_true",
        help="List the GlobalProtect client version catalog (cached — does not "
             "contact Palo Alto's update servers; use --gp-refresh first)."
    )
    add_option(
        "--gp-download", metavar="VERSION",
        help="Download a specific GlobalProtect client version to the device(s). "
             "Version must match the format 6.3.3 or 6.3.3-c1121."
    )
    add_option(
        "--gp-activate", metavar="VERSION",
        help="Activate a specific GlobalProtect client version, controlling which "
             "package end-user devices receive on their next VPN connection. "
             "The version must already be downloaded."
    )
    add_option(
        "--automatic", "--yolo", action="store_true",
        help="Unattended maintenance flow, meant to be invoked daily by cron: gates "
             "on PANOS_AUTOMATIC_WEEKDAY (no-op on any other day), then per device "
             "installs the newest hotfix for the running version's maintenance release "
             "that has been out at least PANOS_AUTOMATIC_MIN_AGE_DAYS (downloading it first "
             "if needed), even when a newer one hasn't been out that long yet, and prunes "
             "the hotfix train down to PANOS_AUTOMATIC_KEEP_VERSIONS. With "
             "PANOS_AUTOMATIC_HOP_MIN_HOTFIX=N set, it first hops trains: it installs the "
             "highest baked hotfix numbered N or above of the newest maintenance release in "
             "the same major.minor that has one, and leaves the old train on disk. "
             "Does not reboot — a successful install is marked pending for --reboot-pending "
             "to handle. PANOS_AUTOMATIC_WEEKDAY and PANOS_AUTOMATIC_MIN_AGE_DAYS are "
             "required; PANOS_AUTOMATIC_KEEP_VERSIONS is optional (default 3). REQUIRES --reboot-pending "
             "to also be scheduled in cron — without it, a device with a pending reboot "
             "is never rebooted, and --automatic skips it on every run with only an "
             "informational line. Always refreshes the software list itself."
    )
    add_option(
        "--reboot-pending", action="store_true",
        help="Reboot handler for --automatic, meant to be invoked by cron more often "
             "than PANOS_AUTOMATIC_REBOOT_WINDOW_LENGTH (e.g. every 5 minutes for the "
             "30-minute default) — a coarser cadence risks missing a window entirely "
             "if it doesn't align with your cron schedule. For every device with a "
             "pending install from --automatic, reboots it if now falls within "
             "[PANOS_AUTOMATIC_REBOOT_WINDOW_START, +PANOS_AUTOMATIC_REBOOT_WINDOW_LENGTH) "
             "(defaults: 02:00, 30m; a window may run past midnight) — re-verified "
             "live against the device, "
             "not assumed from the pending marker alone. Outside the window, or if a "
             "device can't be reached, it's left for the next invocation to retry, "
             "including on the next day's window if this one closes first. Never prompts "
             "for a password, also at a terminal: it uses PANOS_PASSWORD, or -p's answer."
    )
    add_option(
        "--yolo-next-hotfix", action="store_true",
        help="One device at a time: install the highest hotfix for the running version's "
             "maintenance release (as --check-for-next-hotfix picks it, with no age check), "
             "downloading it first if needed, reboot straight away, and wait until the device "
             "is back on it (up to PANOS_YOLO_NEXT_HOTFIX_WAIT, default 30m) before the next. "
             "A device with no newer hotfix is skipped. Any failure stops the run: the devices "
             "after it aren't touched. Each device is worked on under the per-device lock --automatic "
             "and --reboot-pending use, and one whose lock another run holds fails. No confirmation. "
             "With --refresh, the refresh runs first on each device. Prunes nothing and "
             "leaves nothing for --reboot-pending."
    )

    # Outside argparse's group so that it can take a bare --download: see in_argparse_group().
    # Added after the group, which usage shows only if contiguous.
    add_option(
        "--check-for-next-hotfix", action="store_true",
        help="Check whether a higher hotfix exists for the running version's "
             "maintenance release (e.g. 11.2.10-h3 -> 11.2.10-h4), across the full PAN-OS "
             "catalog, not just already-downloaded versions. Read-only, unless combined with "
             "--download without a VERSION: then it downloads that hotfix (the highest, as reported) "
             "on each device that hasn't got it yet, e.g. "
             "fw1 --check-for-next-hotfix --download, or --check-for-next-hotfix --download --all-devices."
    )
    add_option(
        "--reboot", action="store_true",
        help="Reboot the device after a successful --install."
    )
    add_option(
        "--refresh", action="store_true",
        help="Refresh the available software list on the device(s), on each device before the "
             "action it goes with; alone, refresh and exit."
    )
    add_option(
        "--reboot-at-time", metavar="HH:MM|now",
        help="Schedule a reboot at a specific local time (within the next 24 hours, "
             "minimum 2 minutes from now). Verifies API access on each device before "
             "sleeping, then reboots via XML API at the scheduled time. With --install, "
             "the time must be at least 30 minutes per device from now: it installs "
             "immediately, then reboots at the scheduled time only if install succeeds. Sleeps in the "
             "foreground — run inside screen or tmux. 'now' (any case) reboots "
             "straight after the same checks, without sleeping."
    )
    parser.epilog = combinations_epilog(parser)

    # -p takes no value, so an old-style "-pSecret123" would cluster as "-p -u Secret123" or
    # make argparse echo the value in its error. Refuse anything glued to -p except exactly
    # "-pu" (as in "-pu admin"), and --password=... with its abbreviations (--pass=...),
    # without echoing it, up to a bare "--". The word after an option that takes exactly one
    # value is that value, not an option, so it isn't looked at: a pattern like '-p*'
    # after --delete-wc-version is not a password. (argparse itself still wants a value that
    # starts with "-" written as --delete-wc-version=-p*, and refuses it otherwise without
    # echoing it.) --download's value is optional, so the word after it is looked at.
    takes_value = {option for action in parser._actions if action.option_strings and action.nargs is None
                   for option in action.option_strings}
    value_next = False
    for arg in sys.argv[1:]:
        if value_next:
            value_next = False
            continue
        if arg == "--":
            break
        value_next = arg in takes_value
        name = arg[2:].split("=", 1)[0] if arg.startswith("--") and "=" in arg else ""
        if (arg.startswith("-p") and len(arg) > 2 and arg != "-pu") or (name and "password".startswith(name)):
            print("[ERROR] -p/--password takes no value and nothing can be glued to it — "
                  "write -p or --password.")
            sys.exit(2)

    args = parser.parse_args()

    # Which options combine: two action switches here, the modifiers and the devices below
    check_action_switches(parser, args)
    # A bare --download belongs to --check-for-next-hotfix only, its pair in ACTION_PAIRS.
    if args.download is True and not args.check_for_next_hotfix:
        parser.error("--download needs a VERSION (it takes none only with --check-for-next-hotfix)")
    if args.check_for_next_hotfix and args.download not in (None, True):
        hint = ""
        if args.download.strip() and not validate_version(args.download.strip()):
            hint = f" — if {args.download!r} is a hostname, put it before the options"
        parser.error(f"with --check-for-next-hotfix, --download takes no version{hint}")

    # An empty value would otherwise read as the option not being given. A usage error, exit 2.
    for flag, value in [
        ("-u/--username", args.username),
        ("--delete", args.delete), ("--delete-lt-version", args.delete_lt_version),
        ("--delete-wc-version", args.delete_wc_version), ("--download", args.download),
        ("--install", args.install), ("--gp-download", args.gp_download), ("--gp-activate", args.gp_activate),
        ("--reboot-at-time", args.reboot_at_time),
    ]:
        if value is None or value is True:  # True: a bare --download, with --check-for-next-hotfix
            continue
        items = value.split(",") if flag == "--delete" else [value]
        if not any(item.strip() for item in items):
            parser.error(f"{flag} needs a value")

    check_modifiers_and_devices(parser, args)

    action_switches = [
        ("--delete", args.delete), ("--delete-lt-version", args.delete_lt_version),
        ("--delete-wc-version", args.delete_wc_version), ("--yolo-delete-fw", args.yolo_delete_fw),
        ("--download", args.download),
        ("--install", args.install), ("--list-downloaded-versions", args.list_downloaded_versions),
        ("--check-for-next-hotfix", args.check_for_next_hotfix), ("--show-pending", args.show_pending),
        ("--fetch-key", args.fetch_key), ("--refresh-licenses", args.refresh_licenses),
        ("--gp-refresh", args.gp_refresh), ("--gp-list", args.gp_list),
        ("--gp-download", args.gp_download), ("--gp-activate", args.gp_activate),
        ("--automatic", args.automatic), ("--reboot-pending", args.reboot_pending),
        ("--reboot-at-time", args.reboot_at_time), ("--yolo-next-hotfix", args.yolo_next_hotfix),
    ]

    # A hostname list with no hostname in it (",", " , ") would run against no device at all
    if args.hostname is not None and not any(h.strip() for h in args.hostname.split(",")):
        print("[ERROR] No hostname given.")
        sys.exit(2)

    env_path = load_env_file()
    if env_path:
        mode = oct(os.stat(env_path).st_mode & 0o777)
        if os.stat(env_path).st_mode & 0o177:
            print(f"[ERROR] {env_path} has permissions {mode} — should be 600 or stricter.")
            print(f"        This file contains credentials and is readable beyond its owner.")
            print(f"        Refusing to proceed until this is fixed. Run: chmod 600 {env_path}")
            sys.exit(1)

    DEBUG = args.debug
    if DEBUG:
        print("[DEBUG] Debug mode enabled — API keys and passwords are redacted from output.")
    global DEBUG_LOG
    global VERIFY_TLS
    if args.allow_unverified_tls:
        VERIFY_TLS = False
        # Only this warning, only with this flag. Process-wide is fine for a CLI: every request this run makes is unverified.
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print("[WARNING] TLS certificate verification is disabled (--allow-unverified-tls).")
    if args.debug_log or os.getenv("DEBUG_TO_FILE") == "1":
        DEBUG_LOG = "debug.log"
        print(f"[DEBUG] Logging API dialogue to {DEBUG_LOG}")
    username = args.username or os.getenv("PANOS_USERNAME")
    if not username:
        print("[ERROR] No username specified — pass -u/--username or set PANOS_USERNAME in .env.")
        sys.exit(1)
    global DISCOVER_KEY_USERS, OTHER_USER
    DISCOVER_KEY_USERS = not args.username
    OTHER_USER = username != os.getenv("PANOS_USERNAME")

    # API key lifetime: both optional, positive whole minutes
    global API_KEY_LIFETIME_MINUTES, API_KEY_MIN_REMAINING_MINUTES
    for name in ("PANOS_API_KEY_LIFETIME", "PANOS_API_KEY_MIN_REMAINING"):
        raw = (os.getenv(name) or "").strip()
        if raw and (not raw.isdecimal() or int(raw) < 1):
            print(f"[ERROR] {name} must be a positive whole number of minutes, or empty "
                  f"— got {os.getenv(name)!r}.")
            sys.exit(1)
    lifetime_raw = (os.getenv("PANOS_API_KEY_LIFETIME") or "").strip()
    min_remaining_raw = (os.getenv("PANOS_API_KEY_MIN_REMAINING") or "").strip()
    API_KEY_LIFETIME_MINUTES = int(lifetime_raw) if lifetime_raw else None
    API_KEY_MIN_REMAINING_MINUTES = int(min_remaining_raw) if min_remaining_raw else 60
    if API_KEY_LIFETIME_MINUTES is not None and API_KEY_LIFETIME_MINUTES < API_KEY_MIN_REMAINING_MINUTES:
        changing = [flag for flag, value in action_switches if value and flag in DEVICE_CHANGING_ACTIONS]
        if changing:
            print(f"[ERROR] PANOS_API_KEY_LIFETIME ({API_KEY_LIFETIME_MINUTES} min) is less than "
                  f"PANOS_API_KEY_MIN_REMAINING ({API_KEY_MIN_REMAINING_MINUTES} min): even a new key "
                  f"can't have that much left, so {' and '.join(changing)} can't start. Lower "
                  f"PANOS_API_KEY_MIN_REMAINING, or raise the firewalls' API Key Lifetime and "
                  f"PANOS_API_KEY_LIFETIME with it.")
            sys.exit(1)

    if args.password:
        try:
            password = getpass.getpass(f"Password for {username}: ")
        except EOFError:
            # No terminal, or Ctrl-D at the prompt. At a terminal, end the prompt line.
            if sys.stdin.isatty():
                print()
            password = ""
        if not password:
            print("[ERROR] -p needs a terminal to prompt for the password, and none was entered.")
            sys.exit(1)
    else:
        # PANOS_PASSWORD belongs to PANOS_USERNAME: never used for another -u user
        password = os.getenv("PANOS_PASSWORD") if not OTHER_USER else None

    if args.all_devices:
        devices = load_devices_file(DEVICES_FILE)
        print(f"[*] Loaded {len(devices)} device(s) from '{DEVICES_FILE}'")
    else:
        devices = [h.strip() for h in args.hostname.split(",") if h.strip()]
        for h in devices:
            if not validate_hostname(h):
                print(f"[ERROR] Invalid hostname: {h!r}")
                sys.exit(1)
        # Lower-cased, trailing dot removed, each once, before any key file, lock, marker or request
        devices = unique_hostnames(devices)

    # Lazy password — only prompted if no stored key is found
    no_terminal = False
    asked = False

    def get_password(prompt: bool = True) -> str:
        """The run's password: PANOS_PASSWORD (for PANOS_USERNAME only) or
        -p's answer, otherwise asked for at a terminal when first needed; for a
        -u user other than PANOS_USERNAME, once per run. prompt=False never
        asks: it gives what is known so far, or ""."""
        nonlocal password, no_terminal, asked
        if not prompt:
            return password or ""
        if not password:
            if no_terminal or (OTHER_USER and asked):
                return ""
            asked = True
            try:
                password = getpass.getpass(f"Password for {username}: ")
            except EOFError:
                # No terminal (e.g. cron with stdin from /dev/null), or Ctrl-D at
                # the prompt: don't prompt again. At a terminal, end the prompt line.
                if sys.stdin.isatty():
                    print()
                no_terminal = True
                return ""
        return password

    # --reboot-at-time (optionally combined with --install VERSION)
    if args.reboot_at_time:
        run_reboot_at_time(args, devices, username, get_password)
        return

    # --fetch-key
    if args.fetch_key:
        run_fetch_key(devices, username, get_password)
        return

    # --refresh-licenses
    if args.refresh_licenses:
        run_refresh_licenses(devices, username, get_password)
        return

    # --gp-refresh
    if args.gp_refresh:
        run_gp_refresh(devices, username, get_password)
        return

    # --gp-list
    if args.gp_list:
        run_gp_list(devices, username, get_password)
        return

    # --gp-download
    if args.gp_download:
        run_gp_download(args, devices, username, get_password)
        return

    # --gp-activate
    if args.gp_activate:
        run_gp_activate(args, devices, username, get_password)
        return

    # --automatic / --yolo
    if args.automatic:
        run_automatic(devices, username, get_password)
        return

    # --reboot-pending
    if args.reboot_pending:
        run_reboot_pending(devices, username, get_password)
        return

    # --yolo-next-hotfix (optionally after --refresh)
    if args.yolo_next_hotfix:
        run_yolo_next_hotfix(args, devices, username, get_password)
        return

    # --list-downloaded-versions
    if args.list_downloaded_versions:
        run_list_downloaded_versions(args, devices, username, get_password)
        return

    # --check-for-next-hotfix
    if args.check_for_next_hotfix:
        run_check_for_next_hotfix(args, devices, username, get_password)
        return

    # --show-pending
    if args.show_pending:
        run_show_pending(devices, username, get_password)
        return

    # --refresh alone (no other action requested) — refresh and exit, as before.
    # When combined with --download, --delete-lt-version, --delete-wc-version,
    # --list-downloaded-versions, or --check-for-next-hotfix, the refresh instead
    # runs first inside that action's own per-device loop.
    combinable_with_refresh = bool(args.download or args.delete_lt_version or args.delete_wc_version or args.list_downloaded_versions or args.check_for_next_hotfix)
    if args.refresh and not combinable_with_refresh:
        run_refresh(devices, username, get_password)
        return

    # --download
    if args.download:
        run_download(args, devices, username, get_password)
        return

    # --delete-lt-version
    if args.delete_lt_version:
        run_delete_lt_version(args, devices, username, get_password)
        return

    # --delete-wc-version
    if args.delete_wc_version:
        run_delete_wc_version(args, devices, username, get_password)
        return

    # --yolo-delete-fw
    if args.yolo_delete_fw:
        run_yolo_delete_fw(devices, username, get_password)
        return

    # --install
    if args.install:
        run_install(args, devices, username, get_password)
        return

    # Default: list firmware (and optionally delete)
    run_list_or_delete(args, devices, username, get_password)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Ctrl-C, anywhere: no traceback. The finally blocks have run on the way out, so a
        # device's --automatic/--reboot-pending lock is released.
        print("\nInterrupted.")
        sys.exit(130)
    sys.exit(EXIT_DEVICE_FAILED if _device_work_failed else 0)

