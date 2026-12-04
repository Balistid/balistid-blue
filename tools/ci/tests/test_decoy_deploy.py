"""Tests for deploy/decoy (ADR 0085): the service and the user carry exactly the decided settings.

As for the relay, each section is compared whole and the forbidden directives are checked by name; the one
directive allowed beyond the ledger's is SupplementaryGroups, balistid-read to read Laurel's file.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from test_collector_deploy import FORBIDDEN as COLLECTOR_FORBIDDEN
from test_runner_deploy import parse_unit

REPO = Path(__file__).resolve().parents[3]
DECOY = REPO / "deploy" / "decoy"
BINARY = "/usr/local/lib/balistid/balistid-decoy"
FILES = {"sysusers.conf", "tmpfiles.conf", "balistid-decoy.service", "balistid-decoy-sleep.service"}
FORBIDDEN = COLLECTOR_FORBIDDEN - {"SupplementaryGroups"}

SERVICE_UNIT = {
    "Description": ["Balistid Blue decoys: a read of a decoy key file to the phone, in shadow"],
    "Wants": ["network-online.target"],
    "After": ["network-online.target"],
    "StartLimitIntervalSec": ["0"],
}
# ADR 0007 (own uid, no privilege) and 0085. Laurel's directory is optional ("-"), so the unit starts before the
# recorder exists and the service reports the file unreadable; the service makes no unix socket (stderr is a fd).
SERVICE = {
    "Type": "exec",
    "Restart": "always",
    "RestartSec": "5s",
    "User": "balistid-decoy",
    "Group": "balistid-decoy",
    "SupplementaryGroups": "balistid-read",
    "ExecStart": BINARY,
    "ReadOnlyPaths": "/var/lib/balistid-decoy -/var/log/laurel",
    # Its cursor across a restart (ADR 0087 point 4, amended 2026-12-03): its own uid's directory, 0700.
    "StateDirectory": "balistid-decoy-follow",
    "StateDirectoryMode": "0700",
    "UMask": "0077",
    "MemoryMax": "64M",
    "MemorySwapMax": "0",
    "Environment": "GOMEMLIMIT=48MiB",
    "NoExecPaths": "/ /var/lib/balistid-decoy /var/lib/balistid-decoy-follow -/var/log/laurel /tmp /var/tmp -/dev/shm",
    "ExecPaths": BINARY,
    # Go's resolver reads all of /etc/hosts at the first lookup: a 13 MB blocklist cost 93 MiB of heap (repro in #337).
    "InaccessiblePaths": "/var/log/audit -/etc/hosts",
    "PrivatePIDs": "yes",
    "RestrictAddressFamilies": "AF_INET AF_INET6",
    "DevicePolicy": "closed",
    "ProtectSystem": "strict",
    "ProtectHome": "read-only",
    "PrivateTmp": "disconnected",
    "PrivateDevices": "yes",
    "PrivateIPC": "yes",
    "RemoveIPC": "yes",
    "NoNewPrivileges": "yes",
    "CapabilityBoundingSet": "",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "ProtectProc": "invisible",
    "ProcSubset": "pid",
    "SystemCallArchitectures": "native",
    "SystemCallFilter": ["@system-service",
                         "~@keyring memfd_create execveat process_vm_readv process_vm_writev"],
    "SystemCallErrorNumber": "EPERM",
}
# The sleep oneshot (ADR 0091): the service's sandbox minus what only the service needs (Laurel's group, the cursor,
# the restart), the home hidden, and the binary's `sleep`; it runs before sleep.target.
SLEEP_UNIT = {
    "Description": ["Balistid Blue decoys: hold the dead-man message over a suspend"],
    "Before": ["sleep.target"],
    "StopWhenUnneeded": ["yes"],
}
SLEEP = {k: v for k, v in SERVICE.items() if k not in {
    "Restart", "RestartSec", "SupplementaryGroups", "StateDirectory", "StateDirectoryMode"}}
SLEEP.update({
    "Type": "oneshot",
    "RemainAfterExit": "yes",
    "TimeoutStartSec": "20s",
    "TimeoutStopSec": "20s",
    "ExecStart": BINARY + " sleep",
    "ExecStop": BINARY + " wake",
    "ReadOnlyPaths": "/var/lib/balistid-decoy",
    "NoExecPaths": "/ /var/lib/balistid-decoy /tmp /var/tmp -/dev/shm",
    "InaccessiblePaths": "/var/log/audit -/var/log/laurel -/etc/hosts",
    "ProtectHome": "yes",
})
SYSUSERS = ["u balistid-decoy - \"Balistid Blue decoys\"", "g balistid-read -"]
# The installer writes state.json, the topic and the test decoy into it; only the service's group reads them.
TMPFILES = ["d /var/lib/balistid-decoy 0750 root balistid-decoy -"]


def unit_problems(text: str) -> list[str]:
    sections = parse_unit(text)
    problems = [f"[{s}] {k}" for s, d in sections.items() for k in d if k in FORBIDDEN]
    want = {"Unit": SERVICE_UNIT, "Service": {k: v if isinstance(v, list) else [v] for k, v in SERVICE.items()},
            "Install": {"WantedBy": ["multi-user.target"]}}
    for section in sorted(set(sections) | set(want)):
        if sections.get(section) != want.get(section):
            problems.append(f"[{section}] is not exactly the decided settings")
    return problems


def sleep_problems(text: str) -> list[str]:
    sections = parse_unit(text)
    # ExecStop is its wake: the same binary, the same uid and sandbox, when sleep.target stops at the resume.
    problems = [f"[{s}] {k}" for s, d in sections.items() for k in d if k in COLLECTOR_FORBIDDEN - {"ExecStop"}]
    want = {"Unit": SLEEP_UNIT, "Service": {k: v if isinstance(v, list) else [v] for k, v in SLEEP.items()},
            "Install": {"WantedBy": ["sleep.target"]}}
    for section in sorted(set(sections) | set(want)):
        if sections.get(section) != want.get(section):
            problems.append(f"[{section}] is not exactly the decided settings")
    return problems


def service_text() -> str:
    return (DECOY / "balistid-decoy.service").read_text()


class DecoyDeployTest(unittest.TestCase):
    def test_exact_file_set(self):
        self.assertEqual({p.name for p in DECOY.iterdir()}, FILES)

    def test_unit_has_exactly_the_decided_settings(self):
        self.assertEqual(unit_problems(service_text()), [])

    def test_widened_unit_fails(self):
        text = service_text()
        for old, new in (
            ("RestrictAddressFamilies=AF_INET AF_INET6", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
            ("ReadOnlyPaths=/var/lib/balistid-decoy -/var/log/laurel", "ReadOnlyPaths=/var/lib/balistid-decoy"),
            ("User=balistid-decoy", "User=root"),
            ("StateDirectoryMode=0700", "StateDirectoryMode=0755"),
            ("CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, text)
                self.assertNotEqual(unit_problems(text.replace(old, new, 1)), [])

    def test_sysusers(self):
        lines = [l for l in (DECOY / "sysusers.conf").read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, SYSUSERS)

    def test_tmpfiles(self):
        lines = [l for l in (DECOY / "tmpfiles.conf").read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, TMPFILES)


if __name__ == "__main__":
    unittest.main()


class DecoySleepDeployTest(unittest.TestCase):
    def text(self) -> str:
        return (DECOY / "balistid-decoy-sleep.service").read_text()

    def test_sleep_unit_has_exactly_the_decided_settings(self):
        self.assertEqual(sleep_problems(self.text()), [])

    def test_widened_sleep_unit_fails(self):
        text = self.text()
        for old, new in (
            ("RestrictAddressFamilies=AF_INET AF_INET6", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
            ("ProtectHome=yes", "ProtectHome=read-only"),
            ("User=balistid-decoy", "User=root"),
            ("ExecStart=/usr/local/lib/balistid/balistid-decoy sleep", "ExecStart=/usr/local/lib/balistid/balistid-decoy"),
            ("Group=balistid-decoy", "Group=balistid-decoy\nSupplementaryGroups=balistid-read"),
            ("WantedBy=sleep.target", "WantedBy=multi-user.target"),
            ("ExecStop=/usr/local/lib/balistid/balistid-decoy wake", "ExecStop=/bin/sh -c true"),
            ("User=balistid-decoy", "User=balistid-decoy\nExecStopPost=/bin/true"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, text)
                self.assertTrue(sleep_problems(text.replace(old, new, 1)))
