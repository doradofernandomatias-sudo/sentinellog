import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sentinellog.models import Check, Finding, Severity, Technique

Result = tuple[Literal["pass", "fail", "skip"], str]
Runner = Callable[..., str | None]

_SUID_ALLOWLIST = {
    "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/fusermount", "/usr/bin/fusermount3",
    "/usr/bin/gpasswd", "/usr/bin/mount", "/usr/bin/newgrp", "/usr/bin/passwd",
    "/usr/bin/pkexec", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/umount",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "/usr/lib/openssh/ssh-keysign",
    "/usr/lib/polkit-1/polkit-agent-helper-1",
    "/usr/lib/snapd/snap-confine",
}


def _run(*args: str) -> str | None:
    executable = shutil.which(args[0], path="/usr/sbin:/usr/bin:/sbin:/bin")
    if executable is None:
        return None
    try:
        process = subprocess.run(
            (executable, *args[1:]), capture_output=True, text=True, timeout=10,
            check=False, env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return process.stdout if process.returncode == 0 else None


def _result(safe: bool, detail: str) -> Result:
    return ("pass" if safe else "fail"), detail


@dataclass
class LinuxAudit:
    root: Path
    run: Runner
    ssh_settings: str | None
    can_query_firewall: bool
    fixture_shadow_owner: tuple[int, int] | None = None

    def read(self, path: str) -> str:
        return (self.root / path).read_text(encoding="utf-8")

    def ssh(self, key: str, safe: Callable[[str], bool]) -> Result:
        if self.ssh_settings is None:
            return "skip", "Effective sshd configuration unavailable (sshd -T)"
        for line in self.ssh_settings.splitlines():
            setting, _, value = line.partition(" ")
            if setting == key.lower() and value:
                return _result(safe(value), f"{key} {value}")
        return "skip", f"{key} unavailable in effective configuration"

    def firewall(self) -> Result:
        if not self.can_query_firewall:
            return "skip", "Live firewall state unavailable for an alternate root"
        ufw = self.run("ufw", "status")
        if ufw is not None and "Status: active" in ufw.splitlines():
            return "pass", "ufw is active"
        nft = self.run("nft", "-j", "list", "ruleset")
        if nft is not None:
            ruleset = json.loads(nft).get("nftables", [])
            if any(entry.get("chain", {}).get("hook") == "input" for entry in ruleset):
                return "pass", "nftables has an active input chain"
        if any(output is None and (self.root / path).exists()
               for path, output in (("usr/sbin/ufw", ufw), ("usr/sbin/nft", nft))):
            return "skip", "Could not query the firewall"
        return "fail", "Neither active ufw nor an nftables input chain was detected"

    def updates(self) -> Result:
        config = self.run(
            "apt-config", "shell", "AUTO", "APT::Periodic::Unattended-Upgrade",
            "PERIODIC", "APT::Periodic::Enable",
        )
        if config is None:
            return "skip", "Effective APT periodic settings unavailable"
        settings = {}
        for line in config.splitlines():
            key, _, value = line.partition("=")
            settings[key] = value.strip().strip("';")
        interval = settings.get("AUTO", "0")
        enable = settings.get("PERIODIC", "1")
        periodic = (int(enable) != 0 if re.fullmatch(r"[+-]?[0-9]+", enable)
                    else enable.casefold() not in {"", "false"})
        seconds = re.fullmatch(r"0*[1-9][0-9]*s", interval)
        shell_arithmetic = re.fullmatch(r"(?:[1-9][0-9]*|0+[1-7][0-7]*)[mhd]?", interval)
        enabled = periodic and (interval == "always" or seconds is not None or shell_arithmetic is not None)
        installed = self.run("dpkg-query", "-W", "-f=${db:Status-Status}", "unattended-upgrades")
        return _result(enabled and installed == "installed",
                       "unattended-upgrades must be installed and enabled in APT")

    def files(self, *directories: str) -> Iterator[tuple[str, int]]:
        def abort(error: OSError) -> None:
            raise error

        for directory in directories:
            for parent, _, filenames in os.walk(self.root / directory, onerror=abort):
                for filename in filenames:
                    path = Path(parent) / filename
                    mode = path.lstat().st_mode
                    if stat.S_ISREG(mode):
                        yield f"/{path.relative_to(self.root)}", mode

    def suid(self) -> Result:
        unexpected = sorted(name for name, mode in self.files("usr")
                            if mode & stat.S_ISUID and name not in _SUID_ALLOWLIST)
        return _result(not unexpected, ", ".join(unexpected) or "No unexpected SUID files in /usr")

    def writable(self) -> Result:
        unsafe = sorted(name for name, mode in self.files("etc", "usr/bin") if mode & stat.S_IWOTH)
        return _result(not unsafe, ", ".join(unsafe) or "No world-writable files in /etc or /usr/bin")

    def shadow_mode(self) -> Result:
        info = (self.root / "etc/shadow").lstat()
        mode = info.st_mode
        uid, gid = self.fixture_shadow_owner or (info.st_uid, info.st_gid)
        safe = stat.S_ISREG(mode) and not mode & 0o7137 and uid == 0 and self._shadow_group(gid)
        return _result(
            safe,
            f"/etc/shadow mode is {stat.S_IMODE(mode):04o}, UID {uid}, GID {gid}"
            " (expected regular file, at most 0640, root:root or root:shadow)",
        )

    def _shadow_group(self, gid: int) -> bool:
        if gid == 0:
            return True
        try:
            groups = self.read("etc/group")
        except FileNotFoundError:
            return False
        for line in groups.splitlines():
            fields = line.split(":")
            if len(fields) == 4 and fields[0] == "shadow" and fields[2].isdecimal():
                return int(fields[2]) == gid
        return False

    def uid_zero(self) -> Result:
        extra = []
        for line in self.read("etc/passwd").splitlines():
            user, _, uid, *_ = line.split(":")
            if int(uid) == 0 and user != "root":
                extra.append(user)
        return _result(not extra, ", ".join(extra) or "Only root has UID 0")

    def empty_passwords(self) -> Result:
        empty = []
        for line in self.read("etc/shadow").splitlines():
            user, password, *_ = line.split(":")
            if not password:
                empty.append(user)
        return _result(not empty, ", ".join(empty) or "No empty local shadow password fields")

    def tmp_mount(self) -> Result:
        options = self.run("findmnt", "-n", "-o", "OPTIONS", "--target", "/tmp")
        if options is None:
            return "skip", "Could not query the mount covering /tmp"
        return _result("noexec" in options.strip().split(","), f"/tmp mount: {options.strip()}")

    def aslr(self) -> Result:
        value = self.read("proc/sys/kernel/randomize_va_space").strip()
        return _result(value == "2", f"kernel.randomize_va_space = {value} (expected 2)")


def audit(
    root: Path = Path("/"), *, is_root: bool | None = None, runner: Runner | None = None,
    fixture_shadow_owner: tuple[int, int] | None = None,
) -> tuple[list[Check], list[Finding]]:
    privileged = os.geteuid() == 0 if is_root is None else is_root
    live = root.resolve() == Path("/")
    run = runner or (_run if live else lambda *_: None)
    linux = LinuxAudit(
        root, run, run("sshd", "-T") if privileged else None, live or runner is not None,
        fixture_shadow_owner=fixture_shadow_owner if not live and runner is not None else None,
    )
    remote = Technique("T1021.004", "SSH")
    accounts = Technique("T1078.003", "Local Accounts")
    elevation = Technique("T1548.001", "Setuid and Setgid")
    exploit = Technique("T1068", "Exploitation for Privilege Escalation")
    shell = Technique("T1059.004", "Unix Shell")
    plan: list[tuple[str, Severity, Technique, bool, Callable[[], Result]]] = [
        ("PermitRootLogin", "high", remote, True,
         lambda: linux.ssh("PermitRootLogin", lambda value: value == "no")),
        ("PasswordAuthentication", "high", remote, True,
         lambda: linux.ssh("PasswordAuthentication", lambda value: value == "no")),
        ("MaxAuthTries", "medium", Technique("T1110.001", "Password Guessing"), True,
         lambda: linux.ssh("MaxAuthTries", lambda value: 1 <= int(value) <= 4)),
        ("firewall", "high", Technique("T1046", "Network Service Discovery"), True, linux.firewall),
        ("unattended-upgrades", "medium", exploit, False, linux.updates),
        ("unexpected-suid", "high", elevation, True, linux.suid),
        ("world-writable", "high", Technique("T1222.002", "Linux and Mac File and Directory Permissions Modification"),
         True, linux.writable),
        ("shadow-permissions", "critical", Technique("T1003.008", "/etc/passwd and /etc/shadow"),
         False, linux.shadow_mode),
        ("extra-uid-zero", "critical", accounts, False, linux.uid_zero),
        ("passwordless-accounts", "critical", accounts, True, linux.empty_passwords),
        ("tmp-noexec", "medium", shell, False, linux.tmp_mount),
        ("aslr", "high", exploit, False, linux.aslr),
    ]
    checks = []
    findings = []
    for name, severity, technique, needs_root, check in plan:
        if needs_root and not privileged:
            status, detail = "skip", "Requires root"
        else:
            try:
                status, detail = check()
            except (OSError, ValueError) as error:
                status, detail = "skip", f"Could not inspect: {error}"
        checks.append(Check(name, status, severity, detail, technique))
        if status == "fail":
            findings.append(Finding(name, name, severity, technique, detail))
    return checks, findings
