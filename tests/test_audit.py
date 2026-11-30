from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinellog.audit import audit


@pytest.fixture
def set_shadow_ownership(tmp_path, monkeypatch):
    path = tmp_path / "etc/shadow"
    original_lstat = Path.lstat

    def set_owner(uid, gid):
        def lstat(candidate):
            info = original_lstat(candidate)
            if candidate == path:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_gid=gid)
            return info

        monkeypatch.setattr(Path, "lstat", lstat)

    return set_owner


def test_audit_12_pass_and_fail_checks(tmp_path, set_shadow_ownership):
    def file(relative, data="", mode=0o644):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        path.chmod(mode)
        return path

    def runner(*args):
        return {
            "sshd": "permitrootlogin no\npasswordauthentication no\nmaxauthtries 4\n",
            "nft": '{"nftables":[{"chain":{"name":"input","type":"filter","hook":"input"}}]}',
            "apt-config": "AUTO='1'\n",
            "dpkg-query": "installed",
            "findmnt": "rw,nosuid,nodev,noexec\n",
        }.get(args[0])

    set_shadow_ownership(0, 0)
    file("etc/shadow", "root:!:0:0:0:0:0:0:\n", 0o640)
    file("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
    file("usr/bin/sudo", mode=0o4755)
    file("proc/sys/kernel/randomize_va_space", "2\n")
    checks, findings = audit(tmp_path, is_root=True, runner=runner)
    assert len(checks) == 12
    assert {item.status for item in checks} == {"pass"}
    assert not findings

    file("usr/bin/unexpected", mode=0o4755)
    file("etc/unsafe", mode=0o666)
    file("etc/shadow", "other::0:0:0:0:0:0:\n", 0o644)
    file("etc/passwd", "other:x:0:0:other:/root:/bin/bash\n")
    _, findings = audit(tmp_path, is_root=True, runner=runner)
    assert {item.rule for item in findings} == {
        "unexpected-suid", "world-writable", "shadow-permissions",
        "extra-uid-zero", "passwordless-accounts",
    }
    assert all(item.technique.id.startswith("T") and item.technique.name for item in findings)


@pytest.mark.parametrize(("uid", "gid", "expected"), [
    (0, 0, "pass"),
    (0, 1234, "pass"),
    (1000, 1234, "fail"),
    (0, 1000, "fail"),
])
def test_shadow_requires_root_owner_and_root_or_shadow_group(
    tmp_path, set_shadow_ownership, uid, gid, expected
):
    etc = tmp_path / "etc"
    etc.mkdir()
    shadow = etc / "shadow"
    shadow.touch(mode=0o640)
    (etc / "group").write_text("root:x:0:\nshadow:x:1234:\nother:x:1000:\n")
    set_shadow_ownership(uid, gid)
    checks, _ = audit(tmp_path, is_root=False)
    check = next(check for check in checks if check.id == "shadow-permissions")
    assert check.status == expected


def test_nonroot_skips_privileged_checks_even_with_missing_files(tmp_path):
    calls = []

    def runner(*args):
        calls.append(args[0])

    checks, findings = audit(tmp_path, is_root=False, runner=runner)
    assert len(checks) == 12
    assert all(item.status == "skip" and item.severity for item in checks)
    assert "Requires root" in {item.detail for item in checks}
    assert calls == ["apt-config", "findmnt"]
    assert not findings


def test_audit_does_not_edit_live_host(monkeypatch):
    monkeypatch.setattr("sentinellog.audit._run", lambda *_: None)
    checks, _ = audit(Path("/"), is_root=False)
    assert len(checks) == 12


@pytest.mark.parametrize(("interval", "periodic", "expected"), [
    ("1", "1", "pass"),
    ("1d", "1", "pass"),
    ("24h", "1", "pass"),
    ("30s", "1", "pass"),
    ("15m", "1", "pass"),
    ("08s", "1", "pass"),
    ("010", "1", "pass"),
    ("010h", "1", "pass"),
    ("08", "1", "fail"),
    ("08h", "1", "fail"),
    ("019m", "1", "fail"),
    ("always", "1", "pass"),
    ("", "1", "fail"),
    ("0", "1", "fail"),
    ("false", "1", "fail"),
    ("always", "0", "fail"),
    ("always", "00", "fail"),
    ("1d", "000", "fail"),
    ("1d", "08", "pass"),
    ("invalid", "1", "fail"),
])
def test_unattended_upgrades_understands_apt_intervals(interval, periodic, expected, tmp_path):
    def runner(*args):
        return {
            "apt-config": f"AUTO='{interval}'\nPERIODIC='{periodic}'\n",
            "dpkg-query": "installed",
        }.get(args[0])

    checks, _ = audit(tmp_path, is_root=False, runner=runner)
    assert next(check.status for check in checks if check.id == "unattended-upgrades") == expected


def test_firewall_ignores_hook_input_in_nftables_comment(tmp_path):
    def runner(*args):
        if args == ("nft", "-j", "list", "ruleset"):
            return '{"nftables":[{"chain":{"name":"demo","comment":"hook input"}}]}'

    checks, findings = audit(tmp_path, is_root=True, runner=runner)
    assert next(check.status for check in checks if check.id == "firewall") == "fail"
    assert any(finding.rule == "firewall" for finding in findings)


def test_firewall_skips_when_alternate_root_cannot_query_live_state(tmp_path):
    checks, findings = audit(tmp_path, is_root=True)
    firewall = next(check for check in checks if check.id == "firewall")
    assert firewall.status == "skip"
    assert "alternate root" in firewall.detail
    assert not any(finding.rule == "firewall" for finding in findings)
