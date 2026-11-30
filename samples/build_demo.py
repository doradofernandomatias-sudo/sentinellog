import sys
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from sentinellog.audit import audit
from sentinellog.detection import detect, load_rules
from sentinellog.parsers import parse_lines
from sentinellog.reporting import render

SAMPLES = Path(__file__).resolve().parent
_COMMAND_OUTPUT = {
    "sshd": "sshd-effective.txt",
    "nft": "nft-ruleset.json",
    "apt-config": "apt-periodic.txt",
    "dpkg-query": "unattended-upgrades-status.txt",
}
_FILE_MODES = {"etc/shadow": 0o640, "etc/demo-app.conf": 0o666, "usr/bin/demo-helper": 0o4700}


def build(output: Path) -> None:
    with (SAMPLES / "auth.log").open(encoding="utf-8") as source:
        events, ignored = parse_lines(source)
    findings = detect(events, load_rules())

    with TemporaryDirectory() as directory:
        root = Path(directory) / "rootfs"
        copytree(SAMPLES / "rootfs", root)
        for name, mode in _FILE_MODES.items():
            (root / name).chmod(mode)

        def fixture_runner(command: str, *_args: str) -> str | None:
            if command not in _COMMAND_OUTPUT:
                return None
            path = root / "command-output" / _COMMAND_OUTPUT[command]
            return path.read_text(encoding="utf-8").rstrip("\n")

        checks, audit_findings = audit(root, is_root=True, runner=fixture_runner)

    content = render(
        "html", events, findings + audit_findings, checks, ignored,
        source_label="Synthetic authentication logs and a staged Ubuntu audit fixture.",
    )
    output.write_text(content + "\n", encoding="utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
