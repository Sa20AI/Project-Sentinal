from __future__ import annotations

import ipaddress
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Finding:
    check: str
    status: str
    summary: str


@dataclass(frozen=True)
class ListeningSocket:
    address: str
    port: int
    family: str

    @property
    def is_exposed(self) -> bool:
        return ipaddress.ip_address(self.address).is_unspecified


def _decode_address(value: str, family: str) -> str:
    raw = bytes.fromhex(value)
    if family == "IPv4":
        packed = raw[::-1]
    else:
        packed = b"".join(raw[index : index + 4][::-1] for index in range(0, 16, 4))
    return str(ipaddress.ip_address(packed))


def parse_proc_tcp(contents: str, family: str) -> list[ListeningSocket]:
    sockets: list[ListeningSocket] = []
    for line in contents.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "0A":
            continue
        address_hex, port_hex = fields[1].split(":")
        sockets.append(
            ListeningSocket(
                address=_decode_address(address_hex, family),
                port=int(port_hex, 16),
                family=family,
            )
        )
    return sockets


def collect_listeners(proc_net: Path = Path("/proc/net")) -> list[ListeningSocket]:
    sockets: list[ListeningSocket] = []
    files_read = 0
    for filename, family in (("tcp", "IPv4"), ("tcp6", "IPv6")):
        path = proc_net / filename
        try:
            contents = path.read_text(encoding="ascii")
        except FileNotFoundError:
            continue
        files_read += 1
        sockets.extend(parse_proc_tcp(contents, family))
    if files_read == 0:
        raise FileNotFoundError(f"No TCP socket tables found in {proc_net}")
    return sockets


def _firewall_status() -> Finding:
    tools = (
        ("ufw", ("ufw", "status"), "Status: active", "Status: inactive"),
        ("firewalld", ("firewall-cmd", "--state"), "running", "not running"),
    )
    available = 0
    errors: list[str] = []
    for name, command, active_text, inactive_text in tools:
        executable = shutil.which(command[0])
        if executable is None:
            continue
        available += 1
        try:
            result = subprocess.run(
                (executable, *command[1:]),
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            errors.append(f"{name} could not be checked ({error})")
            continue

        if result.returncode != 0:
            errors.append(f"{name} check failed with exit code {result.returncode}")
            continue
        output_lines = {line.strip().lower() for line in result.stdout.splitlines()}
        if active_text.lower() in output_lines:
            return Finding("firewall", "info", f"{name} reports an active firewall.")
        if inactive_text.lower() in output_lines:
            errors.append(f"{name} reports that its firewall is inactive")
        else:
            errors.append(f"{name} returned an unrecognized status")

    if available == 0:
        return Finding(
            "firewall",
            "unknown",
            "Neither ufw nor firewalld is available; firewall status was not verified.",
        )
    if errors and all("reports that its firewall is inactive" in error for error in errors):
        return Finding("firewall", "warning", "; ".join(errors) + ".")
    if errors:
        return Finding("firewall", "unknown", "; ".join(errors) + ".")
    return Finding("firewall", "unknown", "Firewall status could not be verified.")


def run_audit(proc_net: Path = Path("/proc/net"), os_release: Path = Path("/etc/os-release")) -> list[Finding]:
    findings: list[Finding] = []

    try:
        release = os_release.read_text(encoding="utf-8")
        pretty_name = next(
            (line.split("=", 1)[1].strip().strip('"') for line in release.splitlines()
             if line.startswith("PRETTY_NAME=")),
            "Linux (distribution not identified)",
        )
        findings.append(Finding("platform", "info", pretty_name))
    except OSError as error:
        findings.append(Finding("platform", "unknown", f"Operating-system details could not be read ({error})."))

    findings.append(_firewall_status())

    try:
        listeners = collect_listeners(proc_net)
    except OSError as error:
        findings.append(Finding("tcp-listeners", "unknown", f"TCP listeners could not be inspected ({error})."))
    else:
        exposed = [item for item in listeners if item.is_exposed]
        if exposed:
            summary = "; ".join(
                f"{item.family} TCP port {item.port} listens on all interfaces"
                for item in exposed
            )
            findings.append(
                Finding(
                    "tcp-listeners",
                    "review",
                    f"{summary}. Confirm each listener is expected; this alone does not indicate compromise.",
                )
            )
        else:
            findings.append(
                Finding(
                    "tcp-listeners",
                    "info",
                    f"Inspected {len(listeners)} TCP listener(s); none bind to all interfaces.",
                )
            )

    return findings


def findings_as_dicts(findings: list[Finding]) -> list[dict[str, str]]:
    return [asdict(finding) for finding in findings]
