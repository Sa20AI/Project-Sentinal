# Sentinel Guard

Sentinel Guard is a small, read-only Linux security auditor. It reports the operating-system identity, whether the common `ufw` or `firewalld` tools report an active firewall, and TCP listeners bound to all network interfaces. Review results in context: an exposed listener may be intentional, and this tool cannot prove that a device is or is not compromised.

## Requirements

- Linux with Python 3.10 or later
- No third-party runtime dependencies

## Run

From a checkout:

```sh
python -m sentinel_guard.cli
python -m sentinel_guard.cli --json
python -m sentinel_guard.cli --incident-response
```

Or install the project in a virtual environment:

```sh
python -m pip install .
sentinel-guard
sentinel-guard --json
sentinel-guard --incident-response
```

The audit only reads local status information; it does not change firewall settings, kill processes, delete files, contact remote hosts, or launch counterattacks. `unknown` means a check could not verify its result, not that the device is safe or infected. The incident-response option only prints general defensive guidance.

For suspicious social messages, see [the manual account-safety workflow](docs/social-account-safety.md). Automated monitoring and blocking for Instagram, Telegram, or WhatsApp are not included.

## Limitations

This is a focused baseline checker, not antivirus, forensic software, or an AI model trained to identify every attack. It does not inspect message contents or claim to detect all malware. If compromise is suspected, follow the [incident-response guide](docs/incident-response.md), review account sessions from official services, and seek qualified incident-response help. Avoid counterattacks: IP addresses can be shared, spoofed, or unrelated to the person responsible.

## Tests

```sh
python -m unittest discover -s tests
```
