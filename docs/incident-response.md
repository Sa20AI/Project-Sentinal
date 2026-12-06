# Incident-response and recovery guide

This is general defensive guidance, not a forensic diagnosis. Sentinel Guard's local checks cannot confirm whether a system is compromised. Treat unusual activity and scanner findings as indicators to investigate, not proof.

## If you suspect a device is compromised

1. **Triage.** Write down what you observed, when it began, and which accounts or devices may be involved. Keep the original alert text. Don't infer who is responsible from an IP address.
2. **Contain proportionately.** If the device is actively causing harm or exposing data, disconnect it from Wi-Fi and Ethernet. If it is a work-managed device, contact your IT/security team promptly and follow their instructions. Avoid powering off or changing a device when evidence preservation may matter; ask an incident responder first.
3. **Secure accounts from a separate trusted device.** Start with the recovery email account. Change exposed or reused passwords using official sites/apps, revoke unfamiliar sessions and app access, and enable multi-factor authentication. Never share one-time codes.
4. **Preserve evidence.** Note timestamps, affected accounts, and observed symptoms. Keep relevant logs and messages unaltered. Avoid uploading logs or screenshots containing personal information to public services.
5. **Recover from trusted sources.** Have a qualified responder or organizational IT team assess the device. When appropriate, back up essential personal documents (not unknown executables), reinstall the OS using trusted installation media, install updates, and restore only a known-clean backup. A factory reset or restore may erase evidence and may not fix a compromised online account.
6. **Verify and monitor.** Reinstall apps from official sources, apply updates, rotate credentials if they may have been exposed, review account sessions, and monitor important accounts for unexpected changes.
7. **Escalate.** Contact your organization's security team for work devices. For suspected financial fraud, contact the financial institution through its official channel. Seek qualified incident-response support for sensitive or business systems.

## Avoid

- Retaliating against, scanning, or attempting to access a suspected attacker's device.
- Treating an IP address, unfamiliar account, or single alert as definitive attribution.
- Deleting files, clearing logs, or running cleanup tools before considering evidence preservation.
- Entering credentials into links from unexpected messages or sharing recovery codes.

Run `sentinel-guard --incident-response` to print the concise checklist in a terminal. The command only displays guidance; it does not make system changes or collect data.
