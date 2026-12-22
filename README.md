# IT Security Toolkit

A progressive, practical library of **read-only** scripts for IT and security teams, maintained alongside **[Cyber Simplified](https://getcybersimplified.com)**.

The folders move from everyday help desk diagnostics to system administration, security hardening reviews and threat hunting triage. Every script is original, uses only tools that ship with the operating system or the Python standard library, makes no configuration changes, and prints results to the terminal so you can review them before sharing.

## Library

### 01 - Help desk ([01-help-desk/](01-help-desk/))

| Script | Purpose | Platform | Example |
|---|---|---|---|
| [net-diagnostics.sh](01-help-desk/net-diagnostics.sh) | Interfaces, default route, DNS records, ping, HTTP timing and TLS certificate summary for one host | Linux, macOS | ./01-help-desk/net-diagnostics.sh example.com --port 443 |
| [system-health-snapshot.sh](01-help-desk/system-health-snapshot.sh) | OS, uptime, load, CPU, memory, disk usage (flags 85%+), top processes, recent errors | Linux, macOS | ./01-help-desk/system-health-snapshot.sh > health.txt |

### 02 - Sysadmin ([02-sysadmin/](02-sysadmin/))

| Script | Purpose | Platform | Example |
|---|---|---|---|
| [tls-cert-expiry-audit.py](02-sysadmin/tls-cert-expiry-audit.py) | Checks TLS certificate expiry for many hosts in parallel and flags certificates inside a warning window | Python 3.8+ | python3 02-sysadmin/tls-cert-expiry-audit.py --file hosts.txt --warn-days 30 |
| [verify-backup-integrity.sh](02-sysadmin/verify-backup-integrity.sh) | Creates a SHA-256 manifest (to stdout) and verifies backups against it, reporting mismatches, missing and untracked files | Linux, macOS | ./02-sysadmin/verify-backup-integrity.sh --create /backups > manifest.sha256 |

### 03 - Security hardening ([03-security-hardening/](03-security-hardening/))

| Script | Purpose | Platform | Example |
|---|---|---|---|
| [ssh-firewall-posture-audit.sh](03-security-hardening/ssh-firewall-posture-audit.sh) | Reviews sshd settings (root login, password authentication, empty passwords, access restrictions) and host firewall status (ufw, firewalld, nftables, iptables) | Linux | sudo ./03-security-hardening/ssh-firewall-posture-audit.sh |
| [email-auth-check.py](03-security-hardening/email-auth-check.py) | Checks SPF, DMARC and selected DKIM records using dig, or DNS-over-HTTPS when dig is not installed | Python 3.8+ | python3 03-security-hardening/email-auth-check.py example.com --dkim-selector google |

### 04 - Threat hunting ([04-threat-hunting/](04-threat-hunting/))

| Script | Purpose | Platform | Example |
|---|---|---|---|
| [ioc-bulk-triage.py](04-threat-hunting/ioc-bulk-triage.py) | Triages up to 200 file hashes and domains against public [Cyber Simplified](https://getcybersimplified.com) lookups, rate-limited, with optional CSV output | Python 3.8+ | python3 04-threat-hunting/ioc-bulk-triage.py indicators.txt --csv results.csv |
| [persistence-and-listeners-triage.sh](04-threat-hunting/persistence-and-listeners-triage.sh) | Lists listening sockets, cron jobs, systemd timers and enabled services, startup scripts, LD_PRELOAD, UID 0 accounts, authorized_keys and recent executables in temp paths | Linux | sudo ./04-threat-hunting/persistence-and-listeners-triage.sh |

## Safety principles

- **Read-only by default.** No script changes system configuration, stops processes or deletes files. The only file a script writes is an output file you name (for example CSV results), or stdout that you redirect.
- **No third-party dependencies.** Bash scripts use common system utilities; Python scripts use the standard library only.
- **Input validation.** Hostnames, domains and selectors are checked against strict patterns before use.
- **Privacy.** The IOC triage script sends only the indicator (hash or domain) to the public lookup. Hash files locally; never upload files.
- **Review before sharing.** Output can include hostnames, usernames and process names.

## Getting started

    git clone https://github.com/cybersimplified/it-security-toolkit.git
    cd it-security-toolkit
    chmod +x 0*/*.sh
    ./01-help-desk/system-health-snapshot.sh

Only run scripts on systems you own or are authorized to administer.

## Related

- [Threat hunting queries](https://github.com/cybersimplified/threat-hunting-queries) - Sigma, KQL, Splunk and YARA detections mapped to MITRE ATT&CK
- [Compliance frameworks toolkit](https://github.com/cybersimplified/compliance-frameworks-toolkit) - readiness checklists and templates
- [Cyber Simplified](https://getcybersimplified.com) - security checks, threat intelligence and datasets

## Contributing

Issues and pull requests are welcome. Please keep scripts read-only, dependency-free and documented with usage examples.

## License

MIT License. See [LICENSE](LICENSE).

## Support & Tips

Enjoying this open-source work? Your support helps keep it growing. Thank you!

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor_on_GitHub-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/cybersimplified)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy_Me_a_Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/cybersimplified)
[![Base / ETH Tips](https://img.shields.io/badge/Base_%2F_ETH_Tips-0052FF?style=for-the-badge&logo=coinbase&logoColor=white)](https://basescan.org/address/0x2F302eF0f38771854b1519b580d50a0437775809)

Base / ETH (USDC / ETH): `0x2F302eF0f38771854b1519b580d50a0437775809` (`npbar.cb.id`) — double-check the network (Base) before sending.
