# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-22

First public release.

### Added
- **M1** `fw-logging/`: iptables NFLOG + ulogd2-json pipeline, dnsmasq query logging via
  NetworkManager, systemd units running as `audapp`.
- **M2** `ingestor/`: SQLite schema, NFLOG/DNS/auditd ingestors with cursor-based tailing,
  retention and systemd timers.
- **M3** `ioc-sync/`: periodic sync of abuse.ch URLhaus, ThreatFox and Feodo Tracker
  feeds (30-minute timer), API key handling under `/etc/auditd-applet/`.
- **M4** `matcher/`: ATTACH-based SQLite matcher producing an atomic JSON snapshot every
  60 seconds, alerts mirrored to `alerts.jsonl` and the systemd journal
  (`SYSLOG_IDENTIFIER=audapp-alert`).
- **M5** `applet/`: Cinnamon 6.4+ applet showing high-impact auditd events and the
  threat-intel alert panel from the matcher snapshot.
- **M6** `backup/`: daily `events.db` backup, `alerts.jsonl` rotation, verify and
  restore CLI, corrupt-file quarantine.
- Unit test suite: 48 tests across ingestor, ioc-sync, matcher and backup.
- Installer / uninstaller with `--dry-run` and `--purge-all` modes.
- MIT License, bilingual README (EN + IT), CONTRIBUTING guide.

### Security
- Privilege isolation: every service runs as `audapp`; only the auditd ingestor holds
  `CAP_DAC_READ_SEARCH`.
- Only `audapp-ioc-sync.service` has network egress; all other units are restricted to
  `AF_UNIX`.
- Applet runs unprivileged and only reads the world-readable snapshot file.

[Unreleased]: https://github.com/noysedog/bullterriergrowl/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/noysedog/bullterriergrowl/releases/tag/v0.1.0
