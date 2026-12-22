# Security Policy

## Supported versions

Only the latest `0.x` release line receives security fixes. The project is
pre-1.0, so there is no LTS branch.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅ yes     |
| < 0.1   | ❌ no      |

## Reporting a vulnerability

**Please do not open a public GitHub issue for security problems.**

Preferred channel:

1. Open a [private vulnerability report](https://github.com/noysedog/bullterriergrowl/security/advisories/new)
   through GitHub's "Security" tab on the repository. This is the fastest route and
   keeps the discussion private until a fix is ready.

If GitHub advisories are unavailable to you, as a fallback:

2. Open an issue with the title `SECURITY — contact needed` (no details in the body)
   so a maintainer can reach out with a private channel.

Please include, whenever possible:

- affected version or commit hash,
- reproduction steps or a minimal PoC,
- impact assessment (what an attacker can read, write, or execute),
- suggested fix or mitigation, if you have one.

## Response timeline

We aim to:

- acknowledge the report within **72 hours**,
- give a first technical assessment within **7 days**,
- publish a fix and advisory within **30 days** of confirmation for high/critical
  severity issues. Lower-severity issues ship on the next regular release.

Timelines are best-effort — this project is maintained in spare time. If you
disagree with the triage outcome or want to coordinate public disclosure, say so
in the private thread.

## Scope

In scope:

- `ingestor/`, `ioc-sync/`, `matcher/`, `backup/` Python packages
- `fw-logging/` iptables / ulogd2 / NetworkManager configuration shipped by this
  repository
- `applet/` Cinnamon code
- installer and uninstaller scripts (`install-all.sh`, per-module `install.sh`,
  `install-root.sh`, `uninstall-all.sh`)
- `audit-viewer-helper` and the sudoers rule it installs
- systemd service hardening (any missing `PrivateTmp`, `ProtectSystem`,
  `RestrictAddressFamilies`, etc. that weakens the posture described in the README)

Out of scope:

- Vulnerabilities in third-party dependencies (`ulogd2`, `dnsmasq`, `iptables`,
  `systemd`, Cinnamon, Python standard library): report them upstream. We will
  still bump pinned versions or publish mitigations if they affect us.
- The remote abuse.ch APIs themselves, and the content of the IOC feeds. The
  project matches those feeds locally but does not vouch for their correctness.
- Attacks that require physical access or an already-root attacker on the same
  machine.
- Denial-of-service from feeding the ingestor with a very large log stream — the
  retention module is designed to drop old rows, not to resist adversarial
  flooding.

## What counts as a security issue

Examples that are in scope:

- Privilege escalation from `audapp` to `root`, or from an unprivileged local user
  to `audapp`, through any file written by this project.
- Writable-by-other paths in `/etc/auditd-applet/`, `/var/lib/auditd-applet/`,
  `/var/backups/auditd-applet/`, `/run/auditd-applet/`, `/usr/local/libexec/`,
  `/usr/local/share/auditd-applet/`.
- Any path that lets the applet (running as the desktop user) write, truncate or
  rename files owned by `audapp` or `root`.
- Command injection, path traversal, SQL injection in any of the Python modules.
- Secret leaks: abuse.ch key written world-readable, or logged to the journal, or
  exfiltrated to anywhere other than `auth.abuse.ch`.
- Bypass of the systemd sandboxing described in the README (e.g. a unit that
  silently gains network egress or filesystem write access it should not have).
- Sudoers rule in `/etc/sudoers.d/audit-viewer` matching commands beyond the
  explicitly allowed `audit-viewer-helper` sub-commands.

## Responsible handling of IOC data

Per the README, matching happens entirely locally. If you find a case where the
project sends any indicator, hostname, hash, or user-identifying field to a
remote service other than the abuse.ch feed endpoints, treat it as a security
issue and report it privately.

## Credits

Reporters who follow this policy will be credited in the release notes, unless
they prefer to stay anonymous.
