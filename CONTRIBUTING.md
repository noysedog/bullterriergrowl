# Contributing to bullterriergrowl

Thanks for wanting to help. This document describes how to report issues and send
changes.

## Reporting bugs and requesting features

Open a GitHub issue with:

- **What happened** vs. what you expected.
- **How to reproduce**: commands, config snippets, OS and Cinnamon version.
- **Relevant logs**:
  - `sudo journalctl -u audapp-* -n 100 --no-pager`
  - `./scripts/status.sh`
  - `./scripts/test-all.sh` output
- **Do NOT include**: your abuse.ch API key, snapshots of real IOC matches from your
  network, or private hostnames/IPs that would de-anonymize you. Redact before posting.

## Development setup

```bash
git clone https://github.com/<your-user>/bullterriergrowl.git
cd bullterriergrowl
./scripts/test-all.sh       # 48 unit tests, no sudo needed
```

For end-to-end testing you need a VM running Parrot 7.4 or Debian 13 with Cinnamon.
Do not run the full installer on your main workstation unless you know how to roll back
iptables, NetworkManager DNS, and systemd units — the `uninstall-all.sh` script handles
removal but the install touches system-wide state.

## Pull requests

- Branch from `main`, one logical change per PR.
- Add or update tests for behaviour changes. We aim for **80%+ coverage**; a PR that
  lowers coverage will be asked for tests.
- Follow the existing code style:
  - Python: PEP 8, type hints where practical, no bare `except`.
  - Shell: `set -euo pipefail`, run `shellcheck` on new scripts.
  - JS (applet): Cinnamon `imports.*` conventions as in `applet/applet.js`.
- Commit messages follow Conventional Commits:
  ```
  feat: add Feodo Tracker port list to matcher
  fix: handle empty NFLOG burst without crashing ingestor
  docs: clarify abuse.ch key placement
  ```
- Run the test suite before pushing:
  ```bash
  ./scripts/test-all.sh
  ```
- In the PR description include a **Test plan** (manual steps + which suites you ran).

## Security

Do not open a public issue for security vulnerabilities. Email the maintainers (see
repository GitHub profile) with "SECURITY" in the subject, or use GitHub's private
vulnerability reporting if enabled. Include a PoC and the commit range you tested.

## License

By submitting a contribution you agree to license it under the MIT License (see
[LICENSE](LICENSE)).
