# SilentGuard

**A local, read-only network snapshot utility for Windows.**

See which TCP endpoints and UDP bindings are associated with running processes, filter by PID or address scope, and save a portable report without transmitting any information or changing firewall settings.

## Status

Version 0.1.0 — early prototype developed with AI assistance. The offline parser and reporting paths have been tested with synthetic examples on Linux; live Windows capture needs independent testing. No adoption, external contributions or security certification are claimed.

## Run

Requires Python 3.10 or later. No external Python packages. On Windows, open a terminal in the project folder:

```powershell
py silentguard.py --sample
py silentguard.py
py silentguard.py --protocol TCP --global-only
py silentguard.py --format html --output report.html
py silentguard.py --format json --output report.json
py -m unittest -v
```

Open `report.html` in a browser. Reports are local files and may contain sensitive network information. Existing output files are never overwritten. On Linux or macOS, use `python3 silentguard.py --sample` to try the offline demonstration.

## What is included

- IPv4 and IPv6 TCP and UDP endpoint snapshots using Windows `netstat` and `tasklist`.
- Best-effort process-name resolution by PID.
- Address-scope labels, including loopback, private, global, link-local and unspecified.
- PID, protocol and global-address filters.
- Terminal, JSON, CSV and self-contained HTML output.
- Synthetic data and automated parser/reporting tests.

## Limits and privacy

This is not antivirus, an intrusion detection system, or a packet capture tool. Global IP addresses are not necessarily suspicious. UDP bindings do not establish remote communication. Process lists and endpoint lists are taken sequentially; PID reuse and short-lived connections can cause discrepancies. Localized Windows output and different Windows releases need validation. SilentGuard does not modify network settings, block processes, run in the background, resolve DNS or send telemetry. Reports can include private IP addresses and process names; redact them before sharing.

## Real development roadmap

1. Validate live capture on Windows 10/11 and localized installations.
2. Improve process attribution and explain unavailable fields.
3. Add an optional interactive local interface and explicit refresh.
4. Add comparison between two user-selected snapshots, with privacy controls.
5. Improve accessibility, packaging and documentation based on real user feedback.

## Contributing

Please describe actual problems with sanitized examples, Python/Windows versions and expected behavior. Run `python -m unittest -v` before proposing changes. Never upload unredacted live network reports. See CONTRIBUTING.md.

MIT license.
