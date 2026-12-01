"""Inspect local Windows network endpoints without modifying the system."""
from __future__ import annotations

import argparse
import csv
import html
import io
import ipaddress
import json
import locale
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = '0.1.0'


@dataclass(frozen=True)
class Endpoint:
    protocol: str
    local: str
    remote: str
    state: str
    pid: int
    process: str = ''

    @property
    def scope(self) -> str:
        return classify(self.remote)

    def record(self) -> dict:
        return {**asdict(self), 'scope': self.scope}


def classify(endpoint: str) -> str:
    """Classify the address, not the trustworthiness of the connection."""
    if endpoint in ('', '*:*', '*'):
        return 'unspecified'
    host, sep, _ = endpoint.rpartition(':')
    if not sep:
        return 'unknown'
    host = host.strip('[]').split('%', 1)[0]
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return 'unknown'
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return 'unspecified'
    if addr.is_loopback:
        return 'loopback'
    if addr.is_link_local:
        return 'link-local'
    if addr.is_multicast:
        return 'multicast'
    if addr.is_global:
        return 'global'
    private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')
    if any(addr in ipaddress.ip_network(net) for net in private):
        return 'private'
    return 'special'


def parse_tasks(raw: str) -> dict[int, str]:
    tasks = {}
    for row in csv.reader(io.StringIO(raw)):
        if len(row) >= 2 and re.fullmatch(r'[0-9]+', row[1].strip()):
            tasks[int(row[1])] = row[0]
    return tasks


def parse_netstat(raw: str, tasks: dict[int, str] | None = None) -> list[Endpoint]:
    tasks = tasks or {}
    result = []
    for line in raw.splitlines():
        fields = line.split()
        if not fields or fields[0].upper() not in ('TCP', 'UDP'):
            continue
        proto = fields[0].upper()
        if (proto == 'TCP' and len(fields) < 5) or (proto == 'UDP' and len(fields) != 4):
            continue
        if not fields[-1].isascii() or not fields[-1].isdigit():
            continue
        pid = int(fields[-1])
        state = ' '.join(fields[3:-1]) if proto == 'TCP' else ''
        result.append(Endpoint(proto, fields[1], fields[2], state, pid, tasks.get(pid, '')))
    return result


def snapshot() -> tuple[list[Endpoint], list[str]]:
    if sys.platform != 'win32':
        raise OSError('Live capture requires Windows; use --sample for offline inspection.')
    root = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
    def run(name: str, *args: str) -> str:
        return subprocess.run([str(root / name), *args], check=True, capture_output=True,
                              text=True, encoding=locale.getpreferredencoding(False),
                              errors='replace', timeout=30).stdout
    raw = run('netstat.exe', '-ano')
    warnings = []
    try:
        tasks = parse_tasks(run('tasklist.exe', '/FO', 'CSV', '/NH'))
        if not tasks:
            warnings.append('No process names could be resolved.')
    except (OSError, subprocess.SubprocessError):
        tasks = {}
        warnings.append('Process names unavailable; endpoint PIDs are still shown.')
    rows = parse_netstat(raw, tasks)
    if not rows:
        warnings.append('No endpoints were parsed. This does not establish that networking is inactive.')
    return rows, warnings


def select(rows: list[Endpoint], protocol: str | None, pid: int | None,
           global_only: bool) -> list[Endpoint]:
    return [r for r in rows if (protocol is None or r.protocol == protocol)
            and (pid is None or r.pid == pid) and (not global_only or r.scope == 'global')]


FIELDS = ['protocol', 'local', 'remote', 'state', 'pid', 'process', 'scope']


def format_csv(rows: list[Endpoint]) -> str:
    out = io.StringIO(newline='')
    writer = csv.DictWriter(out, fieldnames=FIELDS)
    writer.writeheader()
    for row in rows:
        record = row.record()
        # Neutralize spreadsheet formula-like text, including potentially unusual process names.
        for key, val in record.items():
            if isinstance(val, str) and val.lstrip().startswith(('=', '+', '-', '@')):
                record[key] = "'" + val
        writer.writerow(record)
    return out.getvalue()


def format_html(rows: list[Endpoint], warnings: list[str], source: str) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    headings = ''.join(f'<th>{esc(k.title())}</th>' for k in FIELDS)
    body = ''.join('<tr>' + ''.join(f'<td>{esc(r.record()[k])}</td>' for k in FIELDS) + '</tr>' for r in rows)
    notices = ''.join(f'<p class="notice">{esc(w)}</p>' for w in warnings)
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>SilentGuard · Network snapshot</title>
<style>body{{font:15px system-ui,sans-serif;background:#121820;color:#e8eef5;max-width:1300px;margin:40px auto;padding:0 20px}}h1{{font-size:32px}}p{{color:#bbc7d3}}.notice{{border-left:3px solid #e9bc72;padding-left:12px}}.table{{overflow:auto}}table{{width:100%;border-collapse:collapse;text-align:left;background:#1c2631}}td,th{{padding:12px;border-bottom:1px solid #34414f;white-space:nowrap}}th{{color:#a4cde4}}small{{color:#bbc7d3}}</style>
<h1>SilentGuard</h1><p>Read-only network snapshot · {esc(source)} · {len(rows)} displayed endpoints</p>
<p>Address scope is not a security verdict. UDP rows are local bindings, not proof of an active remote connection. Process names may be stale or missing.</p>{notices}<div class="table"><table><thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table></div><p><small>Local report. Contains potentially private network details; review before sharing.</small></p></html>'''


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=__version__)
    p.add_argument('--sample', action='store_true', help='Use synthetic example data; no live network inspection')
    p.add_argument('--protocol', choices=['TCP', 'UDP'], type=str.upper)
    p.add_argument('--pid', type=int)
    p.add_argument('--global-only', action='store_true', help='Show globally routable remote addresses, not necessarily suspicious')
    p.add_argument('--format', choices=['table', 'json', 'csv', 'html'], default='table')
    p.add_argument('--output', type=Path, help='Create a local output file; never overwrite existing files')
    args = p.parse_args(argv)
    if args.pid is not None and args.pid < 0:
        p.error('--pid must be nonnegative')
    try:
        if args.sample:
            example = Path(__file__).resolve().parent / 'examples'
            rows = parse_netstat((example / 'netstat.txt').read_text(encoding='utf-8'),
                                 parse_tasks((example / 'tasklist.csv').read_text(encoding='utf-8')))
            warnings = ['Synthetic demonstration only. No live data was collected.']
            source = 'synthetic example'
        else:
            rows, warnings = snapshot()
            source = 'local Windows snapshot'
        rows = select(rows, args.protocol, args.pid, args.global_only)
        if args.format == 'json':
            report = json.dumps({'source': source, 'warnings': warnings, 'endpoints': [r.record() for r in rows]}, indent=2)
        elif args.format == 'csv':
            report = format_csv(rows)
        elif args.format == 'html':
            report = format_html(rows, warnings, source)
        else:
            report = f'{source}: {len(rows)} displayed endpoints\n' + '\n'.join(
                f'{r.protocol:3} {r.local:25} {r.remote:25} {r.state:14} PID={r.pid:<6} {r.process or "(unknown)"} [{r.scope}]' for r in rows)
        for warning in warnings:
            print('Note: ' + warning, file=sys.stderr)
        if args.output:
            with args.output.open('x', encoding='utf-8', newline='') as f:
                f.write(report + '\n')
            print(f'Report written to {args.output}', file=sys.stderr)
        else:
            print(report)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f'SilentGuard: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
