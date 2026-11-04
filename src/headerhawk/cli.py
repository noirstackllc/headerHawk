"""Command line entrypoint for HeaderHawk."""
from __future__ import annotations

import argparse
import html
import ipaddress
import json
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import __version__
from .audit import audit_response


def validate_url(url: str, allow_private: bool = False) -> None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise ValueError("Supply an http(s) URL without embedded credentials.")
    if not allow_private:
        try:
            addresses = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"DNS resolution failed: {exc}") from exc
        if not addresses or any(not ipaddress.ip_address(entry[4][0]).is_global for entry in addresses):
            raise ValueError("Private, loopback, link-local, and non-global destinations are blocked by default. Use --allow-private for trusted local targets.")


def fetch(url: str, timeout: float, allow_private: bool) -> dict:
    validate_url(url, allow_private)
    # No redirects: prevents silently following to an unexpected destination.
    # No proxy environment variables: avoids unexpected routing.
    with httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": f"HeaderHawk/{__version__}"},
    ) as client, client.stream("GET", url) as response:
        headers = dict(response.headers)
        cookies = response.headers.get_list("set-cookie")
        result = audit_response(str(response.url), headers, cookies)
        result["status_code"] = response.status_code
        result["redirect_location_present"] = "location" in response.headers
        return result


def render_html(result: dict) -> str:
    rows = "\n".join(
        f"<tr><td>{html.escape(item['title'])}</td><td>{html.escape(item['severity'])}</td><td>{'PASS' if item['passed'] else 'REVIEW'}</td><td>{html.escape(item['recommendation'])}</td></tr>"
        for item in result["findings"]
    )
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><title>HeaderHawk report</title>"
            "<style>body{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;color:#17212d}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.6rem;text-align:left}tr:nth-child(even){background:#f4f6f8}</style></head><body>"
            f"<h1>HeaderHawk report</h1><p>URL: {html.escape(result['url'])}</p><p>Configuration score: {result['score']}/100</p>"
            f"<p>HTTP status: {result.get('status_code', 'N/A')}</p><table><thead><tr><th>Check</th><th>Severity</th><th>Result</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table>"
            "<p>Heuristic checks only; a passing score does not establish application security.</p></body></html>")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="headerhawk", description="Read-only HTTP security header and cookie auditor")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Audit one HTTP(S) URL")
    scan.add_argument("url")
    scan.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan.add_argument("--output", type=Path, help="Write report to a file")
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--allow-private", action="store_true", help="Permit localhost and private network targets")
    args = parser.parse_args(argv)
    if args.timeout <= 0 or args.timeout > 60:
        parser.error("--timeout must be greater than 0 and at most 60")
    try:
        result = fetch(args.url, args.timeout, args.allow_private)
    except (ValueError, httpx.HTTPError, OSError) as exc:
        print(f"headerhawk: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        content = json.dumps(result, indent=2)
    elif args.format == "html":
        content = render_html(result)
    else:
        lines = [f"HeaderHawk | {result['url']}", f"HTTP {result['status_code']} | Configuration score: {result['score']}/100"]
        for item in result["findings"]:
            lines.append(f"[{'PASS' if item['passed'] else 'REVIEW'}] {item['title']} ({item['severity']})")
            if not item["passed"]:
                lines.append(f"  {item['recommendation']}")
        lines.append("Note: configuration heuristic only; not a vulnerability assessment.")
        content = "\n".join(lines)
    if args.output:
        try:
            args.output.write_text(content + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"headerhawk: cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"Report saved to {args.output}")
    else:
        print(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
