#!/usr/bin/env python3
"""Parse a Qualys CSV or XML report export and POST matching Windows events to EDA."""

import argparse
import csv
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib import error, request

KB_RE = re.compile(r"\bKB\d+\b", re.IGNORECASE)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)


def _extract_kbs(*texts: str | None) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        if not text:
            continue
        for match in KB_RE.findall(text):
            kb = match.upper()
            if kb not in seen:
                seen.add(kb)
                found.append(kb)
    return found


def _extract_cves(*texts: str | None) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for text in texts:
        if not text:
            continue
        for match in CVE_RE.findall(text):
            cve = match.upper()
            if cve not in seen:
                seen.add(cve)
                found.append(cve)
    return found


def _parse_int(val: Any) -> int | None:
    if val is None:
        return None
    m = re.search(r"-?\d+", str(val))
    return int(m.group(0)) if m else None


def _iter_csv_dicts(path: Path, skip_rows: int = 14) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        rows = list(csv.reader(f))

    header_idx: int | None = None
    if 0 <= skip_rows < len(rows):
        candidate = [c.strip().lower() for c in rows[skip_rows]]
        if "ip" in candidate and "qid" in candidate:
            header_idx = skip_rows

    if header_idx is None:
        for idx, r in enumerate(rows):
            lowered = [c.strip().lower() for c in r]
            if "ip" in lowered and "qid" in lowered:
                header_idx = idx
                break

    if header_idx is None:
        raise ValueError(f"Could not find CSV header row with 'IP' and 'QID' in {path}")

    headers = [h.strip() for h in rows[header_idx]]
    records: list[dict[str, str]] = []
    for r in rows[header_idx + 1 :]:
        if not r or len(r) != len(headers):
            continue
        records.append(dict(zip(headers, r)))
    return records


def parse_csv_export(path: Path, skip_rows: int = 14) -> list[dict[str, Any]]:
    """Parse Qualys CSV scan/detection exports (such as Scan_Report_Demo_Report_2)."""
    events: list[dict[str, Any]] = []
    for row in _iter_csv_dicts(path, skip_rows=skip_rows):
        norm = {
            k.strip().lower(): (v.strip() if isinstance(v, str) else "")
            for k, v in row.items()
            if k
        }

        host_ip = norm.get("ip") or norm.get("host ip") or norm.get("ip address") or ""
        host_dns = norm.get("dns") or norm.get("fqdn") or ""
        os_name = norm.get("os") or norm.get("operating system") or ""
        qid_raw = norm.get("qid") or ""
        sev_raw = norm.get("severity") or norm.get("severity level") or ""
        results = norm.get("results") or ""
        title = norm.get("title") or norm.get("vulnerability") or ""
        cve_col = norm.get("cve id") or norm.get("cves") or norm.get("cve") or ""
        extra_kb = norm.get("kb") or norm.get("kb id") or norm.get("patch") or ""

        kbs = _extract_kbs(extra_kb, results, title)
        cves = _extract_cves(cve_col, results, title)

        events.append(
            {
                "host_ip": host_ip,
                "dns": host_dns,
                "os": os_name,
                "qid": _parse_int(qid_raw) if qid_raw else None,
                "kb_id": kbs[0] if kbs else "",
                "kb_ids": kbs,
                "cves": cves,
                "severity": _parse_int(sev_raw),
                "title": title,
            }
        )
    return events


def parse_xml_export(path: Path) -> list[dict[str, Any]]:
    """Parse Qualys XML detection/report exports."""
    events: list[dict[str, Any]] = []
    tree = ET.parse(path)
    root = tree.getroot()

    hosts = root.findall(".//HOST")
    if hosts:
        for host in hosts:
            host_ip = (host.findtext("IP") or "").strip()
            host_dns = (host.findtext("DNS") or host.findtext("FQDN") or "").strip()
            os_name = (host.findtext("OS") or "").strip()
            for det in host.findall(".//DETECTION"):
                qid = _parse_int(det.findtext("QID"))
                sev = _parse_int(det.findtext("SEVERITY"))
                results = (det.findtext("RESULTS") or "").strip()
                cve_text = (det.findtext("CVE_ID") or det.findtext("CVES") or "").strip()
                kbs = _extract_kbs(results)
                cves = _extract_cves(cve_text, results)
                events.append(
                    {
                        "host_ip": host_ip,
                        "dns": host_dns,
                        "os": os_name,
                        "qid": qid,
                        "kb_id": kbs[0] if kbs else "",
                        "kb_ids": kbs,
                        "cves": cves,
                        "severity": sev,
                    }
                )
        return events

    for item in root.iter():
        if item.tag.upper() in {"VULN", "DETECTION", "HOST_VULN"}:
            host_ip = (item.findtext("IP") or item.findtext("HOST_IP") or "").strip()
            host_dns = (item.findtext("DNS") or item.findtext("FQDN") or "").strip()
            os_name = (item.findtext("OS") or "").strip()
            qid = _parse_int(item.findtext("QID"))
            sev = _parse_int(item.findtext("SEVERITY"))
            results = (item.findtext("RESULTS") or item.findtext("SOLUTION") or "").strip()
            cve_text = (item.findtext("CVE_ID") or item.findtext("CVES") or "").strip()
            kbs = _extract_kbs(results)
            cves = _extract_cves(cve_text, results)
            if host_ip or qid:
                events.append(
                    {
                        "host_ip": host_ip,
                        "dns": host_dns,
                        "os": os_name,
                        "qid": qid,
                        "kb_id": kbs[0] if kbs else "",
                        "kb_ids": kbs,
                        "cves": cves,
                        "severity": sev,
                    }
                )

    return events


def _build_headers(token: str | None, auth_scheme: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if token:
        scheme = auth_scheme.strip()
        headers["Authorization"] = f"{scheme} {token}".strip() if scheme else token
    return headers


def post_event(
    webhook_url: str,
    payload: dict[str, Any],
    token: str | None = None,
    auth_scheme: str = "Bearer",
    timeout: int = 15,
) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(
        webhook_url,
        data=data,
        headers=_build_headers(token, auth_scheme),
        method="POST",
    )
    with request.urlopen(req, timeout=timeout) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"Unexpected HTTP status {resp.status}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send Qualys Windows export events to EDA Event Stream.")
    parser.add_argument("--input", required=True, type=Path, help="Path to Qualys .csv or .xml export")
    parser.add_argument("--webhook-url", required=True, help="EDA Event Stream /post/ endpoint URL")
    parser.add_argument(
        "--target-host",
        default=os.environ.get("EDA_TARGET_HOST"),
        help="Override target_host in payload (e.g., AWS EC2 Name tag in AAP inventory; defaults to host_ip)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("EDA_EVENT_STREAM_TOKEN"),
        help="Authentication token (or set EDA_EVENT_STREAM_TOKEN)",
    )
    parser.add_argument(
        "--auth-scheme",
        default="Bearer",
        help="Authorization header prefix when --token is set (default: Bearer; use '' for raw token)",
    )
    parser.add_argument("--min-severity", type=int, default=3, help="Minimum severity to send (default: 3)")
    parser.add_argument("--skip-rows", type=int, default=14, help="Number of CSV header/summary rows to skip (default: 14)")
    parser.add_argument("--state-file", type=Path, default=Path(".qualys_sent_state.json"), help="Deduplication state file")
    parser.add_argument("--dry-run", action="store_true", help="Print matching payloads without POSTing")
    args = parser.parse_args()

    suffix = args.input.suffix.lower()
    if suffix == ".csv":
        records = parse_csv_export(args.input, skip_rows=args.skip_rows)
    elif suffix == ".xml":
        records = parse_xml_export(args.input)
    else:
        raise ValueError(f"Unsupported export format '{suffix}'. Use .csv or .xml.")

    seen_keys: set[str] = set()
    if args.state_file.exists():
        seen_keys = set(json.loads(args.state_file.read_text(encoding="utf-8")))

    target_host_override = (args.target_host or "").strip()

    sent_count = 0
    for rec in records:
        host_ip = (rec.get("host_ip") or "").strip()
        os_name = rec.get("os") or ""
        sev = rec.get("severity")

        if not host_ip or not re.search(r"windows", os_name, re.IGNORECASE):
            continue
        if sev is not None and sev < args.min_severity:
            continue

        dedup_key = f"{host_ip}|{rec.get('qid')}|{rec.get('kb_id')}"
        if dedup_key in seen_keys:
            continue

        payload = {
            "target_host": target_host_override or host_ip,
            "host_ip": host_ip,
            "dns": rec.get("dns", ""),
            "os": os_name,
            "qid": rec.get("qid"),
            "kb_id": rec.get("kb_id", ""),
            "kb_ids": rec.get("kb_ids", []),
            "cves": rec.get("cves", []),
            "severity": sev,
        }

        if args.dry_run:
            print(json.dumps(payload))
            continue

        try:
            post_event(
                args.webhook_url,
                payload,
                token=args.token,
                auth_scheme=args.auth_scheme,
            )
            seen_keys.add(dedup_key)
            sent_count += 1
        except (error.URLError, RuntimeError) as exc:
            print(f"Failed to send event for {host_ip} (QID {rec.get('qid')}): {exc}")

    if not args.dry_run:
        args.state_file.write_text(json.dumps(sorted(seen_keys), indent=2), encoding="utf-8")

    print(f"Done. Dispatched {sent_count} new Windows detection event(s).")


if __name__ == "__main__":
    main()
