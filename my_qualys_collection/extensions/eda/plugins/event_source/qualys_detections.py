"""Custom EDA event source plugin for polling Qualys vulnerability detections."""

import asyncio
import logging
import xml.etree.ElementTree as ET
from typing import Any

import aiohttp

logger = logging.getLogger(__name__)


def _parse_detections_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse Qualys Host List Detection XML into flat event dictionaries."""
    events: list[dict[str, Any]] = []
    root = ET.fromstring(xml_text)

    for host in root.findall(".//HOST"):
        host_id = host.findtext("ID")
        host_ip = host.findtext("IP")
        dns_name = host.findtext("DNS")
        os_name = host.findtext("OS")

        for detection in host.findall(".//DETECTION"):
            qid = detection.findtext("QID")
            detection_type = detection.findtext("TYPE")
            severity = detection.findtext("SEVERITY")
            status = detection.findtext("STATUS")
            results = detection.findtext("RESULTS") or ""

            # Extract KB IDs like KB5034441 if present in RESULTS
            kb_ids: list[str] = []
            for token in results.replace(",", " ").split():
                clean = token.strip("()[].,;:")
                if clean.upper().startswith("KB") and clean[2:].isdigit():
                    kb_ids.append(clean.upper())

            events.append(
                {
                    "host_id": host_id,
                    "host_ip": host_ip,
                    "dns_name": dns_name,
                    "os": os_name,
                    "qid": int(qid) if qid and qid.isdigit() else qid,
                    "type": detection_type,
                    "severity": int(severity) if severity and severity.isdigit() else severity,
                    "status": status,
                    "kb_id": kb_ids[0] if kb_ids else None,
                    "kb_ids": kb_ids,
                    "results": results,
                }
            )

    return events


async def main(queue: asyncio.Queue, args: dict[str, Any]) -> None:
    """Poll Qualys for vulnerability detections and queue EDA events."""
    qualys_url = args.get("qualys_url", "https://qualysapi.qualys.com").rstrip("/")
    username = args.get("qualys_username")
    password = args.get("qualys_password")
    poll_interval = int(args.get("poll_interval", 300))
    min_severity = args.get("min_severity")
    target_ips = set(args.get("target_ips") or [])
    verify_ssl = bool(args.get("verify_ssl", True))

    if not username or not password:
        raise ValueError("Both 'qualys_username' and 'qualys_password' are required.")

    endpoint = f"{qualys_url}/api/2.0/fo/asset/host/vm/detection/"
    params: dict[str, Any] = {"action": "list"}
    if args.get("qids"):
        params["qids"] = ",".join(str(q) for q in args["qids"])
    if args.get("status"):
        params["status"] = ",".join(str(s) for s in args["status"])

    headers = {
        "X-Requested-With": "Ansible-EDA-Qualys-Event-Source",
    }

    auth = aiohttp.BasicAuth(username, password)
    connector = aiohttp.TCPConnector(ssl=verify_ssl)

    async with aiohttp.ClientSession(auth=auth, connector=connector, headers=headers) as session:
        while True:
            try:
                async with session.get(endpoint, params=params, timeout=aiohttp.ClientTimeout(total=60)) as resp:
                    resp.raise_for_status()
                    xml_body = await resp.text()

                detections = _parse_detections_xml(xml_body)
                emitted = 0

                for event in detections:
                    if target_ips and event.get("host_ip") not in target_ips:
                        continue
                    if min_severity is not None and isinstance(event.get("severity"), int):
                        if event["severity"] < int(min_severity):
                            continue

                    await queue.put({"qualys_detection": event})
                    emitted += 1

                logger.info("Qualys poll complete: %d detection event(s) queued.", emitted)

            except asyncio.CancelledError:
                logger.info("Qualys event source shutting down.")
                raise
            except Exception as exc:
                logger.error("Error polling Qualys detections: %s", exc)

            await asyncio.sleep(poll_interval)
