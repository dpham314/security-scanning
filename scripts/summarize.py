#!/usr/bin/env python3
"""Turn raw tool output in OUT_DIR into summary.json and the pinned-issue body."""

import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(os.environ.get("OUT_DIR", "out"))
RUN_URL = os.environ.get("RUN_URL", "")
REPORTS_REPO = os.environ.get("REPORTS_REPO", "dpham314/security-scanning-reports")
RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SECURITY_HEADERS = {
    "Strict-Transport-Security": r"strict-transport-security",
    "Content-Security-Policy": r"content-security-policy",
    "X-Content-Type-Options": r"x-content-type-options",
    "X-Frame-Options": r"x-frame-options",
    "Referrer-Policy": r"referrer-policy",
}


def severity_label(value):
    text = str(value).strip().upper()
    if text.isdigit():
        return {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(
            int(text), "INFO"
        )
    return text if text in RANK else "INFO"


def walk(node, predicate, found):
    if isinstance(node, dict):
        if predicate(node):
            found.append(node)
        for value in node.values():
            walk(value, predicate, found)
    elif isinstance(node, list):
        for value in node:
            walk(value, predicate, found)


def load_json(path):
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def open_ports(hostdir):
    ports = set()
    for name in ("nmap-ports.xml", "nmap-top100.xml", "nmap-top1000.xml", "nmap-full.xml"):
        path = hostdir / name
        if not path.exists():
            continue
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            continue
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                try:
                    ports.add(int(port.get("portid")))
                except (TypeError, ValueError):
                    pass
    return sorted(ports)


def zap_findings(hostdir):
    data = load_json(hostdir / "zap" / "zap.json")
    found = []
    if data is not None:
        walk(data, lambda d: "riskcode" in d and "name" in d, found)
    results = []
    seen = set()
    for item in found:
        severity = severity_label(item.get("riskcode"))
        name = str(item.get("name", "ZAP alert"))[:160]
        key = (severity, name)
        if key in seen:
            continue
        seen.add(key)
        results.append({"tool": "zap", "severity": severity, "name": name})
    return results


def nuclei_findings(hostdir):
    findings = []
    seen = set()
    for fname in ("nuclei.jsonl", "nuclei-dns.jsonl"):
        path = hostdir / fname
        if not path.exists():
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            info = item.get("info")
            if not isinstance(info, dict):
                info = {}
            severity = severity_label(info.get("severity"))
            name = str(item.get("template-id", info.get("name", "Nuclei finding")))[:160]
            key = (severity, name)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"tool": "nuclei", "severity": severity, "name": name})
    return findings


def testssl_findings(hostdir):
    data = load_json(hostdir / "testssl.json")
    found = []
    if data is not None:
        walk(data, lambda d: "severity" in d and ("finding" in d or "id" in d), found)
    results = []
    seen = set()
    for item in found:
        ident = str(item.get("id", "")).strip()
        # `overall_grade` carries a letter grade (e.g. "M") in the finding
        # field, not a vulnerability. `security_headers` duplicates the
        # per-header checks already done by ZAP/curl as a generic MEDIUM.
        if ident in ("overall_grade", "security_headers"):
            continue
        severity = severity_label(item.get("severity"))
        if severity not in ("HIGH", "MEDIUM", "LOW", "CRITICAL"):
            continue
        name = str(item.get("finding", "")).strip()
        if name in ("", "--"):
            name = ident or "TLS finding"
        key = (ident, name)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "tool": "testssl",
                "severity": severity,
                "name": name[:160],
            }
        )
    return results


ZAP_COVERED_HEADERS = {
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
}
SENSITIVE_PORTS = {21, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


def port_findings(ports):
    findings = []
    for port in ports:
        if port in (80, 443):
            continue
        if port in SENSITIVE_PORTS:
            findings.append(
                {"tool": "nmap", "severity": "MEDIUM", "name": f"Exposed sensitive port {port}/tcp"}
            )
        else:
            findings.append(
                {"tool": "nmap", "severity": "LOW", "name": f"Non-standard open port {port}/tcp"}
            )
    return findings


def header_findings(hostdir, has_zap=None):
    findings = []
    # Check that plain HTTP on port 80 redirects to HTTPS.
    h80_path = hostdir / "headers-80.txt"
    if h80_path.exists():
        try:
            h80 = h80_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            h80 = ""
        first_hop = re.split(r"\r?\n\r?\n", h80.strip(), maxsplit=1)[0]
        status_match = re.search(r"^HTTP/\S+\s+(\d{3})\b", first_hop, re.IGNORECASE)
        if status_match:
            code = int(status_match.group(1))
            redirects_https = code in (301, 302, 303, 307, 308) and bool(
                re.search(r"^location:\s*https://", first_hop, re.IGNORECASE | re.MULTILINE)
            )
            if not redirects_https:
                findings.append(
                    {
                        "tool": "headers",
                        "severity": "LOW",
                        "name": f"Port 80 does not redirect to HTTPS (HTTP {code})",
                    }
                )

    text = ""
    # Prefer the HTTPS response, but fall back to HTTP so hosts that only
    # serve plain HTTP still get header findings.
    for name in ("headers-443.txt", "headers-80.txt"):
        path = hostdir / name
        if not path.exists():
            continue
        try:
            candidate = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if candidate.strip():
            text = candidate
            break
    if not text.strip():
        return findings

    if has_zap is None:
        has_zap = (hostdir / "zap" / "zap.json").exists()
    for name, pattern in SECURITY_HEADERS.items():
        if has_zap and name in ZAP_COVERED_HEADERS:
            continue
        if not re.search(pattern, text, re.IGNORECASE):
            findings.append(
                {
                    "tool": "headers",
                    "severity": "LOW",
                    "name": f"Missing header: {name}",
                }
            )
    return findings


def status_findings(hostdir):
    findings = []
    path = hostdir / "status.txt"
    if not path.exists():
        return findings
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            tool, code = parts[0].strip(), parts[1].strip()
            try:
                rc = int(code)
            except ValueError:
                continue
            if rc == 0:
                continue
            # zap-baseline.py exits 1 for FAIL-level alerts and 2 for WARN-level
            # alerts; those are normal scan completions whose alerts are already
            # parsed from zap.json. Only 3+ / 124 are actual failures.
            if tool == "zap" and rc in (1, 2):
                continue
            label = "timed out" if rc == 124 else "failed"
            findings.append({"tool": tool, "severity": "MEDIUM",
                            "name": f"{tool} {label} (exit {rc})"})
    except OSError:
        pass
    return findings


def dns_section(text, header):
    _, _, rest = text.partition(header)
    if not rest:
        return ""
    return rest.split("\n=== ", 1)[0]


def disclosure_findings(hostdir, include_dns=True, zone=""):
    findings = []
    security_path = hostdir / "security-txt.txt"
    if security_path.exists():
        try:
            text = security_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if "contact:" not in text.lower():
            findings.append(
                {
                    "tool": "disclosure",
                    "severity": "LOW",
                    "name": "Missing or invalid security.txt",
                }
            )

    dns_path = hostdir / "dns-hygiene.txt"
    if include_dns and dns_path.exists():
        try:
            text = dns_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        zone_suffix = f" ({zone})" if zone else ""

        caa = dns_section(text, "=== CAA ===")
        if caa and not re.search(r"^[^;\s].*\bin\s+caa\b", caa, re.IGNORECASE | re.MULTILINE):
            findings.append(
                {"tool": "dns", "severity": "LOW", "name": f"Missing CAA DNS record{zone_suffix}"}
            )

        spf = dns_section(text, "=== TXT (SPF) ===")
        if spf:
            spf_records = [
                line for line in spf.splitlines() if line.strip() and not line.lstrip().startswith(";") and "v=spf1" in line.lower()
            ]
            if not spf_records:
                findings.append(
                    {"tool": "dns", "severity": "LOW", "name": f"Missing SPF record{zone_suffix}"}
                )
            elif any("+all" in r.lower() for r in spf_records):
                findings.append(
                    {"tool": "dns", "severity": "MEDIUM", "name": f"Permissive SPF (+all){zone_suffix}"}
                )

        dmarc = dns_section(text, "=== DMARC ===")
        if dmarc:
            dmarc_records = [
                line for line in dmarc.splitlines() if line.strip() and not line.lstrip().startswith(";") and "v=dmarc1" in line.lower()
            ]
            if not dmarc_records:
                findings.append(
                    {"tool": "dns", "severity": "LOW", "name": f"Missing DMARC record{zone_suffix}"}
                )
            elif any(re.search(r"\bp=none\b", r, re.IGNORECASE) for r in dmarc_records):
                findings.append(
                    {"tool": "dns", "severity": "LOW", "name": f"DMARC policy is p=none (monitor only){zone_suffix}"}
                )

        dnssec = dns_section(text, "=== DNSSEC ===")
        if dnssec and not re.search(r"^[^;\s].*\bin\s+ds\b", dnssec, re.IGNORECASE | re.MULTILINE):
            findings.append(
                {"tool": "dns", "severity": "LOW", "name": f"DNSSEC not enabled (no DS record){zone_suffix}"}
            )

        # Only inspect the AXFR section. A successful transfer prints zone
        # records (including SOA); failures print "Transfer failed",
        # "connection refused", etc. The old check looked for the literal
        # "axfr", which dig never writes, so it always missed open transfers.
        axfr = dns_section(text, "=== ZONE TRANSFER ===")
        if axfr:
            lowered = axfr.lower()
            failed = any(
                marker in lowered
                for marker in (
                    "transfer failed",
                    "communications error",
                    "connection refused",
                    "connection timed out",
                    "timed out",
                    "no nameserver",
                    "couldn't get address",
                )
            )
            if not failed and re.search(r"\bin\s+soa\b", lowered):
                findings.append(
                    {
                        "tool": "dns",
                        "severity": "MEDIUM",
                        "name": f"Possible open zone transfer (verify manually){zone_suffix}",
                    }
                )
    return findings


def summarize_host(hostdir, include_dns=True, zone=""):
    host_path = hostdir / "host.txt"
    try:
        host = host_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        host = "(unknown)"

    ports = open_ports(hostdir)
    zap_results = zap_findings(hostdir)
    findings = (
        zap_results
        + nuclei_findings(hostdir)
        + testssl_findings(hostdir)
        + header_findings(hostdir, has_zap=bool(zap_results))
        + port_findings(ports)
        + disclosure_findings(hostdir, include_dns=include_dns, zone=zone)
        + status_findings(hostdir)
    )
    findings.sort(key=lambda f: (-RANK.get(f["severity"], 0), f["tool"], f["name"]))
    counts = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    worst = "INFO"
    for finding in findings:
        if RANK.get(finding["severity"], 0) > RANK.get(worst, 0):
            worst = finding["severity"]

    return {
        "host": host,
        "key": hostdir.name,
        "open_ports": ports,
        "worst": worst,
        "counts": counts,
        "findings": findings[:40],
    }


def markdown(scan_date, summary):
    lines = [
        "# Latest scan status",
        "",
        f"Generated: {summary['generated_at']}",
        "",
    ]
    if RUN_URL:
        lines += [f"Workflow run: {RUN_URL}", ""]
    lines += [
        "| Host | Open ports | Worst | Critical | High | Medium | Low |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for host in summary["hosts"]:
        counts = host["counts"]
        ports = ", ".join(str(p) for p in host["open_ports"]) or "none"
        lines.append(
            "| `{host}` | {ports} | {worst} | {c} | {h} | {m} | {l} |".format(
                host=host["host"].replace("|", "\\|"),
                ports=ports,
                worst=host["worst"],
                c=counts.get("CRITICAL", 0),
                h=counts.get("HIGH", 0),
                m=counts.get("MEDIUM", 0),
                l=counts.get("LOW", 0),
            )
        )
    lines += ["", "## Notable findings", ""]
    any_findings = False
    for host in summary["hosts"]:
        top = [f for f in host["findings"] if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
        if not top:
            continue
        any_findings = True
        lines.append(f"**{host['host']}**")
        lines.append("")
        for finding in top[:8]:
            lines.append(f"- `{finding['severity']}` ({finding['tool']}) {finding['name']}")
        lines.append("")
    if not any_findings:
        lines.append("No medium-or-higher findings in this run.")
        lines.append("")

    lines += [
        "Raw reports: "
        f"https://github.com/{REPORTS_REPO}/tree/main/reports/{scan_date}",
        "",
    ]
    return "\n".join(lines)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    date_path = OUT / "date.txt"
    if date_path.exists():
        scan_date = date_path.read_text(encoding="utf-8").strip()
    else:
        scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        date_path.write_text(scan_date + "\n", encoding="utf-8")

    hostdirs = sorted(p for p in OUT.iterdir() if p.is_dir() and (p / "host.txt").exists())
    # Report zone-level DNS hygiene once per zone (on the apex host if present,
    # otherwise on the first host in that zone).
    zone_owner = {}
    host_zones = {}
    for hostdir in hostdirs:
        host = hostdir.joinpath("host.txt").read_text(encoding="utf-8", errors="replace").strip()
        zone_path = hostdir / "zone.txt"
        zone = zone_path.read_text(encoding="utf-8", errors="replace").strip() if zone_path.exists() else host
        host_zones[hostdir] = zone
        if zone not in zone_owner or host == zone:
            zone_owner[zone] = hostdir

    hosts = [
        summarize_host(
            hostdir,
            include_dns=(zone_owner.get(host_zones[hostdir]) == hostdir),
            zone=host_zones[hostdir],
        )
        for hostdir in hostdirs
    ]
    # Put the worst hosts first so the pinned issue is useful without scrolling.
    hosts.sort(key=lambda h: (-RANK.get(h["worst"], 0), h["host"]))

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "date": scan_date,
        "hosts": hosts,
    }
    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (OUT / "summary.md").write_text(markdown(scan_date, summary), encoding="utf-8")


if __name__ == "__main__":
    main()
