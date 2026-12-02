#!/usr/bin/env bash
# Runs the scans. Every tool's output goes to a file in OUT_DIR; nothing about
# the targets is printed to the public workflow log.
set -uo pipefail

OUT_DIR="${OUT_DIR:-out}"
TOOLS_DIR="${RUNNER_TEMP:-/tmp}/scan-tools"
COMPOSE_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/compose.yaml"
NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-$HOME/nuclei-templates}"
MAX_HOSTS="${MAX_HOSTS:-0}"
EXTRA_PORTS="${EXTRA_PORTS:-6697,7547}"
# Public runners cannot reach split-horizon/private addresses, so skip hosts
# that do not resolve to a globally routable IP. Set to false when scanning
# from inside the network (e.g. a self-hosted runner or local LAN box).
SCAN_PUBLIC_ONLY="${SCAN_PUBLIC_ONLY:-true}"
SCANNER_UA="SecurityScanner/1.0"
SCANNER_TOKEN="${SCANNER_TOKEN:-}"
CURL_COMMON=(-A "$SCANNER_UA")
if [[ -n "$SCANNER_TOKEN" ]]; then
  CURL_COMMON+=(-H "X-Scanner-Token: $SCANNER_TOKEN")
fi

mkdir -p "$OUT_DIR" "$TOOLS_DIR"
date -u +%F > "$OUT_DIR/date.txt"

record() {
  printf '%s\t%s\n' "$1" "$2" >> "$3"
}

compose_run() {
  docker compose -f "$COMPOSE_FILE" run --rm -T "$@"
}

prepare_tools() {
  if { ! command -v nmap >/dev/null 2>&1 || ! command -v dig >/dev/null 2>&1; } && command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq >/dev/null 2>&1 || true
    sudo apt-get install -y -qq nmap dnsutils >/dev/null 2>&1 || true
  fi

  if ! docker compose -f "$COMPOSE_FILE" pull --quiet; then
    printf 'Failed to pull scan tool images\n' >&2
    return 1
  fi

  # Fetch the nuclei template library once, then run offline against it.
  # Skip the network fetch when a cached copy is already present.
  mkdir -p "$NUCLEI_TEMPLATES_DIR"
  if [[ -z "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]]; then
    printf 'Downloading nuclei templates...\n'
    timeout 300 docker compose -f "$COMPOSE_FILE" run --rm -T \
      -v "$NUCLEI_TEMPLATES_DIR:/root/nuclei-templates:rw" \
      nuclei -update-templates -ud /root/nuclei-templates -silent \
      > "$TOOLS_DIR/nuclei-update.log" 2>&1 || true
    sudo chown -R "$(id -u):$(id -g)" "$NUCLEI_TEMPLATES_DIR" 2>/dev/null || true
    if [[ -z "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]]; then
      if [[ -s "$TOOLS_DIR/nuclei-update.log" ]]; then
        cat "$TOOLS_DIR/nuclei-update.log" >&2
      fi
      printf 'WARNING: nuclei templates not available; per-host scans will be limited\n' >&2
    else
      printf 'Nuclei templates ready (%s entries)\n' "$(find "$NUCLEI_TEMPLATES_DIR" -name '*.yaml' 2>/dev/null | wc -l)"
    fi
  else
    printf 'Nuclei templates cached (%s entries)\n' "$(find "$NUCLEI_TEMPLATES_DIR" -name '*.yaml' 2>/dev/null | wc -l)"
  fi
}

if [[ -z "${SCAN_TARGETS:-}" ]]; then
  printf 'SCAN_TARGETS secret is empty or missing\n' >&2
  exit 1
fi

if [[ ! -f "$COMPOSE_FILE" ]]; then
  printf 'Scan tool Compose file not found: %s\n' "$COMPOSE_FILE" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  printf 'missing required command: docker\n' >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  printf 'missing required docker compose plugin\n' >&2
  exit 1
fi

prepare_tools || exit 1

# Fail early and clearly instead of reporting every host as a tool failure.
for cmd in nmap dig curl docker python3 timeout sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'missing required command: %s\n' "$cmd" >&2
    exit 1
  fi
done

# Phase 1: collect seed hosts and passively enumerate subdomains.
seeds_file="$TOOLS_DIR/seeds.txt"
hosts_file="$TOOLS_DIR/hosts.txt"
: > "$seeds_file"
while IFS= read -r raw || [[ -n "$raw" ]]; do
  line="${raw%%#*}"
  host="$(printf '%s' "$line" | tr -d '\r' | xargs 2>/dev/null || true)"
  # Accept pasted URLs: strip scheme and any path/port suffix so nmap/httpx
  # get a bare hostname.
  host="${host#http://}"
  host="${host#https://}"
  host="${host%%/*}"
  host="${host%%:*}"
  [[ -z "$host" ]] && continue
  printf '%s\n' "$host" >> "$seeds_file"
done <<< "${SCAN_TARGETS}"

: > "$hosts_file"
while IFS= read -r seed || [[ -n "$seed" ]]; do
  [[ -z "$seed" ]] && continue
  printf '%s\n' "$seed" >> "$hosts_file"
  compose_run subfinder -d "$seed" -silent -timeout 30 \
    >> "$hosts_file" 2>>"$TOOLS_DIR/subfinder.log" || true
done < "$seeds_file"

# Normalize discovered names (lowercase, no wildcard prefix or trailing dot)
# and drop anything that isn't a plausible hostname/IP before deduplicating.
unique_hosts="$TOOLS_DIR/hosts.unique.txt"
tr '[:upper:]' '[:lower:]' < "$hosts_file" \
  | sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
        -e 's/^\*\.//' -e 's/\.$//' \
  | grep -E '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' \
  | sort -u > "$unique_hosts"

# Resolve every discovered name and drop unresolvable hosts. When
# SCAN_PUBLIC_ONLY=true (the default on public GitHub-hosted runners), also
# drop internal/split-horizon names that only resolve to non-global IPs.
all_hosts="$unique_hosts"
unique_hosts="$TOOLS_DIR/hosts.resolved.txt"
skipped_hosts="$TOOLS_DIR/hosts.skipped.txt"
python3 - "$all_hosts" "$unique_hosts" "$skipped_hosts" "$SCAN_PUBLIC_ONLY" <<'PY' || cp "$all_hosts" "$unique_hosts"
import ipaddress, socket, sys
from concurrent.futures import ThreadPoolExecutor

src, dst, skip_path, public_only = sys.argv[1:5]
require_public = public_only.lower() == "true"
with open(src, encoding="utf-8", errors="replace") as fh:
    hosts = [line.strip() for line in fh if line.strip()]


def classify(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        return host, False, []
    addrs = sorted({info[4][0] for info in infos})
    if not addrs:
        return host, False, []
    if not require_public:
        return host, True, addrs
    public = False
    for addr in addrs:
        try:
            if ipaddress.ip_address(addr).is_global:
                public = True
        except ValueError:
            continue
    return host, public, addrs


with ThreadPoolExecutor(max_workers=32) as pool:
    results = list(pool.map(classify, hosts))

with open(dst, "w", encoding="utf-8") as out, open(skip_path, "w", encoding="utf-8") as skip:
    for host, keep, addrs in results:
        if keep:
            out.write(host + "\n")
        else:
            skip.write("%s\t%s\n" % (host, ",".join(addrs) or "unresolved"))
PY
kept="$(wc -l < "$unique_hosts" | tr -d ' ')"
skipped="$(wc -l < "$skipped_hosts" 2>/dev/null | tr -d ' ' || true)"
if [[ "$SCAN_PUBLIC_ONLY" == "true" ]]; then
  printf 'DNS filter (public-only): %s host(s) scannable, %s skipped\n' "$kept" "${skipped:-0}"
else
  printf 'DNS filter: %s host(s) scannable, %s skipped (unresolved)\n' "$kept" "${skipped:-0}"
fi

seed_count="$(wc -l < "$seeds_file" | tr -d ' ')"
unique_count="$(wc -l < "$unique_hosts" | tr -d ' ')"

if [[ "$MAX_HOSTS" =~ ^[0-9]+$ ]] && (( MAX_HOSTS > 0 && MAX_HOSTS < unique_count )); then
  capped_hosts="$TOOLS_DIR/hosts.capped.txt"
  head -n "$MAX_HOSTS" "$unique_hosts" > "$capped_hosts"
  unique_hosts="$capped_hosts"
  printf 'Discovery complete: %s seed(s), %s unique host(s); scanning first %s (cap)\n' \
    "$seed_count" "$unique_count" "$MAX_HOSTS"
else
  printf 'Discovery complete: %s seed(s), %s unique host(s) to scan\n' \
    "$seed_count" "$unique_count"
fi

scan_total="$(wc -l < "$unique_hosts" | tr -d ' ')"

# Phase 2: scan each unique host.
# Read from fd 3 so commands inside the loop (docker, nuclei, etc.)
# cannot accidentally consume the host list from stdin.
completed=0
while IFS= read -r host <&3 || [[ -n "$host" ]]; do
  [[ -z "$host" ]] && continue
  completed=$((completed + 1))
  printf 'Scanning host %s of %s\n' "$completed" "$scan_total"
  key="$(printf '%s' "$host" | sha256sum | cut -c1-12)"
  hostdir="$OUT_DIR/$key"
  # Start clean so a re-run in the same workspace cannot mix in stale reports.
  rm -rf "$hostdir"
  mkdir -p "$hostdir" "$hostdir/zap"
  chmod 777 "$hostdir" "$hostdir/zap"
  host_abs="$(cd "$hostdir" && pwd)"
  printf '%s\n' "$host" > "$hostdir/host.txt"
  : > "$hostdir/status.txt"

  if [[ -d "$NUCLEI_TEMPLATES_DIR" ]] && [[ -n "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]]; then
    timeout 30 docker compose -f "$COMPOSE_FILE" run --rm -T \
      -v "$NUCLEI_TEMPLATES_DIR:/root/nuclei-templates:ro" \
      -v "$host_abs:/out:rw" \
      nuclei -u "$host" -pt dns -duc \
      -etags intrusive,fuzz,dos -es info -silent \
      -je /out/nuclei-dns.jsonl > "$hostdir/nuclei-dns.log" 2>&1 || true
  fi

  if [[ "${DEEP_SCAN:-false}" == "true" ]]; then
    nmap_label="nmap-full"
    nmap_xml="$hostdir/nmap-full.xml"
    nmap_log="$hostdir/nmap-full.log"
    nmap_timeout=300
    nmap_host_timeout="240s"
    nmap_port_args=(-p- --min-rate 1000)
  else
    nmap_label="nmap-top1000"
    nmap_xml="$hostdir/nmap-top1000.xml"
    nmap_log="$hostdir/nmap-top1000.log"
    nmap_timeout=120
    nmap_host_timeout="90s"
    nmap_port_args=(--top-ports 1000)
  fi
  is_ipv6=false
  if [[ "$host" == *:* ]] || { command -v getent >/dev/null 2>&1 && [[ -z "$(getent ahostsv4 "$host" 2>/dev/null)" ]] && [[ -n "$(getent ahostsv6 "$host" 2>/dev/null)" ]]; }; then
    is_ipv6=true
    nmap_port_args=(-6 "${nmap_port_args[@]}")
  fi

  nmap_display="$nmap_label"
  if [[ "${DEEP_SCAN:-false}" != "true" && -n "$EXTRA_PORTS" ]]; then
    nmap_display="$nmap_label + extra ports"
  fi
  printf '  Running %s...\n' "$nmap_display"
  start=$(date +%s)
  # Always run privileged: the SYN scan writes the XML as root, and a later
  # unprivileged connect scan cannot overwrite that root-owned file.
  timeout "$nmap_timeout" sudo nmap -sS -n -T4 --host-timeout "$nmap_host_timeout" "${nmap_port_args[@]}" --open \
    -oX "$nmap_xml" "$host" > "$nmap_log" 2>&1
  nmap_rc=$?
  # Fall back to a connect scan if SYN failed or returned no open ports
  # (some networks drop SYN). A completed scan with no open ports is not a
  # failure, so nmap_rc stays 0 in that case.
  if [[ $nmap_rc -ne 0 ]] || ! grep -q 'state="open"' "$nmap_xml" 2>/dev/null; then
    timeout "$nmap_timeout" sudo nmap -sT -n -T4 --host-timeout "$nmap_host_timeout" "${nmap_port_args[@]}" --open \
      -oX "$nmap_xml" "$host" >> "$nmap_log" 2>&1
    nmap_rc=$?
  fi
  record "$nmap_label" "$nmap_rc" "$hostdir/status.txt"

  nmap_xmls=("$nmap_xml")
  if [[ "${DEEP_SCAN:-false}" != "true" && -n "$EXTRA_PORTS" ]]; then
    extra_xml="$hostdir/nmap-ports.xml"
    extra_log="$hostdir/nmap-ports.log"
    extra_port_args=(-p "$EXTRA_PORTS")
    if [[ "$is_ipv6" == "true" ]]; then
      extra_port_args=(-6 "${extra_port_args[@]}")
    fi
    timeout 60 sudo nmap -sS -n -T4 --host-timeout 30s "${extra_port_args[@]}" --open \
      -oX "$extra_xml" "$host" > "$extra_log" 2>&1
    extra_rc=$?
    if [[ $extra_rc -ne 0 ]] || ! grep -q 'state="open"' "$extra_xml" 2>/dev/null; then
      timeout 60 sudo nmap -sT -n -T4 --host-timeout 30s "${extra_port_args[@]}" --open \
        -oX "$extra_xml" "$host" >> "$extra_log" 2>&1
      extra_rc=$?
    fi
    record "nmap-ports" "$extra_rc" "$hostdir/status.txt"
    nmap_xmls+=("$extra_xml")
  fi
  end=$(date +%s)
  printf '  %s done in %ss\n' "$nmap_display" "$((end - start))"

  # Hand root-written files back to the runner user so the remaining steps and
  # the report publisher can read/overwrite them.
  sudo chown -R "$(id -u):$(id -g)" "$hostdir" 2>/dev/null || true

  # Parse open ports from the XML instead of grepping "portid": nmap lists
  # every scanned port even when it is closed/filtered, so the old check made
  # SKIP_NONHTTP effectively a no-op.
  open_ports="$(python3 - "${nmap_xmls[@]}" <<'PY'
import sys
import xml.etree.ElementTree as ET

ports = set()
for path in sys.argv[1:]:
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        continue
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open":
            try:
                ports.add(int(port.get("portid")))
            except (TypeError, ValueError):
                pass
print(" ".join(str(p) for p in sorted(ports)))
PY
)"
  if [[ -z "$open_ports" ]]; then
    printf '  no open ports; skipping web checks\n'
    printf 'Completed %s of %s (skipped: no open ports)\n' "$completed" "$scan_total"
    continue
  fi
  has_http=false
  for p in 80 443 8080 8443 8000 8888 3000 8008; do
    if [[ " $open_ports " == *" $p "* ]]; then
      has_http=true
      break
    fi
  done
  if [[ "$has_http" == "false" && "${SKIP_NONHTTP:-true}" == "true" ]]; then
    printf '  no HTTP ports; skipping web checks\n'
    printf 'Completed %s of %s (skipped: no HTTP ports)\n' "$completed" "$scan_total"
    continue
  fi

  # Quick HTTP liveness check BEFORE heavy tools. If the host doesn't
  # answer HTTP, skip everything else (saves 5+ minutes per dead host).
  printf '  Running httpx (liveness)...\n'
  start=$(date +%s)
  # -u takes the target directly, so there is no stdin to trip over and no
  # need to build a shell string around the (secret) scanner token.
  httpx_args=(-u "$host" -j -o /out/httpx.jsonl -sc -title -irh -td -cdn -ip -nc
    -H "User-Agent: $SCANNER_UA")
  if [[ -n "$SCANNER_TOKEN" ]]; then
    httpx_args+=(-H "X-Scanner-Token: $SCANNER_TOKEN")
  fi
  timeout 30 docker compose -f "$COMPOSE_FILE" run --rm -T \
    -v "$host_abs:/out:rw" \
    httpx "${httpx_args[@]}" > "$hostdir/httpx.log" 2>&1
  httpx_rc=$?
  sudo chown -R "$(id -u):$(id -g)" "$hostdir" 2>/dev/null || true
  end=$(date +%s)
  printf '  httpx done in %ss\n' "$((end - start))"
  record httpx $httpx_rc "$hostdir/status.txt"

  if [[ $httpx_rc -ne 0 ]] || [[ ! -s "$hostdir/httpx.jsonl" ]]; then
    printf '  Host unreachable via HTTP; skipping ZAP/Nuclei/testssl\n'
    printf 'Completed %s of %s (skipped: HTTP unreachable)\n' "$completed" "$scan_total"
    continue
  fi

  # Use the scheme/port httpx actually reached. Hard-coding https breaks
  # HTTP-only hosts (and TLS on a non-443 port), which then looked like ZAP or
  # Nuclei failures.
  web_scheme="https"
  web_port="443"
  while IFS=$'\t' read -r scheme port; do
    [[ -z "$scheme" ]] && continue
    web_scheme="$scheme"
    web_port="$port"
    [[ "$scheme" == "https" ]] && break
  done < <(python3 - "$hostdir/httpx.jsonl" <<'PY'
import json
import sys

for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line:
        continue
    try:
        item = json.loads(line)
    except ValueError:
        continue
    scheme = item.get("scheme")
    if scheme in ("http", "https"):
        print("%s\t%s" % (scheme, item.get("port", "")))
PY
)
  if [[ -n "$web_port" && "$web_port" != "80" && "$web_port" != "443" ]]; then
    web_url="$web_scheme://$host:$web_port"
  else
    web_url="$web_scheme://$host"
  fi

  # Prefer 443, but also test TLS on the non-standard port httpx reached.
  tls_port=""
  if [[ " $open_ports " == *" 443 "* ]]; then
    tls_port="443"
  elif [[ "$web_scheme" == "https" && -n "$web_port" ]]; then
    tls_port="$web_port"
  fi
  if [[ -n "$tls_port" && "$tls_port" != "443" ]]; then
    tls_url="https://$host:$tls_port"
  else
    tls_url="https://$host"
  fi

  printf '  Running ZAP, Nuclei, and testssl in parallel...\n'
  web_start=$(date +%s)

  zap_pid=""
  if [[ "$web_scheme" == "http" ]] && ! curl -sSkIL -o /dev/null --max-time 15 "${CURL_COMMON[@]}" "$web_url" >/dev/null 2>&1; then
    printf '  Skipping ZAP (host unreachable after redirects)\n'
    printf 'zap\tskipped\n' >> "$hostdir/status.txt"
  else
    # Docker rejects a relative bind-mount source ("out/<key>/zap"), treating it
    # as an invalid volume name and exiting 125. Resolve to an absolute path.
    zap_abs="$(cd "$hostdir/zap" && pwd)"
    zap_z="-config spider.userAgent=$SCANNER_UA"
    zap_z+=" -config replacer.full_list(0).description=scanner-ua"
    zap_z+=" -config replacer.full_list(0).enabled=true"
    zap_z+=" -config replacer.full_list(0).matchtype=REQ_HEADER"
    zap_z+=" -config replacer.full_list(0).matchstr=User-Agent"
    zap_z+=" -config replacer.full_list(0).regex=false"
    zap_z+=" -config replacer.full_list(0).replacement=$SCANNER_UA"
    if [[ -n "$SCANNER_TOKEN" ]]; then
      zap_z+=" -config replacer.full_list(1).description=scanner-token"
      zap_z+=" -config replacer.full_list(1).enabled=true"
      zap_z+=" -config replacer.full_list(1).matchtype=REQ_HEADER"
      zap_z+=" -config replacer.full_list(1).matchstr=X-Scanner-Token"
      zap_z+=" -config replacer.full_list(1).regex=false"
      zap_z+=" -config replacer.full_list(1).replacement=$SCANNER_TOKEN"
    fi
    timeout 300 docker compose -f "$COMPOSE_FILE" run --rm -T \
      -v "$zap_abs:/zap/wrk/:rw" \
      zap zap-baseline.py -t "$web_url" -m 1 -T 3 -J zap.json -r zap.html \
      -z "$zap_z" \
      > "$hostdir/zap.log" 2>&1 < /dev/null &
    zap_pid=$!
  fi

  nuclei_pid=""
  if [[ ! -d "$NUCLEI_TEMPLATES_DIR" ]] || [[ -z "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]]; then
    printf '  Skipping Nuclei (templates not available)\n'
    printf 'nuclei\tskipped\n' >> "$hostdir/status.txt"
  else
    nuclei_args=(-u "$web_url" -pt http -duc -H "User-Agent: $SCANNER_UA")
    if [[ -n "$SCANNER_TOKEN" ]]; then
      nuclei_args+=(-H "X-Scanner-Token: $SCANNER_TOKEN")
    fi
    if [[ "${DEEP_SCAN:-false}" == "true" ]]; then
      timeout 480 docker compose -f "$COMPOSE_FILE" run --rm -T \
        -v "$NUCLEI_TEMPLATES_DIR:/root/nuclei-templates:ro" \
        -v "$host_abs:/out:rw" \
        nuclei "${nuclei_args[@]}" \
        -tags cve,misconfig,exposure,takeover,cors,default-login,panel \
        -etags intrusive,fuzz,dos -es info -rl 60 -c 15 -timeout 3 -retries 0 \
        -max-host-error 2 -silent -je /out/nuclei.jsonl > "$hostdir/nuclei.log" 2>&1 &
    else
      timeout 120 docker compose -f "$COMPOSE_FILE" run --rm -T \
        -v "$NUCLEI_TEMPLATES_DIR:/root/nuclei-templates:ro" \
        -v "$host_abs:/out:rw" \
        nuclei "${nuclei_args[@]}" \
        -tags takeover,cors,exposure,misconfig -etags intrusive,fuzz,dos -es info,low \
        -rl 100 -c 25 -timeout 2 -retries 1 -max-host-error 1 -silent \
        -je /out/nuclei.jsonl > "$hostdir/nuclei.log" 2>&1 &
    fi
    nuclei_pid=$!
  fi

  testssl_pid=""
  if [[ -n "$tls_port" ]]; then
    timeout 300 docker compose -f "$COMPOSE_FILE" run --rm -T \
      -v "$host_abs:/out:rw" \
      testssl -p -s -f -U -S -P \
      --connect-timeout 5 --openssl-timeout 5 \
      --jsonfile-pretty /out/testssl.json --quiet --sneaky --user-agent "$SCANNER_UA" \
      "$host:$tls_port" > "$hostdir/testssl.log" 2>&1 &
    testssl_pid=$!
  else
    printf '  no TLS port; skipping testssl\n'
    printf 'testssl\tskipped\n' >> "$hostdir/status.txt"
  fi

  if [[ -n "$zap_pid" ]]; then
    wait "$zap_pid"
    record zap $? "$hostdir/status.txt"
  fi

  if [[ -n "$nuclei_pid" ]]; then
    wait "$nuclei_pid"
    record nuclei $? "$hostdir/status.txt"
  fi

  if [[ -n "$testssl_pid" ]]; then
    wait "$testssl_pid"
    testssl_rc=$?
    if [[ $testssl_rc -eq 124 ]] || [[ ! -s "$hostdir/testssl.json" ]]; then
      record testssl "$testssl_rc" "$hostdir/status.txt"
    else
      record testssl 0 "$hostdir/status.txt"
    fi
  fi

  sudo chown -R "$(id -u):$(id -g)" "$hostdir" 2>/dev/null || true

  web_end=$(date +%s)
  printf '  web checks done in %ss\n' "$((web_end - web_start))"

  if [[ -n "$tls_port" ]]; then
    timeout 30 curl -sSIL "${CURL_COMMON[@]}" --max-time 20 "$tls_url" > "$hostdir/headers-443.txt" 2>&1 || true
  fi
  if [[ " $open_ports " == *" 80 "* ]]; then
    timeout 30 curl -sSI "${CURL_COMMON[@]}" --max-time 20 "http://$host" > "$hostdir/headers-80.txt" 2>&1 || true
  fi
  timeout 15 dig +time=2 +tries=1 +noall +answer "$host" > "$hostdir/dns.txt" 2>&1 || true

  # Look up the enclosing zone so CAA/SPF/DMARC/AXFR target the zone rather
  # than an arbitrary subdomain (where those records usually do not exist).
  zone="$host"
  if [[ ! "$host" =~ ^[0-9.]+$ ]]; then
    candidate="$host"
    while [[ "$candidate" == *.* ]]; do
      owner="$(dig +time=2 +tries=1 +noall +answer SOA "$candidate" 2>/dev/null \
        | awk '$4=="SOA"{print $1; exit}')"
      if [[ -n "$owner" ]]; then
        zone="${owner%.}"
        break
      fi
      candidate="${candidate#*.}"
    done
  fi
  printf '%s\n' "$zone" > "$hostdir/zone.txt"
  zone_cache="$TOOLS_DIR/zones/${zone}.txt"
  mkdir -p "$TOOLS_DIR/zones"
  if [[ ! -s "$zone_cache" ]]; then
    {
      printf '%s\n' "=== CAA ==="
      dig +time=2 +tries=1 CAA "$zone"
      printf '%s\n' "=== TXT (SPF) ==="
      dig +time=2 +tries=1 TXT "$zone"
      printf '%s\n' "=== DMARC ==="
      dig +time=2 +tries=1 TXT "_dmarc.$zone"
      printf '%s\n' "=== DNSSEC ==="
      dig +time=2 +tries=1 DS "$zone"
      ns="$(dig +time=2 +tries=1 +short NS "$zone" | head -n1)"
      printf '%s\n' "=== ZONE TRANSFER ==="
      if [[ -n "$ns" ]]; then
        dig +time=3 +tries=1 AXFR "$zone" "@$ns"
      else
        printf '%s\n' "no nameserver found"
      fi
    } > "$zone_cache" 2>&1 || true
  fi
  cp "$zone_cache" "$hostdir/dns-hygiene.txt" 2>/dev/null || true

  if [[ "$host" == "$zone" ]]; then
    {
      printf '%s\n' "=== /.well-known/security.txt ==="
      curl -sS "${CURL_COMMON[@]}" --max-time 10 "$web_url/.well-known/security.txt" || true
      printf '\n%s\n' "=== /security.txt ==="
      curl -sS "${CURL_COMMON[@]}" --max-time 10 "$web_url/security.txt" || true
    } > "$hostdir/security-txt.txt" 2>&1 || true
  fi

  printf 'Completed %s of %s\n' "$completed" "$scan_total"
done 3< "$unique_hosts"

printf 'Scan complete: %s host(s) scanned\n' "$completed"
