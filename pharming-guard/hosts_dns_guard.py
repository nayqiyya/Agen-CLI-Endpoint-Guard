import argparse
import hashlib
import json
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_hosts(path: Path) -> dict[str, set[str]]:
    mappings: dict[str, set[str]] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            ip, domains = parts[0], parts[1:]
            for dom in domains:
                mappings.setdefault(dom.lower(), set()).add(ip)
    return mappings


def resolve_local(domain: str) -> set[str]:
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(domain, None):
            ip = info[4][0]
            if ":" not in ip:
                ips.add(ip)
    except socket.gaierror:
        pass
    return ips


def resolve_doh(domain: str, timeout: float = 3.0) -> set[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    ips: set[str] = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for ans in data.get("Answer", []):
                if ans.get("type") == 1 and ans.get("data"):
                    ips.add(ans["data"])
    except Exception:
        pass
    return ips


def append_log(log_path: Path, event: dict) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Hosts Integrity & Local DNS Validator")
    parser.add_argument("--hosts-path", required=True, help="Path ke file hosts (atau salinan lab)")
    parser.add_argument("--domains", nargs="+", default=["example.com", "uinjkt.ac.id"])
    parser.add_argument("--state-file", default="state/baseline.json")
    parser.add_argument("--log-file", default="logs/guard_events.jsonl")
    parser.add_argument("--interval", type=float, default=3.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--skip-doh", action="store_true", help="Mode offline/lab tanpa panggilan DoH")
    args = parser.parse_args()

    hosts_path = Path(args.hosts_path)
    state_path = Path(args.state_file)
    log_path = Path(args.log_file)
    state_path.parent.mkdir(parents=True, exist_ok=True)

    current_hash = sha256_file(hosts_path)
    current_hosts = parse_hosts(hosts_path)

    if not state_path.exists():
        baseline = {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "sha256": current_hash,
            "hosts": {k: sorted(v) for k, v in current_hosts.items()},
        }
        state_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
        print(f"[BASELINE] Saved sha256={current_hash[:12]}... -> {state_path}")

    while True:
        t0 = time.perf_counter()
        baseline = json.loads(state_path.read_text(encoding="utf-8"))
        base_hash = baseline["sha256"]
        base_hosts = {k: set(v) for k, v in baseline["hosts"].items()}

        now_hash = sha256_file(hosts_path)
        now_hosts = parse_hosts(hosts_path)

        if now_hash != base_hash:
            snap_name = state_path.parent / f"snapshot_{int(time.time())}.hosts"
            snap_name.write_text(hosts_path.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
            ev = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "type": "HOSTS_INTEGRITY_ALERT",
                "severity": "HIGH",
                "baseline_sha256": base_hash,
                "current_sha256": now_hash,
                "snapshot": str(snap_name),
            }
            append_log(log_path, ev)
            print(f"[ALERT] Hosts modified! Snapshot: {snap_name}")

        for dom in args.domains:
            dom_l = dom.lower()
            local_ips = resolve_local(dom_l)
            in_hosts = now_hosts.get(dom_l, set())
            doh_ips = set() if args.skip_doh else resolve_doh(dom_l)

            if in_hosts and doh_ips and not (in_hosts & doh_ips):
                ev = {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "type": "HOSTS_OVERRIDE_MISMATCH",
                    "severity": "HIGH",
                    "domain": dom_l,
                    "hosts_ips": sorted(in_hosts),
                    "doh_ips": sorted(doh_ips),
                }
                append_log(log_path, ev)
                print(f"[WARN] {dom_l} di-override di hosts ({sorted(in_hosts)}) vs DoH ({sorted(doh_ips)})")
            elif local_ips and doh_ips and not (local_ips & doh_ips):
                ev = {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "type": "DNS_RESOLUTION_MISMATCH",
                    "severity": "MEDIUM",
                    "domain": dom_l,
                    "local_ips": sorted(local_ips),
                    "doh_ips": sorted(doh_ips),
                }
                append_log(log_path, ev)
                print(f"[WARN] Mismatch DNS {dom_l}: local={sorted(local_ips)} vs DoH={sorted(doh_ips)}")

        elapsed_ms = (time.perf_counter() - t0) * 1000
        print(f"[OK] Cycle done in {elapsed_ms:.1f} ms | hash_match={now_hash == base_hash}")

        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()