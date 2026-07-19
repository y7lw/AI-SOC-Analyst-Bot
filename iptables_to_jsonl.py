#!/usr/bin/env python3
"""
iptables_to_jsonl.py
---------------------
Converts iptables/nftables kernel LOG lines into the JSON-Lines format
soc_analyst_bot.py expects. Reads structured journalctl JSON from stdin
(one JSON object per line) rather than the raw kernel ring buffer, which
gives an accurate per-event timestamp instead of parsing the kernel log's
free-text date prefix.

Setup (on the Ubuntu target -- see README for the full guide):
    sudo iptables -I INPUT -p tcp --syn -j LOG --log-prefix "SOC_ALERT: " --log-level 4

Usage:
    journalctl -k -o json -f | python3 iptables_to_jsonl.py >> sample_data/real_alerts.log
"""
import json
import re
import sys
from datetime import datetime, timezone

FIELD_RE = re.compile(
    r"SRC=(?P<src>\S+).*?DST=(?P<dst>\S+).*?PROTO=(?P<proto>\S+).*?DPT=(?P<dport>\d+)"
)


def convert(journal_line):
    try:
        entry = json.loads(journal_line)
    except json.JSONDecodeError:
        return None
    message = entry.get("MESSAGE", "")
    if "SOC_ALERT:" not in message:
        return None
    m = FIELD_RE.search(message)
    if not m:
        return None
    micros = int(entry.get("__REALTIME_TIMESTAMP", 0) or 0)
    ts = (datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc)
          if micros else datetime.now(timezone.utc))
    return {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "src_ip": m.group("src"),
        "dst_ip": m.group("dst"),
        "dst_port": int(m.group("dport")),
        "protocol": m.group("proto"),
        "flags": "SYN",
        "event": "connection_attempt",
    }


def main():
    for line in sys.stdin:
        converted = convert(line.strip())
        if converted:
            print(json.dumps(converted), flush=True)


if __name__ == "__main__":
    main()
