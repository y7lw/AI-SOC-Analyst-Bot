#!/usr/bin/env python3
"""
suricata_adapter.py
--------------------
Bridges a real Suricata eve.json log into the JSON-Lines shape
soc_analyst_bot.py expects. eve.json is already JSONL -- one event per
line -- so this is a filter + field-rename, not a parser.

Note: `alert.signature` is a rule's own descriptive text, not usually
attacker-controlled directly. Fields like http.http_user_agent, tls.sni,
dns.rrname, or payload_printable are the more realistic injection vectors
in a real deployment -- signature is used here mainly as a simple,
consistent example field (see README: Adversarial test log).

Usage:
    python suricata_adapter.py /var/log/suricata/eve.json > alerts.log
    python suricata_adapter.py /var/log/suricata/eve.json --follow >> alerts.log
"""
import argparse
import json
import sys
import time


def convert(entry):
    """Suricata 'alert' event -> our schema. None for non-alert events
    (flow/dns/http/tls/etc are skipped -- only IDS alerts matter here)."""
    if entry.get("event_type") != "alert":
        return None
    alert = entry.get("alert", {})
    return {
        "timestamp": entry.get("timestamp"),
        "src_ip": entry.get("src_ip"),
        "dst_ip": entry.get("dest_ip"),
        "dst_port": entry.get("dest_port"),
        "protocol": entry.get("proto"),
        "flags": alert.get("category", ""),
        "event": "ids_alert",
        "signature": alert.get("signature", ""),  # untrusted, IDS/attacker-influenced text
    }


def process_line(line, out):
    line = line.strip()
    if not line:
        return
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        return
    converted = convert(entry)
    if converted and converted["src_ip"] and converted["dst_ip"]:
        out.write(json.dumps(converted) + "\n")
        out.flush()


def main():
    p = argparse.ArgumentParser(description="Convert Suricata eve.json to soc_analyst_bot's JSONL format.")
    p.add_argument("eve_json_path", help="Path to Suricata's eve.json")
    p.add_argument("--follow", action="store_true", help="Keep tailing the file for new lines, like tail -f")
    args = p.parse_args()

    with open(args.eve_json_path) as f:
        for line in f:
            process_line(line, sys.stdout)
        if args.follow:
            while True:
                line = f.readline()
                if line:
                    process_line(line, sys.stdout)
                else:
                    time.sleep(1)


if __name__ == "__main__":
    main()
