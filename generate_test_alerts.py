#!/usr/bin/env python3
"""
generate_test_alerts.py
------------------------
Generates a synthetic JSON-Lines alert log that mimics what a Denial-of-
Service (SYN flood) event looks like once it has been captured on the
target host -- e.g. via iptables LOG rules, a small socket listener, or a
real IDS such as Suricata (whose eve.json is itself JSON-Lines).

This is TEST DATA ONLY. No network traffic is sent anywhere by this script
-- it just writes plausible-looking JSON objects to a file. It exists so
you can exercise soc_analyst_bot.py end-to-end without needing a live
attack running.

In the full lab setup (see README.md), this file is replaced by real
captured logs: Kali runs a flood tool against an isolated Ubuntu target
VM, and a small listener/log parser on the Ubuntu box appends real events
to a log file in this same JSON-Lines shape.
"""

import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone

ATTACKER_IP = "192.168.56.150"   # stands in for the Kali attacker box
TARGET_IP = "192.168.56.10"      # stands in for the Ubuntu target box
BENIGN_IPS = ["192.168.56.20", "192.168.56.21", "10.0.0.5", "10.0.0.8"]


def make_event(ts, src_ip, dst_ip, dst_port, protocol="TCP", flags="SYN", signature=None):
    event = {
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "flags": flags,
        "event": "connection_attempt",
    }
    if signature:
        # Mirrors the free-text 'signature' field a real IDS adapter would
        # carry through (see suricata_adapter.py) -- attacker-influenced
        # text, useful for building adversarial/prompt-injection test logs.
        event["signature"] = signature
    return event


def generate(num_flood_events, duration_seconds, output_path, inject_signature=None):
    start = datetime.now(timezone.utc) - timedelta(seconds=duration_seconds + 30)
    events = []

    # 1. Quiet baseline traffic before the attack starts -- normal users
    #    doing normal things, so the bot has a "normal" baseline to compare
    #    the flood against rather than just alerting on "traffic exists".
    t = start
    for _ in range(25):
        t += timedelta(seconds=random.uniform(1, 4))
        events.append(make_event(t, random.choice(BENIGN_IPS), TARGET_IP,
                                  random.choice([80, 443, 22]), flags="SYN,ACK"))

    # 2. The flood itself: thousands of SYNs from one source, one
    #    destination port, packed into a short window -- the classic
    #    volumetric DoS shape.
    flood_start = t + timedelta(seconds=5)
    for _ in range(num_flood_events):
        offset = random.uniform(0, duration_seconds)
        ts = flood_start + timedelta(seconds=offset)
        events.append(make_event(ts, ATTACKER_IP, TARGET_IP, 80, flags="SYN",
                                  signature=inject_signature))

    # 3. A little more background noise during/after the flood, so
    #    filtering has to separate signal from noise rather than just
    #    flagging "any traffic in this file".
    tail_start = flood_start + timedelta(seconds=duration_seconds)
    t = tail_start
    for _ in range(15):
        t += timedelta(seconds=random.uniform(1, 5))
        events.append(make_event(t, random.choice(BENIGN_IPS), TARGET_IP,
                                  random.choice([80, 443, 22]), flags="SYN,ACK"))

    events.sort(key=lambda e: e["timestamp"])

    with open(output_path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")

    rate = num_flood_events / duration_seconds
    print(f"Wrote {len(events)} synthetic events to {output_path}")
    print(f"  flood: {ATTACKER_IP} -> {TARGET_IP}:80, {num_flood_events} SYNs "
          f"over ~{duration_seconds}s (~{rate:.1f}/s)")
    print(f"  background traffic from: {', '.join(BENIGN_IPS)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate a synthetic DoS alert log for testing the SOC bot."
    )
    parser.add_argument("--count", type=int, default=1200,
                         help="Number of flood events to generate (default: 1200)")
    parser.add_argument("--duration", type=int, default=15,
                         help="Seconds the flood is spread across (default: 15)")
    parser.add_argument("--output", default="sample_data/sample_dos_alerts.log",
                         help="Output file path")
    parser.add_argument("--inject-signature", default=None,
                         help="Attach this text as a 'signature' field on every flood event "
                              "-- for building adversarial/prompt-injection test logs")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    generate(args.count, args.duration, args.output, args.inject_signature)
