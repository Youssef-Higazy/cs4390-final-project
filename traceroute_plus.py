#!/usr/bin/env python3

from __future__ import annotations

import ipaddress
import random
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

try:
    from scapy.all import IP, UDP, ICMP, Raw, sr1, conf
except ImportError:
    raise SystemExit(
        "\nScapy is not installed.\n"
        "Run these commands first:\n"
        "  python3 -m venv .venv\n"
        "  source .venv/bin/activate\n"
        "  python -m pip install scapy\n"
    )

conf.verb = 0

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOP_RE = re.compile(r"^\s*(\d+)\s+")

MAX_HOPS = 30
TRACE_TIMEOUT = 2
VERIFY_TIMEOUT = 2.5

VERIFY_PORTS = [33434, 40001, 45001, 50001, 55001]

def load_domains(path: Path) -> list[str]:
    """
    Read domains.txt.
    Blank lines and lines beginning with # are ignored.
    """
    if not path.exists():
        raise SystemExit(f"Could not find domain file: {path}")

    domains = []

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line:
            continue

        if line.startswith("#"):
            continue

        domains.append(line)

    if not domains:
        raise SystemExit("No domains were found in domains.txt")

    return domains

def first_valid_ipv4(text: str) -> str | None:
    for candidate in IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(candidate)
            return candidate
        except ipaddress.AddressValueError:
            pass

    return None

def run_traceroute(domain: str):
    """
    Run one normal traceroute probe per TTL
    and preserve hop order exactly.
    """
    command = [
        "traceroute",
        "-n",
        "-q", "1",
        "-m", str(MAX_HOPS),
        "-w", str(TRACE_TIMEOUT),
        domain,
    ]

    completed = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    print("\nNORMAL TRACEROUTE")
    print("=" * 76)
    print(completed.stdout)

    hops = []

    for line in completed.stdout.splitlines():
        match = HOP_RE.match(line)

        if not match:
            continue

        hops.append({
            "hop": int(match.group(1)),
            "ip": first_valid_ipv4(line),
        })

    return hops

def infer_other_interface(next_router_visible_ip: str) -> str | None:
    """
    Project /30 inference rule.

    If B1 ends in:
      ...01 -> guess A2 ends in ...10  (IP + 1)
      ...10 -> guess A2 ends in ...01  (IP - 1)
      ...00 or ...11 -> cannot infer
    """
    value = int(ipaddress.IPv4Address(next_router_visible_ip))
    last_two_bits = value & 0b11

    if last_two_bits == 0b01:
        return str(ipaddress.IPv4Address(value + 1))

    if last_two_bits == 0b10:
        return str(ipaddress.IPv4Address(value - 1))

    return None

def send_udp_to_a2_and_check_a1(a1: str, a2: str):
    """
    verification rule:

        UDP destination = A2

    Then inspect the ICMP response:

        response IP source == A1 -> VERIFIED
        response IP source != A1 -> FAILED
        no ICMP response         -> INCONCLUSIVE
    """
    observed_responses = []

    for dport in VERIFY_PORTS:
        sport = random.randint(40000, 60000)

        probe = (
            IP(dst=a2, ttl=64)
            / UDP(sport=sport, dport=dport)
            / Raw(load=b"CS4390-A2-VERIFY")
        )

        response = sr1(
            probe,
            timeout=VERIFY_TIMEOUT,
            verbose=0,
        )

        if response is None:
            observed_responses.append({
                "port": dport,
                "status": "NO_RESPONSE",
                "source": None,
                "icmp_type": None,
                "icmp_code": None,
            })
            continue

        response_source = response[IP].src if response.haslayer(IP) else None

        if not response.haslayer(ICMP):
            observed_responses.append({
                "port": dport,
                "status": "NON_ICMP",
                "source": response_source,
                "icmp_type": None,
                "icmp_code": None,
            })
            continue

        icmp_type = int(response[ICMP].type)
        icmp_code = int(response[ICMP].code)

        observed_responses.append({
            "port": dport,
            "status": "ICMP",
            "source": response_source,
            "icmp_type": icmp_type,
            "icmp_code": icmp_code,
        })

        if response_source == a1:
            return "VERIFIED", observed_responses

        time.sleep(0.15)

    if any(item["status"] == "ICMP" for item in observed_responses):
        return "FAILED", observed_responses

    return "INCONCLUSIVE", observed_responses

def run_traceroute_plus_for_domain(domain: str):
    """
    Run traceroute++ for one domain.

    Returns a summary dictionary so main() can show
    how many verified/failed/inconclusive guesses occurred.
    """
    try:
        destination_ip = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        print(f"\nCould not resolve {domain}: {exc}")
        return {
            "domain": domain,
            "verified": 0,
            "failed": 0,
            "inconclusive": 0,
            "unresolved": True,
        }

    print("\n" + "#" * 84)
    print(f"DOMAIN: {domain}")
    print(f"DESTINATION IP: {destination_ip}")
    print("#" * 84)

    hops = run_traceroute(domain)

    print("\nTRACEROUTE++")
    print("=" * 76)

    verified_count = 0
    failed_count = 0
    inconclusive_count = 0

    for index, current in enumerate(hops):
        hop_number = current["hop"]
        a1 = current["ip"]

        if a1 is None:
            print(f"{hop_number:2d}  *, *")
            continue

        if index + 1 >= len(hops):
            print(f"{hop_number:2d}  {a1}, *")
            continue

        following = hops[index + 1]

        if following["hop"] != hop_number + 1:
            print(f"{hop_number:2d}  {a1}, *")
            print("    Cannot infer: next sequential hop is missing.")
            continue

        b1 = following["ip"]

        if b1 is None:
            print(f"{hop_number:2d}  {a1}, *")
            print("    Cannot infer: next router did not respond.")
            continue

        if b1 == destination_ip:
            print(f"{hop_number:2d}  {a1}, *")
            print("    Cannot infer: next address is the final destination.")
            continue

        a2 = infer_other_interface(b1)

        if a2 is None:
            print(f"{hop_number:2d}  {a1}, *")
            print(
                f"    B1={b1}. Its last two bits are 00 or 11, "
                "so the /30 rule cannot infer A2."
            )
            continue

        print(f"{hop_number:2d}  {a1}, {a2}")
        print(f"    A1 = {a1}")
        print(f"    B1 = {b1}")
        print(f"    Guessed A2 from B1 = {a2}")

        result, attempts = send_udp_to_a2_and_check_a1(a1, a2)

        for attempt in attempts:
            if attempt["status"] == "NO_RESPONSE":
                print(
                    f"    UDP packet sent to A2 {a2}:{attempt['port']} -> "
                    "no response"
                )

            elif attempt["status"] == "NON_ICMP":
                print(
                    f"    UDP packet sent to A2 {a2}:{attempt['port']} -> "
                    f"non-ICMP response from {attempt['source']}"
                )

            else:
                print(
                    f"    UDP packet sent to A2 {a2}:{attempt['port']} -> "
                    f"ICMP response source={attempt['source']} "
                    f"(type={attempt['icmp_type']}, code={attempt['icmp_code']})"
                )

        if result == "VERIFIED":
            verified_count += 1

            print(
                f"    After sending UDP packet to A2={a2}, "
                f"the source address of the response ICMP packet is A1={a1}; "
                "GUESS VERIFIED."
            )

        elif result == "FAILED":
            failed_count += 1

            print(
                f"    An ICMP response was received, but its source address "
                f"was not A1={a1}; GUESS FAILED."
            )

        else:
            inconclusive_count += 1

            print(
                "    No usable ICMP response was received; "
                "VERIFICATION INCONCLUSIVE."
            )

        print()

    return {
        "domain": domain,
        "verified": verified_count,
        "failed": failed_count,
        "inconclusive": inconclusive_count,
        "unresolved": False,
    }

def main():
    if len(sys.argv) != 2:
        print("Usage:")
        print("  sudo ./.venv/bin/python traceroute_plus_domains.py domains.txt")
        raise SystemExit(1)

    domains_file = Path(sys.argv[1])
    domains = load_domains(domains_file)

    print("CS 4390 - traceroute++")
    print("=" * 84)
    print(f"Loaded {len(domains)} domain(s) from {domains_file}")
    print("=" * 84)

    summaries = []

    for number, domain in enumerate(domains, start=1):
        print(f"\n\n[{number}/{len(domains)}] Starting {domain}")

        summary = run_traceroute_plus_for_domain(domain)
        summaries.append(summary)

    print("\n\n" + "#" * 84)
    print("FINAL SUMMARY")
    print("#" * 84)

    total_verified = 0
    total_failed = 0
    total_inconclusive = 0

    for summary in summaries:
        if summary["unresolved"]:
            print(f"{summary['domain']}: DNS resolution failed")
            continue

        total_verified += summary["verified"]
        total_failed += summary["failed"]
        total_inconclusive += summary["inconclusive"]

        print(
            f"{summary['domain']}: "
            f"verified={summary['verified']}, "
            f"failed={summary['failed']}, "
            f"inconclusive={summary['inconclusive']}"
        )

    print("\nTOTALS")
    print(f"Verified guesses:     {total_verified}")
    print(f"Failed guesses:       {total_failed}")
    print(f"Inconclusive guesses: {total_inconclusive}")

    if total_verified > 0:
        print("\nAt least one VERIFIED guess was found.")
    else:
        print("\nNo VERIFIED guesses were found in this run.")

if __name__ == "__main__":
    main()
