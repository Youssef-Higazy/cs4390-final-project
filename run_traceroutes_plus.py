#!/usr/bin/env python3
"""
traceroute++            CS 4390 Computer Networks - Programming Project, Part II

Usage (needs root because of the raw ICMP socket):

    sudo python3 part2_traceroute_plus.py mit.edu
    sudo python3 part2_traceroute_plus.py ox.ac.uk -m 20 -w 2

--------------------------------------------------------------------------
WHAT THIS PROGRAM DOES
--------------------------------------------------------------------------
Step 1 - ordinary traceroute.
    Send a UDP datagram to an unused high port with the IP TTL set to 1, then
    2, then 3, and so on. Each router that decrements the TTL to zero throws
    the datagram away and sends back an ICMP "Time Exceeded" (type 11). The
    SOURCE address of that ICMP message is the router's interface facing back
    toward me. Those are the addresses the handout calls A1, B1, C1, D1.
    When the datagram finally lands on the destination host, nothing is
    listening on that port, so the destination replies with ICMP "Destination
    Unreachable / Port Unreachable" (type 3 code 3) and I know I have arrived.
    (Kurose & Ross, 8th ed., Section 5.6.)

Step 2 - guess the other side of each router (the "++" part).
    The handout points out that consecutive routers are joined by a
    point-to-point link, and that by convention such a link is numbered as a
    /30 whose two usable addresses end in binary 01 and 10. In the figure,
    A2 and B1 sit on the same /30. So once traceroute has told me B1, I can
    compute A2: it is the *other* usable address of B1's /30, which means I
    just flip the low two bits (01 <-> 10). XOR-ing with binary 11 does that.

        B1 = 129.10.10.6  = ...0000 0110   (low bits 10)
        A2 = 129.10.10.5  = ...0000 0101   (low bits 01)

    If B1's low two bits are 00 or 11 then B1 is the network or broadcast
    address of a /30, which means the link is not numbered the way the
    handout assumes (it may be a /31, a larger LAN, or a different scheme),
    so no inference is possible and I print '*'.

Step 3 - verify the guess instead of just trusting it.
    A guess is worthless if I cannot test it, so for every guessed A2 the
    program sends one more UDP probe addressed straight to A2 with a large
    TTL. If A2 really is another interface of router A, router A is the one
    that has to answer, and it answers with ICMP Port Unreachable. I then
    compare the SOURCE address of that ICMP reply against A1:

        source == A1        -> guess verified. A1 and A2 are two interfaces
                               of the same router, exactly as predicted.
        source == A2        -> the address is alive and it is the router
                               itself answering, but it chose to answer from
                               A2 rather than A1. Still evidence that the
                               guessed address exists on that router.
        source == anything  -> guess failed. Some other box owns that address.
        no reply            -> inconclusive. Very common: routers rate-limit
                               ICMP or filter it entirely, so silence is not
                               proof that the guess was wrong.

    At the end the program prints a tally of those four outcomes, which is my
    "mechanism to test the strategy" - if a large share of the answered
    probes come back verified, the /30 assumption is holding up in practice.
"""

import argparse
import ipaddress
import os
import random
import select
import socket
import struct
import sys
import time

# Traceroute traditionally aims at UDP ports starting around 33434, chosen
# because nothing normally listens there, which is exactly why the destination
# answers with "port unreachable".
BASE_PORT = 33434
PROBE_PAYLOAD = b"CS4390-traceroute++"

ICMP_TIME_EXCEEDED = 11
ICMP_DEST_UNREACHABLE = 3
ICMP_PORT_UNREACHABLE_CODE = 3


# ---------------------------------------------------------------------------
# sockets
# ---------------------------------------------------------------------------

def make_recv_socket():
    """
    Raw ICMP socket. The kernel will not let a normal user open one of these,
    which is why the whole program has to run under sudo. macOS hands back the
    complete IP packet here, header included, so I have to skip the IP header
    myself when I parse.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        sys.exit("Permission denied opening a raw socket.\n"
                 "Run it as:  sudo python3 %s <destination>" % os.path.basename(__file__))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.bind(("", 0))
    return s


def send_udp_probe(dest_ip, dest_port, ttl):
    """One UDP datagram with a specific TTL. That TTL is the whole trick."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    s.settimeout(1.0)
    try:
        s.sendto(PROBE_PAYLOAD, (dest_ip, dest_port))
    finally:
        s.close()


# ---------------------------------------------------------------------------
# parsing what comes back
# ---------------------------------------------------------------------------

def parse_icmp(packet):
    """
    Pull apart a raw ICMP packet.

    Layout of what the raw socket gives me:

        [ IP header ][ ICMP hdr, 8 bytes ][ copy of my original IP header ][ first 8 bytes of my UDP ]

    That echoed copy is the important bit: it lets me confirm the ICMP message
    was triggered by MY probe and not by some unrelated traffic on the machine,
    because the echoed UDP header still contains the destination port I chose.

    Returns (source_ip, icmp_type, icmp_code, echoed_dest_port) or None.
    """
    if len(packet) < 28:
        return None

    ip_header_len = (packet[0] & 0x0F) * 4          # low nibble of byte 0 = IHL, in 32-bit words
    src_ip = socket.inet_ntoa(packet[12:16])        # bytes 12-15 of an IPv4 header = source address

    icmp = packet[ip_header_len:]
    if len(icmp) < 8:
        return None
    icmp_type = icmp[0]
    icmp_code = icmp[1]

    echoed_port = None
    inner = icmp[8:]                                # skip type/code/checksum/unused
    if len(inner) >= 20:
        inner_ihl = (inner[0] & 0x0F) * 4
        inner_proto = inner[9]                      # byte 9 of an IPv4 header = protocol
        if inner_proto == socket.IPPROTO_UDP and len(inner) >= inner_ihl + 4:
            udp = inner[inner_ihl:inner_ihl + 8]
            echoed_port = struct.unpack("!H", udp[2:4])[0]   # UDP destination port

    return src_ip, icmp_type, icmp_code, echoed_port


def wait_for_reply(rsock, expect_port, timeout):
    """
    Block until an ICMP message that belongs to my probe shows up, or until the
    timeout runs out. select() is used so the deadline is honoured even if
    unrelated ICMP traffic keeps waking the socket up.
    """
    deadline = time.time() + timeout
    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            return None
        ready, _, _ = select.select([rsock], [], [], remaining)
        if not ready:
            return None

        packet, _ = rsock.recvfrom(4096)
        parsed = parse_icmp(packet)
        if parsed is None:
            continue
        src_ip, icmp_type, icmp_code, echoed_port = parsed

        if icmp_type not in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE):
            continue                                 # echo replies etc, not mine
        if echoed_port is not None and echoed_port != expect_port:
            continue                                 # somebody else's probe
        return src_ip, icmp_type, icmp_code


# ---------------------------------------------------------------------------
# the /30 inference
# ---------------------------------------------------------------------------

def sibling_address(ip_str):
    """
    Given one end of a point-to-point /30, return the other end.

    Usable addresses of a /30 end in 01 and 10, so flipping the low two bits
    (XOR with 0b11) turns one into the other. If the address ends in 00 or 11
    it is the subnet or broadcast address of a /30, so the assumption in the
    handout does not apply and I return None -> printed as '*'.
    """
    try:
        value = int(ipaddress.IPv4Address(ip_str))
    except ipaddress.AddressValueError:
        return None

    low_two_bits = value & 0b11
    if low_two_bits in (0b01, 0b10):
        return str(ipaddress.IPv4Address(value ^ 0b11))
    return None


# ---------------------------------------------------------------------------
# step 1: plain traceroute
# ---------------------------------------------------------------------------

def run_traceroute(dest_ip, max_hops, timeout, probes_per_hop, verbose=True):
    """Returns a list of dicts: {'ttl':n, 'ip':str or None, 'rtt':float or None}."""
    rsock = make_recv_socket()
    port = BASE_PORT + random.randint(0, 200)       # so two runs do not collide
    hops = []

    if verbose:
        print("Phase 1: standard traceroute to %s, max %d hops\n" % (dest_ip, max_hops))

    try:
        for ttl in range(1, max_hops + 1):
            answer_ip = None
            answer_rtt = None
            arrived = False

            for _ in range(probes_per_hop):
                port += 1
                sent_at = time.time()
                send_udp_probe(dest_ip, port, ttl)
                reply = wait_for_reply(rsock, port, timeout)
                if reply is None:
                    continue                        # timed out, try the next probe

                src_ip, icmp_type, icmp_code = reply
                answer_ip = src_ip
                answer_rtt = (time.time() - sent_at) * 1000.0

                # We are done when the destination itself answers with
                # port-unreachable, or when the responder IS the destination.
                if (icmp_type == ICMP_DEST_UNREACHABLE
                        and icmp_code == ICMP_PORT_UNREACHABLE_CODE) or src_ip == dest_ip:
                    arrived = True
                break

            hops.append({"ttl": ttl, "ip": answer_ip, "rtt": answer_rtt})
            if verbose:
                if answer_ip:
                    print("  %2d  %-16s  %7.2f ms" % (ttl, answer_ip, answer_rtt))
                else:
                    print("  %2d  * * *   (no reply within %.0fs)" % (ttl, timeout))

            if arrived:
                break
    finally:
        rsock.close()

    return hops


# ---------------------------------------------------------------------------
# step 3: verification
# ---------------------------------------------------------------------------

def verify_guess(guessed_ip, expected_a1, timeout):
    """
    Probe the guessed address directly and see who answers.

    TTL is set to 64 (a normal value) because this time I am NOT trying to
    expire the packet in the middle of the network - I want it to travel all
    the way to the guessed address so its owner is forced to reply.

    Returns (outcome, responder_ip).
    """
    rsock = make_recv_socket()
    port = BASE_PORT + 500 + random.randint(0, 400)
    try:
        send_udp_probe(guessed_ip, port, ttl=64)
        reply = wait_for_reply(rsock, port, timeout)
    finally:
        rsock.close()

    if reply is None:
        return "no-reply", None

    src_ip, _icmp_type, _icmp_code = reply
    if src_ip == expected_a1:
        return "verified", src_ip
    if src_ip == guessed_ip:
        return "self", src_ip
    return "failed", src_ip


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="traceroute++ : traceroute that also infers and verifies "
                    "the far-side interface address of each router")
    ap.add_argument("destination", help="hostname or IP to trace toward")
    ap.add_argument("-m", "--max-hops", type=int, default=30)
    ap.add_argument("-w", "--timeout", type=float, default=2.0,
                    help="seconds to wait for each reply (default 2)")
    ap.add_argument("-q", "--probes", type=int, default=3,
                    help="probes per hop before giving up on it (default 3)")
    ap.add_argument("--no-verify", action="store_true",
                    help="only guess, do not send the verification probes")
    args = ap.parse_args()

    if os.geteuid() != 0:
        sys.exit("This program opens a raw ICMP socket, so it must run as root.\n"
                 "Try:  sudo python3 %s %s" % (os.path.basename(__file__), args.destination))

    try:
        dest_ip = socket.gethostbyname(args.destination)
    except socket.gaierror as e:
        sys.exit("Could not resolve %s (%s)" % (args.destination, e))

    print("=" * 70)
    print("traceroute++ to %s (%s)" % (args.destination, dest_ip))
    print("=" * 70)
    print()

    hops = run_traceroute(dest_ip, args.max_hops, args.timeout, args.probes)

    # ------------------------------------------------------------------
    # Phase 2 + 3: infer the far-side address of each router and test it.
    #
    # The far-side interface of the router at hop i shares a /30 with the
    # near-side interface of the router at hop i+1, so the guess for A2 is
    # derived from B1 - which means I work with consecutive PAIRS of hops.
    # ------------------------------------------------------------------
    print()
    print("=" * 70)
    print("Phase 2: inferring the far-side (right-hand) interface of each router")
    print("         A2 is guessed from B1 by flipping the low two bits of B1")
    print("=" * 70)
    print()

    tally = {"verified": 0, "failed": 0, "self": 0, "no-reply": 0}
    guesses_made = 0
    no_guess = 0

    for index, hop in enumerate(hops):
        a1 = hop["ip"]
        if a1 is None:
            print("  %2d  * * *" % hop["ttl"])
            continue

        # the near-side address of the NEXT router, i.e. B1
        b1 = hops[index + 1]["ip"] if index + 1 < len(hops) else None

        if b1 is None:
            a2 = None
            reason = ("last hop in the trace, there is no next router to infer from"
                      if index + 1 >= len(hops)
                      else "next hop did not answer, so nothing to infer from")
        else:
            a2 = sibling_address(b1)
            reason = ("%s ends in binary %02s, not 01 or 10, so it is not a usable "
                      "/30 host address" % (b1, format(int(ipaddress.IPv4Address(b1)) & 0b11, "02b"))
                      if a2 is None else "")

        if a2 is None:
            no_guess += 1
            print("  %2d  %s, *" % (hop["ttl"], a1))
            print("        (%s)" % reason)
            continue

        guesses_made += 1
        print("  %2d  %s, %s" % (hop["ttl"], a1, a2))

        if args.no_verify:
            continue

        outcome, responder = verify_guess(a2, a1, args.timeout)
        tally[outcome] += 1

        if outcome == "verified":
            print("        After sending UDP packet to %s, the source address of "
                  "response ICMP packet is %s, guess verified." % (a2, responder))
        elif outcome == "self":
            print("        After sending UDP packet to %s, the response ICMP packet "
                  "came from %s itself (not %s) - the address is live and belongs to "
                  "this router, but it replied on the far interface."
                  % (a2, responder, a1))
        elif outcome == "failed":
            print("        After sending UDP packet to %s, the source address of "
                  "response ICMP packet is %s, not %s, guess failed."
                  % (a2, responder, a1))
        else:
            print("        After sending UDP packet to %s, no ICMP response came back "
                  "within %.0fs - inconclusive (the router may be filtering or "
                  "rate-limiting ICMP)." % (a2, args.timeout))

    # ------------------------------------------------------------------
    # confidence summary
    # ------------------------------------------------------------------
    print()
    print("=" * 70)
    print("Summary of the inference strategy")
    print("=" * 70)
    print("  Hops that answered                 : %d" % sum(1 for h in hops if h["ip"]))
    print("  Guesses made (a /30 sibling existed): %d" % guesses_made)
    print("  No guess possible ('*')            : %d" % no_guess)
    if not args.no_verify:
        answered = tally["verified"] + tally["self"] + tally["failed"]
        print()
        print("  verified  (ICMP came from A1)      : %d" % tally["verified"])
        print("  self      (ICMP came from A2)      : %d" % tally["self"])
        print("  failed    (some other host)        : %d" % tally["failed"])
        print("  no reply  (inconclusive)           : %d" % tally["no-reply"])
        if answered:
            good = tally["verified"] + tally["self"]
            print()
            print("  Of the %d guesses that produced any answer, %d (%.0f%%) came from "
                  "the router I expected." % (answered, good, 100.0 * good / answered))
    print()


if __name__ == "__main__":
    main()