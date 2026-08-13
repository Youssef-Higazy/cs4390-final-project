#!/usr/bin/env python3
"""
CS 4390 Computer Networks - Programming Project, Part I
Analyzer for the traceroute logs produced by part1_run_traceroutes.sh
 
Usage:
    python3 part1_analyze.py morning              # answers Q1-Q4 for one run
    python3 part1_analyze.py morning evening      # also answers Q5 (compare runs)
 
I wrote this because counting "the 10 most visited routers" across 20
traceroutes by hand would be miserable and error-prone. The script parses the
log files, builds the hop list for each domain, and then answers the five
questions from the handout.
"""
 
import os
import re
import sys
from collections import Counter
 
# Matches any dotted-quad. macOS traceroute prints hops either as
#   " 5  ae-1.r1.example.net (140.222.1.2)  12.3 ms  ..."
# or, when there is no reverse DNS name, as
#   " 5  140.222.1.2 (140.222.1.2)  12.3 ms  ..."
# Either way the address I care about is inside the parentheses, but I also
# grab bare addresses so the parser does not depend on the parentheses.
IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
 
# " 7  * * *"  or  " 7  something ..."  -> the leading number is the TTL
HOP_LINE_RE = re.compile(r"^\s*(\d{1,2})\s+(.*)$")
 
# first line of a normal run: "traceroute to mit.edu (23.203.20.109), 30 hops max, 52 byte packets"
HEADER_RE = re.compile(r"^traceroute(6)?\s+to\s+(\S+)\s+\((\d{1,3}(?:\.\d{1,3}){3})\)")
 
 
class TraceResult:
    """Everything I parsed out of one domain's log file."""
 
    def __init__(self, domain):
        self.domain = domain
        self.target_ip = None      # IP the destination name resolved to
        self.hops = {}             # ttl -> list of unique IPs seen at that TTL
        self.dns_failed = False    # traceroute could not resolve the name at all
        self.reached = False       # did we ever see the target IP in the path?
        self.last_responding_ttl = 0
        self.max_ttl_tried = 0
 
    # ---- derived values -------------------------------------------------
 
    @property
    def hop_count(self):
        """
        Number of hops on the path. If we actually reached the destination,
        that is the TTL at which the destination answered. If we never got
        there, there is no honest "hop count", so I report the last TTL that
        gave any answer and flag the path as incomplete elsewhere.
        """
        if self.reached:
            for ttl in sorted(self.hops):
                if self.target_ip in self.hops[ttl]:
                    return ttl
        return self.last_responding_ttl
 
    @property
    def routers(self):
        """Unique router addresses on this path, not counting the destination."""
        seen = set()
        for ips in self.hops.values():
            for ip in ips:
                if ip != self.target_ip:
                    seen.add(ip)
        return seen
 
    @property
    def path_signature(self):
        """
        One entry per hop, used to tell whether the path changed between runs.
 
        Each entry is the SET of addresses that answered at that TTL, not just
        the first one. When several routers answer at the same hop (equal-cost
        load balancing) the order they get printed in is basically random, so
        comparing the first address only would flag two identical paths as
        different. Comparing sets ignores that ordering.
        """
        out = []
        for ttl in sorted(self.hops):
            ips = self.hops[ttl]
            out.append(frozenset(ips) if ips else frozenset())
        return out
 
    @property
    def path_display(self):
        """Same thing but printable, for the side-by-side comparison."""
        out = []
        for ttl in sorted(self.hops):
            ips = self.hops[ttl]
            out.append("/".join(sorted(ips)) if ips else "*")
        return out
 
    def why_unreachable(self):
        """Plain-English reason, for question 3."""
        if self.dns_failed:
            return "DNS lookup failed - the hostname never resolved to an IP address"
        if self.reached:
            return ""
        silent = self.max_ttl_tried - self.last_responding_ttl
        if self.last_responding_ttl == 0:
            return "no router answered at all (every hop timed out)"
        return ("probes stopped being answered after hop %d; the last %d hops "
                "returned only '*'" % (self.last_responding_ttl, silent))
 
 
def parse_log(path, domain):
    """Read one traceroute log file and turn it into a TraceResult."""
    result = TraceResult(domain)
    current_ttl = None          # which hop the continuation lines belong to
 
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
 
            # --- the "traceroute to host (ip)" header line ---
            m = HEADER_RE.match(line.strip())
            if m:
                result.target_ip = m.group(3)
                continue
 
            # --- name resolution failure ---
            # macOS prints: "traceroute: unknown host tsinghua.edu.cn"
            low = line.lower()
            if "unknown host" in low or "cannot handle" in low or "name or service not known" in low:
                result.dns_failed = True
                continue
 
            # --- an actual hop line ---
            m = HOP_LINE_RE.match(line)
 
            if not m:
                # It might still be a CONTINUATION line. When more than one
                # router answers at the same TTL (equal-cost load balancing),
                # traceroute prints the extra ones underneath with no hop
                # number in front:
                #
                #      6  lag-37...(66.68.195.54)  14.5 ms  12.2 ms
                #         lag-38...(66.68.195.68)  12.9 ms      <-- this line
                #
                # I was skipping these, which meant I only ever recorded the
                # first router at each hop and silently threw the others away.
                # That undercounted Q1 and made identical paths look different.
                if current_ttl is not None and line[:1] in (" ", "\t"):
                    extra = IP_RE.findall(line)
                    if extra:
                        for ip in extra:
                            if ip not in result.hops[current_ttl]:
                                result.hops[current_ttl].append(ip)
                                if ip == result.target_ip:
                                    result.reached = True
                        result.last_responding_ttl = max(result.last_responding_ttl,
                                                         current_ttl)
                continue
 
            ttl = int(m.group(1))
            rest = m.group(2)
            current_ttl = ttl
 
            result.max_ttl_tried = max(result.max_ttl_tried, ttl)
 
            # Collect every distinct IP on the line. There can be more than
            # one: when a load balancer is in the path, traceroute prints the
            # different responders for the same TTL on the same line.
            ips = []
            for ip in IP_RE.findall(rest):
                if ip not in ips:
                    ips.append(ip)
 
            result.hops[ttl] = ips
            if ips:
                result.last_responding_ttl = max(result.last_responding_ttl, ttl)
                if result.target_ip in ips:
                    result.reached = True
 
    return result
 
 
def load_run(label):
    """Parse every domain log inside results/<label>/."""
    outdir = os.path.join("results", label)
    if not os.path.isdir(outdir):
        sys.exit("No such results folder: %s (did you run part1_run_traceroutes.sh %s ?)"
                 % (outdir, label))
 
    results = []
    for name in sorted(os.listdir(outdir)):
        if name.startswith("_") or not name.endswith(".txt"):
            continue                       # skip _all_traceroutes.txt / _run_info.txt
        domain = name[:-4]
        results.append(parse_log(os.path.join(outdir, name), domain))
    return results
 
 
def bar(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)
 
 
def report_single_run(label, results):
    bar("RUN '%s' - %d domains traced" % (label, len(results)))
 
    info = os.path.join("results", label, "_run_info.txt")
    if os.path.exists(info):
        with open(info) as f:
            for line in f:
                print("  " + line.strip())
 
    # ---------- per-domain summary table ----------
    print()
    print("%-20s %-16s %-8s %-10s" % ("DOMAIN", "RESOLVED IP", "HOPS", "REACHED?"))
    print("-" * 60)
    for r in sorted(results, key=lambda x: x.domain):
        print("%-20s %-16s %-8s %-10s" % (
            r.domain,
            r.target_ip or "(no DNS)",
            r.hop_count if r.hop_count else "-",
            "yes" if r.reached else "NO",
        ))
 
    # ---------- Q1 ----------
    bar("Q1. The 10 most visited routers")
    # I count each router once per path. If the same router shows up at two
    # different TTLs of the same traceroute (which happens occasionally when a
    # path loops or a load balancer sends probes different ways) I do not want
    # it to count twice for that destination - the question is about how many
    # of the 20 paths visit that router.
    counter = Counter()
    for r in results:
        for ip in r.routers:
            counter[ip] += 1
 
    if not counter:
        print("  No routers were recorded - check that the logs are not empty.")
    else:
        print("%-6s %-18s %-8s %s" % ("RANK", "ROUTER IP", "PATHS", "APPEARS ON"))
        print("-" * 72)
        for rank, (ip, n) in enumerate(counter.most_common(10), start=1):
            who = [r.domain for r in results if ip in r.routers]
            shown = ", ".join(who[:4]) + (" ..." if len(who) > 4 else "")
            print("%-6d %-18s %-8d %s" % (rank, ip, n, shown))
 
    # ---------- Q2 ----------
    bar("Q2. Which path had the most hops?")
    complete = [r for r in results if r.reached]
    if complete:
        longest = max(complete, key=lambda r: r.hop_count)
        print("  Longest COMPLETE path: %s (%s) with %d hops"
              % (longest.domain, longest.target_ip, longest.hop_count))
    else:
        print("  No path completed, so there is no complete longest path.")
 
    deepest = max(results, key=lambda r: r.max_ttl_tried)
    print("  Deepest probe overall : %s reached TTL %d before the run stopped"
          % (deepest.domain, deepest.max_ttl_tried))
    print()
    print("  Full ranking by hop count:")
    for r in sorted(results, key=lambda x: x.hop_count, reverse=True):
        tag = "" if r.reached else "   <- incomplete, destination never answered"
        print("    %-20s %2d%s" % (r.domain, r.hop_count, tag))
 
    # ---------- Q3 ----------
    bar("Q3. How many of the 20 domains were not reachable?")
    unreachable = [r for r in results if not r.reached]
    print("  Unreachable: %d of %d" % (len(unreachable), len(results)))
    print()
    for r in unreachable:
        print("  - %-20s %s" % (r.domain, r.why_unreachable()))
    if not unreachable:
        print("  Every destination answered.")
 
    # ---------- Q4 ----------
    bar("Q4. Average number of hops across all paths")
    if complete:
        avg_complete = sum(r.hop_count for r in complete) / len(complete)
        print("  Average over the %d COMPLETE paths          : %.2f hops"
              % (len(complete), avg_complete))
    all_counts = [r.hop_count for r in results if r.hop_count > 0]
    if all_counts:
        avg_all = sum(all_counts) / len(all_counts)
        print("  Average over all %d paths that got a reply  : %.2f hops"
              % (len(all_counts), avg_all))
    print()
    print("  (I report both because averaging in a path that died at hop 12 and")
    print("   never arrived would understate the real distance to that destination.)")
 
    return counter
 
 
def report_comparison(label_a, res_a, label_b, res_b):
    """Question 5: same script, different time of day."""
    bar("Q5. Comparing run '%s' with run '%s'" % (label_a, label_b))
 
    by_a = {r.domain: r for r in res_a}
    by_b = {r.domain: r for r in res_b}
    shared = sorted(set(by_a) & set(by_b))
 
    def avg_hops(rs):
        vals = [r.hop_count for r in rs if r.reached]
        return sum(vals) / len(vals) if vals else 0.0
 
    print("  Reachable    : %s = %d/%d,  %s = %d/%d"
          % (label_a, sum(1 for r in res_a if r.reached), len(res_a),
             label_b, sum(1 for r in res_b if r.reached), len(res_b)))
    print("  Avg hops     : %s = %.2f,  %s = %.2f"
          % (label_a, avg_hops(res_a), label_b, avg_hops(res_b)))
    print()
 
    print("%-20s %-10s %-10s %-12s %s" % ("DOMAIN", label_a, label_b, "HOP DELTA", "PATH"))
    print("-" * 72)
    changed = 0
    for d in shared:
        a, b = by_a[d], by_b[d]
        if not a.path_signature and not b.path_signature:
            verdict = "no path either run"      # e.g. the name never resolved
        elif a.path_signature == b.path_signature:
            verdict = "same"
        else:
            verdict = "CHANGED"
            changed += 1
        print("%-20s %-10s %-10s %-12s %s" % (
            d,
            a.hop_count if a.hop_count else "-",
            b.hop_count if b.hop_count else "-",
            (b.hop_count - a.hop_count) if (a.hop_count and b.hop_count) else "n/a",
            verdict,
        ))
 
    print()
    print("  %d of %d paths visited a different set of routers between the two runs."
          % (changed, len(shared)))
    print("  (Hops where the same routers answered in a different order do NOT")
    print("   count as changed - that is just load balancing, not a new path.)")
 
    # which routers appeared in only one of the two runs
    routers_a = set()
    routers_b = set()
    for r in res_a:
        routers_a |= r.routers
    for r in res_b:
        routers_b |= r.routers
    print("  Routers seen only in '%s': %d" % (label_a, len(routers_a - routers_b)))
    print("  Routers seen only in '%s': %d" % (label_b, len(routers_b - routers_a)))
    print("  Routers seen in both runs   : %d" % len(routers_a & routers_b))
 
    # a concrete example of a path that changed, so I can quote it in the report
    for d in shared:
        a, b = by_a[d], by_b[d]
        if a.path_signature != b.path_signature:
            print()
            print("  Example of a path that changed - %s:" % d)
            xs, ys = a.path_display, b.path_display
            sa, sb = a.path_signature, b.path_signature
            for i in range(max(len(xs), len(ys))):
                x = xs[i] if i < len(xs) else "(end)"
                y = ys[i] if i < len(ys) else "(end)"
                same_hop = (i < len(sa) and i < len(sb) and sa[i] == sb[i])
                mark = "" if same_hop else "  <---"
                print("    hop %-3d %-28s %-28s%s" % (i + 1, x, y, mark))
            break
 
 
def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python3 part1_analyze.py <run-label> [second-run-label]")
 
    label_a = sys.argv[1]
    res_a = load_run(label_a)
    report_single_run(label_a, res_a)
 
    if len(sys.argv) > 2:
        label_b = sys.argv[2]
        res_b = load_run(label_b)
        report_single_run(label_b, res_b)
        report_comparison(label_a, res_a, label_b, res_b)
 
    print()
 
 
if __name__ == "__main__":
    main()
 