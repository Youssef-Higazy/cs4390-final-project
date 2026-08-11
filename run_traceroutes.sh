#!/bin/bash
#
# CS 4390 Computer Networks - Programming Project, Part I
# Script that runs traceroute against the 20 university domains.
#
# Usage:
#     ./part1_run_traceroutes.sh morning
#     ./part1_run_traceroutes.sh evening
#
# The argument is just a label for the run. Question 5 asks us to run the
# script again at a different time of day, so I keep each run in its own
# folder (results/morning, results/evening) instead of overwriting.
#
# Each domain gets its own log file so the analyzer script can parse them
# one at a time. I also keep one combined log, which is what I screenshot.

LABEL="${1:-run1}"
DOMAIN_FILE="domains_20.txt"
OUTDIR="results/$LABEL"

# macOS keeps traceroute in /usr/sbin, which is not always on a normal
# user's PATH, so look there first and fall back to whatever is on PATH.
if [ -x /usr/sbin/traceroute ]; then
    TRACEROUTE=/usr/sbin/traceroute
else
    TRACEROUTE=$(command -v traceroute)
fi

if [ -z "$TRACEROUTE" ]; then
    echo "ERROR: could not find the traceroute binary on this machine."
    exit 1
fi

if [ ! -f "$DOMAIN_FILE" ]; then
    echo "ERROR: $DOMAIN_FILE not found. Run this script from the folder that contains it."
    exit 1
fi

mkdir -p "$OUTDIR"
COMBINED="$OUTDIR/_all_traceroutes.txt"
: > "$COMBINED"          # truncate the combined log if it already exists

# Options I used and why:
#   -m 30   stop after 30 hops (this is also the default, but I set it
#           explicitly so the max hop count is the same on every run)
#   -q 3    3 probes per TTL value, which is what the textbook describes
#           traceroute doing (Kurose & Ross, Section 1.4.3)
#   -w 2    wait at most 2 seconds for a reply before printing a '*',
#           otherwise a single filtered router stalls the whole run
TR_OPTS="-m 30 -q 3 -w 2"

echo "Run label : $LABEL"
echo "Started   : $(date)"
echo "Binary    : $TRACEROUTE $TR_OPTS"
echo "Output    : $OUTDIR/"
echo

# Save the start time in a small metadata file. Question 5 is about time of
# day, so I want the timestamp recorded rather than relying on my memory.
{
    echo "label=$LABEL"
    echo "started=$(date)"
    echo "timezone=$(date +%Z)"
    echo "command=$TRACEROUTE $TR_OPTS"
} > "$OUTDIR/_run_info.txt"

count=0
# The "|| [ -n "$line" ]" is important. If the domain file does not end with a
# newline character, plain `read` returns false on the very last line and that
# domain gets silently skipped - which is exactly how I lost one of my 20 on
# the first run. This keeps the final line even without a trailing newline.
while read -r line || [ -n "$line" ]; do
    # strip comments and blank lines out of the domain file
    domain=$(echo "$line" | sed 's/#.*//' | tr -d '[:space:]')
    [ -z "$domain" ] && continue

    count=$((count + 1))
    echo "=========================================================="
    echo "[$count] traceroute to $domain   ($(date +%H:%M:%S))"
    echo "=========================================================="

    # tee lets me watch it live in the terminal (good for the screenshots)
    # while still saving a copy for the analyzer.
    # 2>&1 is needed because traceroute writes "unknown host" errors to stderr,
    # and question 3 asks about domains that were not reachable.
    "$TRACEROUTE" $TR_OPTS "$domain" 2>&1 | tee "$OUTDIR/$domain.txt"

    # append the same thing to the combined log with a header
    {
        echo "=========================================================="
        echo "[$count] traceroute to $domain   ($(date +%H:%M:%S))"
        echo "=========================================================="
        cat "$OUTDIR/$domain.txt"
        echo
    } >> "$COMBINED"

    echo
done < "$DOMAIN_FILE"

echo "Finished  : $(date)"
echo "Traced $count domains. Logs are in $OUTDIR/"
echo "Now run:  python3 part1_analyze.py $LABEL"