#!/bin/bash
#
# CS 4390 Computer Networks - Programming Project
# Part I: run traceroute against my 20 university domains
#
# Youssef Higazy
#
# Usage:
#     bash part1_run_traceroutes.sh run1
#     bash part1_run_traceroutes.sh run2
#
# The word after the script name is just a label so the two runs go in
# different folders. Question 5 says to run it again at a different time of
# day, and I did not want the second run to overwrite the first one.


# The label. If I forget to type one, just call it run1.
LABEL=$1
if [ "$LABEL" = "" ]; then
    LABEL="run1"
fi

# Where the logs go
OUTDIR="results/$LABEL"
mkdir -p $OUTDIR

# On my Mac traceroute is in /usr/sbin and that folder is not on my PATH,
# so I just write out the full path.
TRACEROUTE="/usr/sbin/traceroute"

# The flags I used:
#   -m 30   give up after 30 hops
#   -q 3    send 3 probes per hop (this is what the textbook says traceroute
#           does, and it is why you see 3 times on each line)
#   -w 2    only wait 2 seconds for a reply, otherwise one silent router
#           makes the whole thing take forever
FLAGS="-m 30 -q 3 -w 2"


echo "Run label: $LABEL"
echo "Started:   $(date)"
echo ""

# Save the start time to a file. Question 5 is about time of day so I wanted
# the timestamp written down instead of trying to remember it later.
echo "label=$LABEL" > $OUTDIR/_run_info.txt
echo "started=$(date)" >> $OUTDIR/_run_info.txt


COUNT=0

# Read the domains out of the file.
#   grep -v "^#"  throws away my comment lines
#   grep -v "^$"  throws away blank lines
# Using a for loop over $(cat ...) instead of "while read" because while read
# skipped my very last domain the first time I ran this - turns out it drops
# the last line if the file does not end with a newline. This way is simpler
# and does not have that problem.
for DOMAIN in $(cat domains_20.txt | grep -v "^#" | grep -v "^$"); do

    COUNT=$((COUNT + 1))

    echo "=========================================================="
    echo "[$COUNT] traceroute to $DOMAIN   ($(date +%H:%M:%S))"
    echo "=========================================================="

    # tee shows it on screen (good for my screenshots) and saves it to a file
    # at the same time.
    # The 2>&1 is important! If the domain name does not resolve, traceroute
    # prints "unknown host" to stderr, and without this it would not end up in
    # my log file. Question 3 asks about unreachable domains so I need it.
    $TRACEROUTE $FLAGS $DOMAIN 2>&1 | tee $OUTDIR/$DOMAIN.txt

    echo ""
done


echo "Finished: $(date)"
echo "Traced $COUNT domains. Logs are in $OUTDIR/"
echo ""
echo "Now run:  python3 part1_analyze.py $LABEL"