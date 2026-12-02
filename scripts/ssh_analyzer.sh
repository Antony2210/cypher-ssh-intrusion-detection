#!/bin/bash
echo "======================================="
echo "        CYPHER SSH ANALYZER"
echo "======================================="
if [ -z "$1" ]; then
    echo "Usage: $0 <log_file>"
    exit 1
fi

if [ ! -f "$1" ]; then
    echo "Error: File not found!"
    exit 1
fi

LOGFILE="$1"
echo ""
echo "Total Failed SSH Login Attempts:"
grep -c "Failed password" "$LOGFILE"

echo ""
echo "Failed Attempts By IP:"
grep "Failed password" "$LOGFILE" | awk '{print $(NF-3)}' | sort | uniq -c

echo ""
echo "Suspicious IP Detection:"
grep "Failed password" "$LOGFILE" | awk '{print $(NF-3)}' | sort | uniq -c | awk '$1 >= 5 { print "ALERT: " $2 " has " $1 " failed attempts!" }' 
echo ""
echo "Successful Login After Previous Failures:"

awk '
/Failed password/ {
    ip = $(NF-3)
    failed[ip] = 1
}

/Accepted password/ {
    ip = $(NF-3)
   
    if(failed[ip]) {
       print "ALERT: Successful login after previous failures from " ip
    }
}
' "$LOGFILE"
