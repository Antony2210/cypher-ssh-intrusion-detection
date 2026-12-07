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
grep "Failed password" "$LOGFILE" | awk '{
    for (i = 1; i <= NF; i++) {
        if ($i == "from") {
            print $(i+1)
            break
        }
    }
}' | sort | uniq -c

echo ""
echo "Suspicious IP Detection:"
grep "Failed password" "$LOGFILE" | awk '{
    for (i = 1; i <= NF; i++) {
        if ($i == "from") {
            print $(i+1)
            break
        }
    }
}' | sort | uniq -c | awk '$1 >= 5 {
    print "ALERT: " $2 " has " $1 " failed attempts!"
}'
echo ""
echo "Successful Login After Previous Failures:"

awk '
function get_ip( i) {
    for (i = 1; i <= NF; i++) {
        if ($i == "from") {
            return $(i+1)
        }
    }
    return ""
}

function month_num(m) {
    return (m == "Jan" ? 1 :
            m == "Feb" ? 2 :
            m == "Mar" ? 3 :
            m == "Apr" ? 4 :
            m == "May" ? 5 :
            m == "Jun" ? 6 :
            m == "Jul" ? 7 :
            m == "Aug" ? 8 :
            m == "Sep" ? 9 :
            m == "Oct" ? 10 :
            m == "Nov" ? 11 : 12)
}

BEGIN {
    year = 2026
    previous_month = 0
}

{
    month = month_num($1)
    day = $2

    if (previous_month == 12 && month == 1)
        year++

    previous_month = month

    split($3, time, ":")
    date_string = year " " month " " day " " time[1] " " time[2] " " time[3]

    timestamp = mktime(date_string)
}

/Failed password/ {
    ip = get_ip()
    if (ip == "")
        next
    failed_count[ip]++

    if (!(ip in first_failed))
        first_failed[ip] = timestamp

    last_failed[ip] = timestamp
}

/Accepted password/ {
    ip = get_ip()
    if (ip == "")
        next

    if (failed_count[ip] > 0) {
        first_duration = timestamp - first_failed[ip]
        last_duration = timestamp - last_failed[ip]

        print "ALERT: Successful login after previous failures"
        print "IP:", ip
        print "Failed attempts:", failed_count[ip]
        print "First failure to success:", first_duration, "seconds"
        print "Last failure to success:", last_duration, "seconds"

        delete failed_count[ip]
        delete first_failed[ip]
        delete last_failed[ip]
    }
}
' "$LOGFILE"
