#!/bin/bash

echo "=========================================="
echo "        MINI SOC - THREAT HUNTER"
echo "=========================================="
echo

echo "[ SYSTEM ]"
echo "Hostname : $(hostname)"
echo "Uptime   : $(uptime -p)"
echo

echo "[ NETWORK ]"
echo "Active connections:"
ss -tun
echo

echo "[ LISTENING PORTS ]"
ss -tuln
echo
echo
echo "[ PROCESS HUNT ]"
echo "=========================================="

echo "Top processes by CPU usage:"
ps aux --sort=-%cpu | head -n 6

echo
echo "Top processes by memory usage:"
ps aux --sort=-%mem | head -n 6
echo
echo "[ SUSPICIOUS PROCESS CHECK ]"
echo "=========================================="

SUSPICIOUS=$(ps -eo pid,user,comm,args | grep -E "/tmp/|/dev/shm/" | grep -v grep)

if [ -n "$SUSPICIOUS" ]; then
    echo "WARNING: Process found in a suspicious location!"
    echo
    echo "$SUSPICIOUS"
else
    echo "No suspicious process locations detected."
fi
echo
echo "[ SUSPICIOUS PROCESS CHECK ]"
echo "=========================================="

SUSPICIOUS=$(ps -eo pid,user,comm,args | grep -E "/tmp/|/dev/shm/" | grep -v grep)

if [ -n "$SUSPICIOUS" ]; then
    echo "WARNING: Process found in a suspicious location!"
    echo
    echo "$SUSPICIOUS"
else
    echo "No suspicious process locations detected."
fi
echo
echo "[ AUTHENTICATION HUNT ]"
echo "=========================================="

FAILED=$(journalctl --no-pager -n 200 2>/dev/null | grep -i "failed" | wc -l)

echo "Failed authentication attempts: $FAILED"

if [ "$FAILED" -ge 5 ]; then
    echo "WARNING: Multiple failed authentication attempts detected!"
else
    echo "No authentication threat detected."
fi	
