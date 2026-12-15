#!/bin/sh
set -eu
umask 077
configuration=$(mktemp)
printf '%s\n' 'agentAddress udp:1161' 'rocommunity SYNTH-RO-COMMUNITY-42' > "$configuration"
case "$1" in
    sentry3|sentry4)
        printf 'pass_persist .1.3.6.1.4.1.1718 /usr/bin/python3 /usr/local/bin/serve-walk.py /walks/%s.walk\n' "$1" >> "$configuration"
        ;;
    other) ;;
    *) exit 2 ;;
esac
exec snmpd -f -Lo -C -c "$configuration"
