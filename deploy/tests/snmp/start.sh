#!/bin/sh
set -eu
umask 077
configuration=$(mktemp)
printf '%s\n' 'agentAddress udp:1161' > "$configuration"
case "$1" in
    sentry3|sentry4)
        printf '%s\n' 'rocommunity SYNTH-RO-COMMUNITY-42' >> "$configuration"
        printf 'pass_persist .1.3.6.1.4.1.1718 /usr/bin/python3 /usr/local/bin/serve-walk.py /walks/%s.walk\n' "$1" >> "$configuration"
        ;;
    other) printf '%s\n' 'rocommunity SYNTH-RO-COMMUNITY-42 default .1.3.6.1.2.1.1' >> "$configuration" ;;
    *) exit 2 ;;
esac
exec snmpd -f -Lo -C -c "$configuration"
