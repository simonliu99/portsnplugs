#!/bin/sh
set -eu
umask 077
configuration=$(mktemp)
printf '%s\n' 'agentAddress udp:1161' > "$configuration"
excluded=
case "$1" in
    sentry3|sentry4)
        printf '%s\n' 'rocommunity SYNTH-RO-COMMUNITY-42' >> "$configuration"
        printf 'pass_persist .1.3.6.1.4.1.1718 /usr/bin/python3 /usr/local/bin/serve-walk.py /walks/%s.walk\n' "$1" >> "$configuration"
        ;;
    other) printf '%s\n' 'rocommunity SYNTH-RO-COMMUNITY-42 default .1.3.6.1.2.1.1' >> "$configuration" ;;
    switch|switch-v3)
        printf '%s\n' 'rocommunity SYNTH-RO-COMMUNITY-42' >> "$configuration"
        for subtree in .1.3.6.1.2.1.2 .1.3.6.1.2.1.17 .1.3.6.1.2.1.31; do
            printf 'pass_persist %s /usr/bin/python3 /usr/local/bin/serve-walk.py /walks/switch.walk %s\n' \
                "$subtree" "$subtree" >> "$configuration"
        done
        excluded=-interfaces,ifTable,ifXTable,ifStackTable,ifStackLastChange,ifTableLastChange,ifNumber
        printf 'Switch agent excludes built-in modules %s\n' "$excluded"
        if [ "$1" = switch-v3 ]; then
            engine=0x800000000473796e74683033
            printf '%s\n' "exactEngineID $engine" \
                'createUser synth-v3-reader SHA "synth-v3-auth-phrase" AES "synth-v3-priv-phrase"' \
                'rouser synth-v3-reader priv' >> "$configuration"
            state=$(mktemp)
            printf 'engineBoots %s\noldEngineID %s\n' "$(($2 - 1))" "$engine" > "$state"
            configuration=$configuration,$state
        fi
        ;;
    *) exit 2 ;;
esac
if [ -n "$excluded" ]; then
    set -- -I "$excluded"
else
    set --
fi
exec snmpd -f -Lo -a -C -c "$configuration" "$@"
