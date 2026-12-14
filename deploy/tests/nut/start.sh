#!/bin/sh
set -eu
install -d -o nut -g nut -m 0770 /run/nut
upsdrvctl -u nut start
exec upsd -F -u nut
