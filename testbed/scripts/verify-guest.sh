#!/bin/sh
set -eu
printf '%s %s uid=%s\n' "$(uname -s)" "$(uname -m)" "$(id -u)" > /var/tmp/gorgon-verified.txt
chmod 0644 /var/tmp/gorgon-verified.txt
