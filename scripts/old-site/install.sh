#!/bin/bash
# Bad IPs moved to https://projects.silverliningsllc.com/bad-ips/ on 2026-12-07.
# This forwards the old one-line install to the installer at its new home.
echo "Bad IPs has moved to https://projects.silverliningsllc.com/bad-ips/" >&2
echo "Running the installer from its new home: bash <(curl -fsSL https://projects.silverliningsllc.com/bad-ips/install.sh)" >&2
echo "" >&2
exec bash <(curl -fsSL https://projects.silverliningsllc.com/bad-ips/install.sh)
