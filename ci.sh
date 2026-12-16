#!/bin/sh
# Local-only CI. OpenSSL commands operate exclusively on synthetic test fixtures.
set -eu
cd "$(dirname "$0")"
python3 -m compileall -q cpp tests
python3 -m unittest discover -s tests -v
python3 -m cpp initialize
python3 -m cpp live-evaluate
python3 -m cpp simulate
python3 -m cpp verify-synthetic-receipts
