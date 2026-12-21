#!/bin/sh
# Regenerate app/ur/ur_{decode,encode}.{c,h} and app/ur/ur_types.h from cddl/ur.cddl.
#
# zcbor 0.8.1 predates cbor2 6, whose API it imports by name, so it runs on an
# interpreter cbor2==5.4.6 still supports.
set -e
cd "$(dirname "$0")/.."
uvx -p 3.11 --with "cbor2==5.4.6" zcbor@0.8.1 code -c cddl/ur.cddl -d -e \
  -t eth-sign-request eth-signature hd-key crypto-multi-accounts crypto-account \
     output-descriptor ur-part dev-auth psbt tagged-psbt btc-sign-request btc-signature \
  --output-c app/ur/ur.c \
  --output-h app/ur/ur.h \
  --output-h-types app/ur/ur_types.h
