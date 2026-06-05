#!/bin/bash
set -e

cd "$(dirname "$0")"

echo "[1/3] autoreconf..."
autoreconf -fi

echo "[2/3] configure..."
./configure

echo "[3/3] make..."
make -j$(nproc)

echo "[+] building receiver..."
gcc -O2 -Wall -o receiver receiver.c

echo "Done:"
echo "  $(pwd)/src/tcpreplay"
echo "  $(pwd)/receiver"
