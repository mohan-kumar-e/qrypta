#!/usr/bin/env bash
cd "$(dirname "$0")"
python3 -m qrypta relay --port 5000 & sleep 2
python3 -m qrypta client --data alice_data --port 8101 &
python3 -m qrypta client --data bob_data --port 8102 &
echo "open http://127.0.0.1:8101 and http://127.0.0.1:8102  (Ctrl+C to stop)"; wait
