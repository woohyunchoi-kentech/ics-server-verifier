#!/bin/bash
# Development Mode로 서버 시작

export BULLETPROOF_DEV_MODE=true
export VERIFY_MATH=true

# 서버 시작
cd /home/woohyunchoi/ics-server-verifier
nohup venv/bin/python3 main.py > logs/server.log 2>&1 &

echo "Server started in DEVELOPMENT MODE"
echo "  BULLETPROOF_DEV_MODE=true"
echo "  VERIFY_MATH=true"
echo "Check logs/server.log for details"
