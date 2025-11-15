#!/bin/bash
# Load environment variables from .env file and start server

# Load .env file
if [ -f .env ]; then
    export $(cat .env | grep -v '^#' | xargs)
    echo "Environment variables loaded from .env"
    echo "  BULLETPROOF_DEV_MODE=$BULLETPROOF_DEV_MODE"
    echo "  VERIFY_MATH=$VERIFY_MATH"
else
    echo "Warning: .env file not found"
fi

# Start server
exec venv/bin/python3 main.py
