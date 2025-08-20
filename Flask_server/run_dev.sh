#!/bin/bash
# Development server script to avoid port conflicts
PORT=${1:-5001}
echo "Starting Flask server on port $PORT"
export PORT=$PORT
python app.py
