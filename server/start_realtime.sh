#!/bin/bash

echo "🛡️  Defense Grid IoT Scanner - Real-Time Mode"
echo "=============================================="

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo ""
    echo "⚠️  This scanner requires sudo privileges for:"
    echo "   • Raw packet capture (Scapy)"
    echo "   • Network interface access (Nmap)"
    echo "   • MAC address detection (ARP)"
    echo ""
    echo "Please run: sudo ./start_realtime.sh"
    exit 1
fi

echo "✅ Running with elevated privileges"

# Get the actual user (not root)
ACTUAL_USER=${SUDO_USER:-$USER}
echo "👤 User: $ACTUAL_USER"

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Check dependencies
echo "📦 Checking dependencies..."
python -c "import nmap, scapy, flask_socketio, prisma" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "❌ Missing dependencies. Installing..."
    pip install -r requirements.txt
    # Generate prisma client if missing
    prisma generate
fi

# Kill old instances
echo "🧹 Cleaning up old processes..."
pkill -f "python app.py" 2>/dev/null || true
lsof -ti :5001 | xargs kill -9 2>/dev/null || true

# Wait a moment
sleep 1

echo "🔍 Database: MySQL (managed via Prisma)"
# Note: We assume MySQL is running as configured in .env

# Start backend
echo ""
echo "🚀 Starting Defense Grid Backend..."
echo "📡 Socket.IO server will run on http://0.0.0.0:5001"
echo "🔄 Real-time features:"
echo "   • Live network scanning"
echo "   • Packet sniffing"
echo "   • Threat detection"
echo ""
echo "Press Ctrl+C to stop"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Start the application
python app.py
