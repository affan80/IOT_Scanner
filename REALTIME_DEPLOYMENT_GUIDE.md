# 🚀 Real-Time IoT Security Scanner - Deployment Guide

## Overview
This guide explains how to deploy the Defense Grid IoT Scanner with **real-time monitoring** capabilities using elevated privileges.

---

## Architecture: Real-Time Data Flow

```
┌─────────────────────────────────────────────────────────────┐
│                     FRONTEND (React)                         │
│  - Socket.IO Client (live updates)                          │
│  - Real-time Dashboard, Logs, Firewall                      │
└──────────────────┬──────────────────────────────────────────┘
                   │ WebSocket Connection
                   ▼
┌─────────────────────────────────────────────────────────────┐
│              BACKEND (Flask + SocketIO)                      │
│  - PORT: 5001                                                │
│  - REQUIRES: sudo (for raw packet access)                   │
└──────────────────┬──────────────────────────────────────────┘
                   │
        ┌──────────┼──────────┐
        ▼          ▼          ▼
    ┌─────┐   ┌──────┐   ┌──────┐
    │Nmap │   │Scapy │   │Mongo │
    │Scan │   │Sniff │   │  DB  │
    └─────┘   └──────┘   └──────┘
```

---

## 🔐 Part 1: Running Backend with Sudo

### Option 1: Direct Sudo Execution (Development)
```bash
cd server
sudo venv/bin/python app.py
```

**Pros**: Simple, works immediately  
**Cons**: Must enter password each time, not suitable for automation

---

### Option 2: Passwordless Sudo (Recommended for Development)

1. **Edit sudoers file:**
   ```bash
   sudo visudo
   ```

2. **Add this line (replace `yourusername`):**
   ```
   yourusername ALL=(ALL) NOPASSWD: /path/to/IOT_Scanner/server/venv/bin/python
   ```

3. **Now run without password:**
   ```bash
   sudo venv/bin/python app.py
   ```

---

### Option 3: System Service (Production)

Create a systemd service that runs with sudo automatically.

**1. Create service file:**
```bash
sudo nano /etc/systemd/system/defense-grid.service
```

**2. Add configuration:**
```ini
[Unit]
Description=Defense Grid IoT Scanner Backend
After=network.target mongodb.service

[Service]
Type=simple
User=root
WorkingDirectory=/path/to/IOT_Scanner/server
Environment="PATH=/path/to/IOT_Scanner/server/venv/bin"
ExecStart=/path/to/IOT_Scanner/server/venv/bin/python app.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

**3. Enable and start:**
```bash
sudo systemctl daemon-reload
sudo systemctl enable defense-grid
sudo systemctl start defense-grid
sudo systemctl status defense-grid
```

**4. View logs:**
```bash
sudo journalctl -u defense-grid -f
```

---

## 📡 Part 2: Real-Time Monitoring Features

### A. Continuous Network Scanning

**Add to `server/scanner.py`:**

```python
import threading
import time

class ContinuousScanner:
    def __init__(self, scanner, socketio, interval=300):
        """
        scanner: NetworkScanner instance
        socketio: SocketIO instance
        interval: seconds between scans (default 5 minutes)
        """
        self.scanner = scanner
        self.socketio = socketio
        self.interval = interval
        self.running = False
        self.thread = None
    
    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._scan_loop, daemon=True)
            self.thread.start()
            print("🔄 Continuous scanning started")
    
    def stop(self):
        self.running = False
        print("⏸️  Continuous scanning stopped")
    
    def _scan_loop(self):
        while self.running:
            try:
                print(f"🔍 Auto-scan triggered at {time.strftime('%H:%M:%S')}")
                devices = self.scanner.scan_subnet()
                
                # Emit to all connected clients
                self.socketio.emit('auto_scan_complete', {
                    'devices': devices,
                    'timestamp': time.time()
                })
                
                print(f"✅ Auto-scan complete. Found {len(devices)} devices")
            except Exception as e:
                print(f"❌ Auto-scan error: {e}")
            
            # Wait for next interval
            time.sleep(self.interval)
```

**Update `server/app.py`:**
```python
from scanner import NetworkScanner, TrafficSniffer, ContinuousScanner

# Initialize
network_scanner = NetworkScanner()
continuous_scanner = ContinuousScanner(network_scanner, socketio, interval=300)  # 5 min

# Start on server launch
@socketio.on('connect')
def handle_connect():
    emit('status', {'msg': 'Connected to Defense Grid Backend'})
    log_event("User connection established", level='INFO', source='Auth')
    
    # Start continuous monitoring for first client
    if not continuous_scanner.running:
        continuous_scanner.start()
```

---

### B. Real-Time Threat Detection

**Add threat detector to `server/scanner.py`:**

```python
class ThreatDetector:
    def __init__(self, socketio, db):
        self.socketio = socketio
        self.db = db
        self.suspicious_ports = [23, 135, 139, 445, 1433, 3389, 5900]
        
    def analyze_device(self, device):
        """Analyze a device for security threats"""
        threats = []
        risk_score = device.get('risk_score', 0)
        
        # Check for suspicious open ports
        open_ports = device.get('open_ports', [])
        for port in self.suspicious_ports:
            if port in open_ports:
                threats.append(f"Suspicious port {port} open")
                risk_score += 2
        
        # Check for unknown devices
        if device.get('vendor', '').lower() == 'unknown':
            threats.append("Unknown vendor - potential rogue device")
            risk_score += 3
        
        # Check for weak protocols
        if 'telnet' in str(open_ports):
            threats.append("CRITICAL: Telnet detected (unencrypted)")
            risk_score += 5
        
        if threats:
            # Store threat in database
            if self.db:
                self.db.threats.insert_one({
                    'device_ip': device['ip'],
                    'threats': threats,
                    'risk_score': risk_score,
                    'timestamp': time.time()
                })
            
            # Emit real-time alert
            self.socketio.emit('threat_detected', {
                'device': device,
                'threats': threats,
                'risk_score': risk_score
            })
            
            log_event(
                f"THREAT DETECTED on {device['ip']}: {', '.join(threats)}",
                level='ERROR',
                source='ThreatDetector'
            )
        
        return risk_score, threats
```

---

### C. Live Traffic Analysis

**Enhanced sniffer in `server/scanner.py`:**

```python
class AdvancedTrafficSniffer:
    def __init__(self, callback, interface=None):
        self.callback = callback
        self.running = False
        self.thread = None
        self.interface = interface
        self.packet_buffer = []
        self.alert_threshold = 1000  # packets/sec
        
    def _packet_handler(self, pkt):
        try:
            if IP in pkt:
                packet_info = {
                    'src': pkt[IP].src,
                    'dst': pkt[IP].dst,
                    'proto': pkt[IP].proto,
                    'size': len(pkt),
                    'timestamp': time.time()
                }
                
                # Check for TCP
                if TCP in pkt:
                    packet_info['sport'] = pkt[TCP].sport
                    packet_info['dport'] = pkt[TCP].dport
                    packet_info['flags'] = pkt[TCP].flags
                    
                    # Detect SYN flood attack
                    if pkt[TCP].flags == 'S':  # SYN flag
                        self._check_syn_flood(packet_info)
                
                # Check for UDP
                elif UDP in pkt:
                    packet_info['sport'] = pkt[UDP].sport
                    packet_info['dport'] = pkt[UDP].dport
                
                self.callback(packet_info)
                
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _check_syn_flood(self, packet_info):
        """Detect potential SYN flood attack"""
        # Simple rate-based detection
        current_time = time.time()
        self.packet_buffer = [p for p in self.packet_buffer if current_time - p['timestamp'] < 1]
        self.packet_buffer.append(packet_info)
        
        if len(self.packet_buffer) > self.alert_threshold:
            # Potential DDoS attack
            socketio.emit('security_alert', {
                'type': 'SYN_FLOOD',
                'source': packet_info['src'],
                'rate': len(self.packet_buffer),
                'severity': 'CRITICAL'
            })
    
    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(
                target=self._sniff_packets,
                daemon=True
            )
            self.thread.start()
    
    def _sniff_packets(self):
        try:
            sniff(
                iface=self.interface,
                prn=self._packet_handler,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            print(f"Sniffer error: {e}")
    
    def stop(self):
        self.running = False
```

---

## 🛡️ Part 3: Security Best Practices

### 1. Environment Variables

Create `server/.env.production`:
```bash
MONGO_URI=mongodb://localhost:27017/iot_asset_manager
SECRET_KEY=your-super-secret-key-change-this
PORT=5001
SCAN_INTERVAL=300
ENABLE_AUTO_SCAN=true
LOG_LEVEL=INFO
```

### 2. Firewall Configuration

Allow only necessary ports:
```bash
# Backend API
sudo ufw allow 5001/tcp

# MongoDB (local only)
sudo ufw allow from 127.0.0.1 to any port 27017

# Frontend dev server (if remote)
sudo ufw allow 3000/tcp
```

### 3. MongoDB Security

```bash
# Enable authentication
sudo mongo
> use admin
> db.createUser({
    user: "iot_admin",
    pwd: "strong_password_here",
    roles: [{role: "readWrite", db: "iot_asset_manager"}]
})

# Update .env
MONGO_URI=mongodb://iot_admin:strong_password_here@localhost:27017/iot_asset_manager
```

---

## 🚀 Part 4: Production Startup Script

Create `server/start_production.sh`:

```bash
#!/bin/bash

echo "🛡️  Starting Defense Grid IoT Scanner..."

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "⚠️  This script requires sudo privileges for network scanning"
    echo "Please run: sudo ./start_production.sh"
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Load environment
export $(cat .env.production | xargs)

# Start MongoDB if not running
if ! pgrep -x "mongod" > /dev/null; then
    echo "🚀 Starting MongoDB..."
    sudo systemctl start mongod
fi

# Kill old instances
pkill -f "python app.py" || true

# Start backend
echo "🚀 Starting Backend on port $PORT..."
python app.py &

# Wait and check
sleep 3
if pgrep -f "python app.py" > /dev/null; then
    echo "✅ Backend started successfully"
    echo "📡 Socket.IO server running on http://0.0.0.0:$PORT"
else
    echo "❌ Backend failed to start"
    exit 1
fi

# Keep script alive
tail -f /dev/null
```

Make it executable:
```bash
chmod +x server/start_production.sh
```

---

## 📊 Part 5: Monitoring Dashboard Enhancements

### Real-Time Alerts Component

Add to frontend `client/components/AlertFeed.tsx`:

```tsx
"use client";
import React, { useEffect, useState } from 'react';
import { io } from 'socket.io-client';
import { AlertTriangle, Shield, Wifi } from 'lucide-react';

const API_BASE = 'http://localhost:5001';
const socket = io(API_BASE);

interface Alert {
    type: string;
    message: string;
    severity: 'INFO' | 'WARNING' | 'CRITICAL';
    timestamp: number;
}

export default function AlertFeed() {
    const [alerts, setAlerts] = useState<Alert[]>([]);

    useEffect(() => {
        socket.on('threat_detected', (data) => {
            setAlerts(prev => [{
                type: 'THREAT',
                message: `Device ${data.device.ip}: ${data.threats.join(', ')}`,
                severity: 'CRITICAL',
                timestamp: Date.now()
            }, ...prev].slice(0, 10));
        });

        socket.on('security_alert', (data) => {
            setAlerts(prev => [{
                type: data.type,
                message: `${data.type} from ${data.source}`,
                severity: data.severity,
                timestamp: Date.now()
            }, ...prev].slice(0, 10));
        });

        return () => {
            socket.off('threat_detected');
            socket.off('security_alert');
        };
    }, []);

    return (
        <div className="glass-morphism p-4 rounded-xl border border-white/5">
            <h3 className="font-orbitron text-lg mb-4 flex items-center gap-2">
                <Shield className="w-5 h-5 text-[#00f0ff]" />
                Live Security Alerts
            </h3>
            <div className="space-y-2 max-h-64 overflow-y-auto">
                {alerts.map((alert, i) => (
                    <div key={i} className={`p-3 rounded border ${
                        alert.severity === 'CRITICAL' ? 'bg-red-500/10 border-red-500/30' :
                        alert.severity === 'WARNING' ? 'bg-yellow-500/10 border-yellow-500/30' :
                        'bg-blue-500/10 border-blue-500/30'
                    }`}>
                        <div className="flex items-center gap-2">
                            <AlertTriangle className="w-4 h-4" />
                            <span className="text-xs font-mono">{alert.message}</span>
                        </div>
                    </div>
                ))}
            </div>
        </div>
    );
}
```

---

## 🎯 Summary: Making It Fully Real-Time

### ✅ Already Implemented
- ✅ Real Nmap scanning
- ✅ Live packet sniffing (Scapy)
- ✅ Socket.IO real-time communication
- ✅ MongoDB persistence
- ✅ Real-time logs

### 🔄 Enhancements Needed

1. **Continuous Monitoring**
   - Add `ContinuousScanner` class (auto-scan every 5 min)
   - Run backend as system service

2. **Advanced Threat Detection**
   - Port scanning detection
   - Anomaly detection
   - Known vulnerability matching

3. **Production Deployment**
   - Use systemd service
   - Passwordless sudo configuration
   - Environment-based configuration

4. **Security Hardening**
   - MongoDB authentication
   - API rate limiting
   - HTTPS/TLS encryption

---

## 🚦 Quick Start: Real-Time Mode

```bash
# 1. Set up passwordless sudo (one-time)
sudo visudo
# Add: yourusername ALL=(ALL) NOPASSWD: /path/to/venv/bin/python

# 2. Start MongoDB
sudo systemctl start mongod

# 3. Start backend with sudo
cd server
sudo venv/bin/python app.py

# 4. Start frontend (separate terminal)
cd client
npm run dev
```

Now your dashboard will show:
- 🔄 Auto-scans every 5 minutes
- 📡 Live packet traffic
- 🛡️ Real-time threat alerts
- 📊 Live statistics updates

---

## 📚 Additional Tools Integration

### Nmap Advanced Scanning
```python
# OS Detection
'-O'  # Requires sudo

# Service version detection
'-sV'

# Script scanning (vulnerabilities)
'--script vuln'
```

### Integration Ideas
- **Wireshark**: Export PCAP files for analysis
- **Suricata**: IDS/IPS integration
- **Zeek**: Network protocol analyzer
- **OSSEC**: Host intrusion detection
