# 🚀 Quick Start: Real-Time Mode

## 30-Second Setup

```bash
# 1. Terminal 1: Start Backend (with sudo)
cd server
sudo ./start_realtime.sh

# 2. Terminal 2: Start Frontend
cd client
npm run dev

# 3. Open browser
http://localhost:3000
```

---

## Current Features (Already Working)

✅ **Real Nmap Scanning**
- ARP discovery
- Port detection
- Vendor identification
- Device classification

✅ **Live Packet Capture** (requires sudo)
- Scapy-powered sniffer
- Real-time packet counting
- Protocol analysis

✅ **Real-Time Communication**
- Socket.IO WebSockets
- Live dashboard updates
- Instant notifications

✅ **MongoDB Storage**
- Device persistence
- Historical logs
- Firewall rules

---

## Enhanced Features Available

### 1. Continuous Auto-Scanning

Add to `server/app.py`:

```python
from advanced_monitoring import ContinuousScanner

# Initialize
continuous_scanner = ContinuousScanner(
    scanner=network_scanner,
    socketio=socketio,
    db=db,
    interval=300  # 5 minutes
)

# Start on first client connection
@socketio.on('connect')
def handle_connect():
    if not continuous_scanner.running:
        continuous_scanner.start()
```

**Result**: Dashboard auto-updates every 5 minutes

---

### 2. Threat Detection

Add to `server/app.py`:

```python
from advanced_monitoring import ThreatDetector

threat_detector = ThreatDetector(socketio, db)

# In scan completion handler:
for device in devices:
    risk_score, threats = threat_detector.analyze_device(device)
    device['risk_score'] = risk_score
    device['threats'] = threats
```

**Result**: Real-time security alerts on suspicious devices

---

### 3. Advanced Traffic Analysis

Replace `TrafficSniffer` with `AdvancedTrafficSniffer`:

```python
from advanced_monitoring import AdvancedTrafficSniffer

sniffer = AdvancedTrafficSniffer(
    callback=traffic_callback,
    socketio=socketio,
    interface=None  # or specific interface like 'en0'
)
```

**Result**: DDoS detection, port scan detection

---

## Sudo Methods

### Method 1: Interactive (Current)
```bash
sudo venv/bin/python app.py
# Enter password each time
```

### Method 2: Startup Script (Recommended)
```bash
sudo ./start_realtime.sh
# Enter password once, script handles everything
```

### Method 3: Passwordless Sudo (Development)
```bash
sudo visudo
# Add: yourusername ALL=(ALL) NOPASSWD: /full/path/to/venv/bin/python
```

### Method 4: System Service (Production)
```bash
sudo cp defense-grid.service /etc/systemd/system/
sudo systemctl enable defense-grid
sudo systemctl start defense-grid
# No password needed, auto-starts on boot
```

---

## Real-Time Dashboard Features

### Already Implemented
- ✅ Live packet counter
- ✅ Real-time device table
- ✅ Scanning status overlay
- ✅ Tool status indicators
- ✅ Socket.IO connection status

### To Add (Frontend)

**1. Live Alerts Feed**

Add to `client/app/page.tsx`:
```tsx
const [alerts, setAlerts] = useState([]);

useEffect(() => {
  socket.on('threat_detected', (data) => {
    setAlerts(prev => [data, ...prev].slice(0, 10));
  });
  
  socket.on('security_alert', (data) => {
    setAlerts(prev => [data, ...prev].slice(0, 10));
  });
}, []);
```

**2. Auto-Scan Indicator**

```tsx
socket.on('auto_scan_start', (data) => {
  setAutoScanActive(true);
  setLastScanTime(data.timestamp);
});

socket.on('auto_scan_complete', (data) => {
  setDevices(data.devices);
  setAutoScanActive(false);
});
```

---

## Monitoring Commands

```bash
# Check backend status
ps aux | grep "python app.py"

# View real-time logs
tail -f /path/to/logs/defense-grid.log

# Check network traffic
sudo tcpdump -i any port 5001

# MongoDB status
mongosh
> use iot_asset_manager
> db.devices.countDocuments()
> db.logs.find().sort({_id:-1}).limit(10)
```

---

## Troubleshooting

### "Permission denied" errors
```bash
# Ensure running with sudo
sudo ./start_realtime.sh

# Or check capabilities
sudo setcap cap_net_raw,cap_net_admin=eip /path/to/venv/bin/python
```

### Port 5001 already in use
```bash
# Kill existing process
sudo lsof -ti :5001 | xargs kill -9

# Or change port in .env
echo "PORT=5002" >> server/.env
```

### MongoDB connection error
```bash
# Start MongoDB
brew services start mongodb-community  # macOS
sudo systemctl start mongod             # Linux

# Check status
mongosh --eval "db.runCommand({ ping: 1 })"
```

### No devices found
```bash
# Check network interface
ifconfig  # or ip addr
# Update in scanner.py if needed

# Test Nmap manually with sudo
sudo nmap -sn -PR 192.168.1.0/24
```

---

## Security Checklist

- [ ] Running backend with sudo for packet capture
- [ ] MongoDB authentication enabled
- [ ] Strong SECRET_KEY in .env
- [ ] Firewall configured (allow only 5001)
- [ ] HTTPS/TLS for production
- [ ] Rate limiting on API endpoints
- [ ] Log rotation configured
- [ ] Backup strategy for MongoDB

---

## Performance Tips

1. **Scan Interval**: Adjust based on network size
   - Small network (<50 devices): 300s (5 min)
   - Medium network (50-200): 600s (10 min)
   - Large network (200+): 1800s (30 min)

2. **Traffic Sniffer**: Use specific interface
   ```python
   sniffer = AdvancedTrafficSniffer(..., interface='en0')
   ```

3. **MongoDB Indexing**:
   ```javascript
   db.devices.createIndex({ "ip": 1 })
   db.devices.createIndex({ "last_seen": -1 })
   db.logs.createIndex({ "timestamp": -1 })
   ```

---

## Next Steps

1. ✅ Review `REALTIME_DEPLOYMENT_GUIDE.md`
2. ✅ Run `sudo ./start_realtime.sh`
3. 🔄 Implement continuous scanning
4. 🛡️ Add threat detection
5. 📊 Enhance dashboard with live alerts
6. 🔒 Configure production security
7. 🚀 Deploy as system service

---

**Need Help?** Check the full guide: `REALTIME_DEPLOYMENT_GUIDE.md`
