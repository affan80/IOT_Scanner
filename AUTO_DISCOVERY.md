# Auto-Discovery & Auto-Scan Feature

## Overview
Automatically discover new devices via traffic sniffing and Bluetooth scanning, then run detailed Nmap profiling on them.

## How It Works

### 1. **Traffic Sniffer Auto-Discovery**
When the Wireshark (Traffic Sniffer) is active:
- Captures all network packets in real-time
- Extracts source and destination IP addresses
- Tracks discovered IPs to avoid duplicate scans
- **Automatically triggers Nmap scan** for each new IP detected

### 2. **Background Nmap Profiling**
For each new IP discovered:
```python
# scanner.py - New method added
def scan_specific_ip(self, ip_address, mac_address=None):
    # Detailed scan: OS detection, service version detection
    self.nm.scan(hosts=ip_address, arguments='-sV -O -T4 --max-retries 2')
```

### 3. **Real-time Device Updates**
- Discovered devices are immediately stored in MySQL database
- Frontend receives `new_device_discovered` Socket.IO event
- Device appears in "Discovered Signals" table automatically
- Stats counters update in real-time

## Features

### Backend (`app.py`)
- **IP Tracking**: `discovered_ips` set prevents redundant scans
- **Thread-safe**: Uses locks for concurrent packet processing
- **Background Scanning**: Each IP scan runs in its own daemon thread
- **Database Integration**: Auto-upserts discovered devices via Prisma

### Frontend (`page.tsx`)
- **Real-time Listener**: `socket.on('new_device_discovered')`
- **Auto-append**: New devices added to table without refresh
- **Stats Update**: Counters refresh automatically

## Usage

1. **Enable Wireshark Sniffer**:
   - Click on "Wireshark (Sniffer)" in the Tools section
   - Status changes to `RUNNING`
   
2. **Watch Auto-Discovery**:
   - As network traffic flows, new IPs are detected
   - Logs show: `"New IP detected: X.X.X.X. Initiating Nmap scan..."`
   - After scan: `"Device profiled: hostname (IP) - vendor"`

3. **View Results**:
   - Devices appear in "Discovered Signals" table
   - Includes: hostname, vendor, MAC, risk score, device type

## Benefits
✅ **Zero manual intervention** - Just enable the sniffer  
✅ **Comprehensive profiling** - OS detection, service detection  
✅ **Real-time updates** - See devices as they appear on network  
✅ **Smart filtering** - Ignores localhost (127.x) and multicast (224.x)  
✅ **Thread-safe** - Handles concurrent packet processing  

## Example Workflow
```
1. User enables "Wireshark (Sniffer)"
2. Device X.X.X.X sends a packet
3. System detects new IP → Logs: "New IP detected"
4. Nmap runs: nmap -sV -O -T4 X.X.X.X
5. Result: "iPhone-John" (Apple Inc.)
6. Device saved to database
7. Frontend updates → New row in table
8. Stats counter increments: Total Assets++
```

## Technical Notes
- Uses Scapy for packet capture
- Requires `sudo` for raw packet access
- Nmap scans run with reduced retries for speed
- MAC addresses are preserved from traffic or detected by Nmap
