"""
Advanced Network Scanner with Continuous Monitoring
Requires: sudo privileges for raw packet access
"""

import nmap
import time
import threading
from scapy.all import *
from database import run_async

class ContinuousScanner:
    """Runs network scans automatically at regular intervals"""
    
    def __init__(self, scanner, socketio, db, interval=300):
        """
        Args:
            scanner: NetworkScanner instance
            socketio: SocketIO instance for real-time updates
            db: MongoDB database connection
            interval: Seconds between scans (default: 300 = 5 minutes)
        """
        self.scanner = scanner
        self.socketio = socketio
        self.db = db
        self.interval = interval
        self.running = False
        self.thread = None
        self.scan_count = 0
    
    def start(self):
        """Start continuous scanning in background"""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._scan_loop, daemon=True)
            self.thread.start()
            print(f"🔄 Continuous scanning started (interval: {self.interval}s)")
    
    def stop(self):
        """Stop continuous scanning"""
        self.running = False
        print("⏸️  Continuous scanning stopped")
    
    def _scan_loop(self):
        """Main scanning loop"""
        while self.running:
            try:
                self.scan_count += 1
                timestamp = time.strftime('%H:%M:%S')
                print(f"\n🔍 Auto-scan #{self.scan_count} triggered at {timestamp}")
                
                # Emit scanning status
                self.socketio.emit('auto_scan_start', {
                    'scan_number': self.scan_count,
                    'timestamp': time.time()
                })
                
                # Perform scan
                devices = self.scanner.scan_subnet()
                
                # Store in database
                if self.db and self.db.is_connected():
                    for device in devices:
                        device_data = {
                            "name": device["name"],
                            "type": device["type"],
                            "status": device["status"],
                            "ip": device["ip"],
                            "mac": device["mac"],
                            "vendor": device["vendor"],
                            "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "risk_score": int(device["risk_score"]),
                        }
                        run_async(self.db.device.upsert(
                            where={"mac": device["mac"]},
                            data={
                                "create": {**device_data, "id": device["id"]},
                                "update": device_data
                            }
                        ))
                
                # Emit results to all connected clients
                self.socketio.emit('auto_scan_complete', {
                    'devices': devices,
                    'scan_number': self.scan_count,
                    'timestamp': time.time()
                })
                
                print(f"✅ Auto-scan #{self.scan_count} complete. Found {len(devices)} devices")
                
            except Exception as e:
                print(f"❌ Auto-scan error: {e}")
                self.socketio.emit('scan_error', {'error': str(e)})
            
            # Wait for next interval
            time.sleep(self.interval)


class ThreatDetector:
    """Real-time threat detection and alerting"""
    
    def __init__(self, socketio, db):
        self.socketio = socketio
        self.db = db
        
        # Known suspicious ports
        self.suspicious_ports = {
            23: 'Telnet (unencrypted)',
            135: 'Windows RPC',
            139: 'NetBIOS',
            445: 'SMB (WannaCry vector)',
            1433: 'MS SQL Server',
            3306: 'MySQL',
            3389: 'RDP',
            5900: 'VNC',
            6379: 'Redis',
            27017: 'MongoDB (public)'
        }
    
    def analyze_device(self, device):
        """
        Analyze device for security threats
        Returns: (risk_score, threats_list)
        """
        threats = []
        risk_score = device.get('risk_score', 0)
        
        # Check for suspicious open ports
        open_ports = device.get('open_ports', [])
        for port in open_ports:
            if port in self.suspicious_ports:
                threat = f"Port {port} open: {self.suspicious_ports[port]}"
                threats.append(threat)
                risk_score += 2
        
        # Check for unknown/rogue devices
        vendor = device.get('vendor', '').lower()
        if vendor == 'unknown' or not vendor:
            threats.append("Unknown vendor - potential rogue device")
            risk_score += 3
        
        # Check device type
        device_type = device.get('type', '').lower()
        if 'iot' in device_type:
            # IoT devices are inherently higher risk
            risk_score += 1
        
        # Check for weak authentication indicators
        hostname = device.get('hostname', '').lower()
        if any(weak in hostname for weak in ['default', 'admin', 'root', '192.168']):
            threats.append("Default/weak hostname detected")
            risk_score += 2
        
        # Alert if threats found
        if threats:
            alert_data = {
                'device_ip': device['ip'],
                'device_mac': device.get('mac', 'unknown'),
                'device_hostname': device.get('hostname', 'unknown'),
                'threats': threats,
                'risk_score': min(risk_score, 10),  # Cap at 10
                'timestamp': time.time()
            }
            
            # Store in database
            if self.db and self.db.is_connected():
                run_async(self.db.threat.create(data={
                    "device_ip": alert_data["device_ip"],
                    "device_mac": alert_data["device_mac"],
                    "device_hostname": alert_data["device_hostname"],
                    "threats": alert_data["threats"],
                    "risk_score": int(alert_data["risk_score"])
                }))
            
            # Emit real-time alert
            self.socketio.emit('threat_detected', alert_data)
            
            # Log to system
            from app import log_event
            log_event(
                f"⚠️  THREAT on {device['ip']}: {', '.join(threats)}",
                level='ERROR' if risk_score > 7 else 'WARN',
                source='ThreatDetector'
            )
        
        return min(risk_score, 10), threats


class AdvancedTrafficSniffer:
    """Enhanced packet sniffer with anomaly detection"""
    
    def __init__(self, callback, socketio, interface=None):
        self.callback = callback
        self.socketio = socketio
        self.running = False
        self.thread = None
        self.interface = interface
        
        # Attack detection
        self.packet_buffer = {}  # {src_ip: [timestamps]}
        self.syn_threshold = 100  # SYN packets per second
        self.port_scan_threshold = 20  # Unique ports per 10 seconds
        
    def start(self):
        """Start packet sniffing"""
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._sniff_packets, daemon=True)
            self.thread.start()
            print(f"🎯 Advanced traffic sniffer started on {self.interface or 'default interface'}")
    
    def stop(self):
        """Stop packet sniffing"""
        self.running = False
        print("⏸️  Traffic sniffer stopped")
    
    def _packet_handler(self, pkt):
        """Process each captured packet"""
        try:
            if IP in pkt:
                packet_info = {
                    'src': pkt[IP].src,
                    'dst': pkt[IP].dst,
                    'proto': 'OTHER',
                    'size': len(pkt),
                    'timestamp': time.time()
                }
                
                # TCP packets
                if TCP in pkt:
                    packet_info['proto'] = 'TCP'
                    packet_info['sport'] = pkt[TCP].sport
                    packet_info['dport'] = pkt[TCP].dport
                    packet_info['flags'] = str(pkt[TCP].flags)
                    
                    # Detect SYN flood
                    if 'S' in str(pkt[TCP].flags) and 'A' not in str(pkt[TCP].flags):
                        self._check_syn_flood(packet_info)
                    
                    # Detect port scan
                    self._check_port_scan(packet_info)
                
                # UDP packets
                elif UDP in pkt:
                    packet_info['proto'] = 'UDP'
                    packet_info['sport'] = pkt[UDP].sport
                    packet_info['dport'] = pkt[UDP].dport
                
                # ICMP packets
                elif ICMP in pkt:
                    packet_info['proto'] = 'ICMP'
                
                # Send to callback
                self.callback(packet_info)
                
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _check_syn_flood(self, packet_info):
        """Detect potential SYN flood attack"""
        src = packet_info['src']
        current_time = time.time()
        
        # Initialize buffer for this source
        if src not in self.packet_buffer:
            self.packet_buffer[src] = []
        
        # Clean old entries (> 1 second ago)
        self.packet_buffer[src] = [
            ts for ts in self.packet_buffer[src]
            if current_time - ts < 1.0
        ]
        
        # Add current packet
        self.packet_buffer[src].append(current_time)
        
        # Check if threshold exceeded
        if len(self.packet_buffer[src]) > self.syn_threshold:
            alert = {
                'type': 'SYN_FLOOD',
                'source_ip': src,
                'rate': len(self.packet_buffer[src]),
                'severity': 'CRITICAL',
                'timestamp': current_time
            }
            
            self.socketio.emit('security_alert', alert)
            
            from app import log_event
            log_event(
                f"🚨 SYN FLOOD ATTACK from {src} ({alert['rate']} pkt/s)",
                level='ERROR',
                source='IDS'
            )
            
            # Clear buffer to avoid spam
            self.packet_buffer[src] = []
    
    def _check_port_scan(self, packet_info):
        """Detect port scanning activity"""
        # Port scan detection would track unique destination ports per source
        # Implementation similar to SYN flood detection
        pass
    
    def _sniff_packets(self):
        """Main sniffing loop"""
        try:
            conf.verb = 0  # Suppress scapy output
            sniff(
                iface=self.interface,
                prn=self._packet_handler,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except PermissionError:
            print("❌ Permission denied. Run with sudo for packet capture.")
        except Exception as e:
            print(f"❌ Sniffer error: {e}")
