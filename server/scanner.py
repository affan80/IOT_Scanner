import nmap
import socket
import threading
from scapy.all import sniff, IP, TCP, UDP, wrpcap
import time
import json

class NetworkScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        
    def get_local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # doesn't even have to be reachable
            s.connect(('10.255.255.255', 1))
            IP = s.getsockname()[0]
        except Exception:
            IP = '127.0.0.1'
        finally:
            s.close()
        return IP

    def _parse_results(self):
        devices = []
        for host in self.nm.all_hosts():
            addresses = self.nm[host].get('addresses', {})
            mac = addresses.get('mac', f"UNKNOWN-{host}")
            vendor = self.nm[host].get('vendor', {}).get(mac, "Unknown Vendor")
            hostname = self.nm[host].hostname() or host
            
            # Basic Classification
            dev_type = "Generic Device"
            h_lower = hostname.lower()
            v_lower = vendor.lower()
            
            if any(x in h_lower or x in v_lower for x in ['apple', 'iphone', 'ipad', 'android', 'samsung', 'mobile']):
                dev_type = "Mobile Device"
            elif any(x in h_lower or x in v_lower for x in ['camera', 'ipcam', 'dahua', 'hikvision']):
                dev_type = "IP Camera"
            elif any(x in h_lower or x in v_lower for x in ['router', 'gateway', 'tp-link', 'asus', 'netgear', 'cisco']):
                dev_type = "Network Infrastructure"
            elif any(x in h_lower or x in v_lower for x in ['workstation', 'pc', 'laptop', 'desktop', 'macbook']):
                dev_type = "Workstation"
            elif any(x in h_lower or x in v_lower for x in ['esp', 'arduino', 'raspberry', 'iot', 'smart']):
                dev_type = "IoT Device"

            status = self.nm[host]['status']['state']
            
            devices.append({
                "id": host.replace('.', ''),
                "name": hostname,
                "type": dev_type,
                "status": "Online" if status == 'up' else "Offline",
                "ip": host,
                "mac": mac,
                "vendor": vendor,
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                "risk_score": 5 if dev_type == "IoT Device" else 2,
                "vulnerabilities": []
            })
        return devices

    def scan_subnet(self):
        local_ip = self.get_local_ip()
        subnet = '.'.join(local_ip.split('.')[:3]) + '.0/24'
        
        print(f"Starting Nmap scan on {subnet}...")
        try:
            # First attempt: Fast ping scan + ARP discovery
            self.nm.scan(hosts=subnet, arguments='-sn -PR -PA80,443 -T4')
            devices = self._parse_results()
            print(f"Ping scan yielded {len(devices)} results.")
            
            # If still nothing found except the host, try a quick port scan on the range
            if len(devices) <= 1:
                print("Falling back to quick port scan on 100 common ports (this may take a minute)...")
                # -F: 100 most common ports
                self.nm.scan(hosts=subnet, arguments='-F -T4')
                devices = self._parse_results()
                print(f"Port scan complete. Found {len(devices)} devices.")
            
            return devices
        except Exception as e:
            print(f"Nmap error: {e}")
            return []

    def scan_specific_ip(self, ip_address, mac_address=None):
        """
        Perform detailed Nmap scan with intelligent risk assessment
        Returns device info dict or None
        """
        print(f"Running targeted Nmap scan on {ip_address}...")
        try:
            # Detailed scan: OS detection, service version detection
            self.nm.scan(hosts=ip_address, arguments='-sV -O -T4 --max-retries 2')
            
            if ip_address not in self.nm.all_hosts():
                print(f"Host {ip_address} not responsive to Nmap")
                return None
            
            host_data = self.nm[ip_address]
            addresses = host_data.get('addresses', {})
            detected_mac = addresses.get('mac', mac_address or f"UNKNOWN-{ip_address}")
            
            # Multi-source vendor detection
            vendor = self.nm[ip_address].get('vendor', {}).get(detected_mac, None)
            
            # If vendor not found via MAC, try OS detection
            if not vendor or vendor == "":
                os_matches = host_data.get('osmatch', [])
                if os_matches and len(os_matches) > 0:
                    best_match = os_matches[0]
                    os_name = best_match.get('name', '')
                    
                    # Extract vendor from OS name
                    if 'Apple' in os_name or 'iOS' in os_name or 'macOS' in os_name or 'Mac OS' in os_name:
                        vendor = "Apple Inc."
                    elif 'Windows' in os_name or 'Microsoft' in os_name:
                        vendor = "Microsoft Corporation"
                    elif 'Linux' in os_name:
                        if 'Debian' in os_name:
                            vendor = "Debian Linux"
                        elif 'Ubuntu' in os_name:
                            vendor = "Ubuntu Linux"
                        elif 'CentOS' in os_name or 'Red Hat' in os_name:
                            vendor = "Red Hat Linux"
                        else:
                            vendor = "Linux System"
                    elif 'Android' in os_name:
                        vendor = "Android Device"
                    elif 'Cisco' in os_name:
                        vendor = "Cisco Systems"
                    elif 'HP' in os_name or 'Hewlett' in os_name:
                        vendor = "HP Inc."
                    else:
                        vendor = os_name.split()[0] if os_name else None
            
            hostname = host_data.hostname() or ip_address
            h_lower = hostname.lower()
            
            # If still no vendor, infer from hostname patterns
            if not vendor or vendor == "":
                if 'apple' in h_lower or 'iphone' in h_lower or 'ipad' in h_lower or 'macbook' in h_lower:
                    vendor = "Apple Inc."
                elif 'android' in h_lower or 'samsung' in h_lower:
                    vendor = "Samsung Electronics"
                elif 'xiaomi' in h_lower or 'redmi' in h_lower:
                    vendor = "Xiaomi Corporation"
                elif 'huawei' in h_lower:
                    vendor = "Huawei Technologies"
                elif 'tp-link' in h_lower or 'tplink' in h_lower:
                    vendor = "TP-Link Technologies"
                elif 'netgear' in h_lower:
                    vendor = "NETGEAR Inc."
                elif 'asus' in h_lower:
                    vendor = "ASUSTek Computer"
                elif 'cisco' in h_lower:
                    vendor = "Cisco Systems"
                elif 'raspberry' in h_lower or 'raspberrypi' in h_lower:
                    vendor = "Raspberry Pi Foundation"
                elif 'arduino' in h_lower:
                    vendor = "Arduino"
                elif 'esp' in h_lower or 'esp8266' in h_lower or 'esp32' in h_lower:
                    vendor = "Espressif Systems"
                elif 'camera' in h_lower or 'ipcam' in h_lower:
                    vendor = "Security Camera"
                elif 'printer' in h_lower or 'print' in h_lower:
                    vendor = "Printer Device"
                elif 'linux' in h_lower:
                    vendor = "Linux System"
                elif 'windows' in h_lower or 'win' in h_lower:
                    vendor = "Microsoft Windows"
                else:
                    # Last resort: Generic based on IP pattern or just "Network Device"
                    vendor = f"Device-{ip_address.split('.')[-1]}"
            
            v_lower = vendor.lower()
            
            # Enhanced device type classification
            dev_type = "Generic Device"
            
            if any(x in h_lower or x in v_lower for x in ['apple', 'iphone', 'ipad', 'android', 'samsung', 'mobile', 'phone', 'xiaomi', 'huawei']):
                dev_type = "Mobile Device"
            elif any(x in h_lower or x in v_lower for x in ['camera', 'ipcam', 'dahua', 'hikvision', 'webcam', 'security']):
                dev_type = "IP Camera"
            elif any(x in h_lower or x in v_lower for x in ['router', 'gateway', 'tp-link', 'asus', 'netgear', 'cisco', 'modem', 'access point', 'ap']):
                dev_type = "Network Infrastructure"
            elif any(x in h_lower or x in v_lower for x in ['workstation', 'pc', 'laptop', 'desktop', 'macbook', 'windows', 'linux', 'ubuntu', 'debian']):
                dev_type = "Workstation"
            elif any(x in h_lower or x in v_lower for x in ['esp', 'arduino', 'raspberry', 'iot', 'smart', 'sensor']):
                dev_type = "IoT Device"
            elif any(x in h_lower or x in v_lower for x in ['printer', 'print', 'canon', 'epson', 'hp laserjet']):
                dev_type = "Printer"
            elif any(x in h_lower or x in v_lower for x in ['nas', 'storage', 'synology', 'qnap']):
                dev_type = "Network Storage"
            elif any(x in h_lower or x in v_lower for x in ['tv', 'smart tv', 'roku', 'chromecast', 'firestick']):
                dev_type = "Smart TV / Streaming Device"

            status = host_data['status']['state']
            
            # === INTELLIGENT RISK ASSESSMENT ===
            risk_score = 0
            vulnerabilities = []
            
            # High-risk ports and services
            CRITICAL_PORTS = {
                21: ("FTP - Unencrypted file transfer", 3),
                23: ("Telnet - Unencrypted remote access", 4),
                445: ("SMB - WannaCry/EternalBlue vector", 3),
                3389: ("RDP - Remote Desktop exposed", 3),
                5900: ("VNC - Remote control exposed", 3),
                27017: ("MongoDB - Database publicly accessible", 4),
                3306: ("MySQL - Database publicly accessible", 3),
                5432: ("PostgreSQL - Database publicly accessible", 3),
                6379: ("Redis - Cache server exposed", 3),
                9200: ("Elasticsearch - Search engine exposed", 3),
            }
            
            MODERATE_PORTS = {
                22: ("SSH - Secure but brute-force target", 1),
                80: ("HTTP - Unencrypted web traffic", 2),
                8080: ("HTTP Alt - Unencrypted web", 2),
                135: ("MS-RPC - Windows RPC", 2),
                139: ("NetBIOS - Legacy Windows sharing", 2),
                1433: ("MS SQL Server - Database", 2),
                8000: ("HTTP Alt - Dev server?", 1),
                8888: ("HTTP Alt - Control panel?", 1),
            }
            
            # Analyze open ports
            if 'tcp' in host_data:
                for port, port_data in host_data['tcp'].items():
                    port_state = port_data.get('state', '')
                    service = port_data.get('name', 'unknown')
                    product = port_data.get('product', '')
                    version = port_data.get('version', '')
                    
                    if port_state == 'open':
                        # Check critical ports
                        if port in CRITICAL_PORTS:
                            desc, score = CRITICAL_PORTS[port]
                            risk_score += score
                            vulnerabilities.append(f"Port {port} ({service}): {desc}")
                        
                        # Check moderate risk ports
                        elif port in MODERATE_PORTS:
                            desc, score = MODERATE_PORTS[port]
                            risk_score += score
                            vulnerabilities.append(f"Port {port} ({service}): {desc}")
                        
                        # Check for outdated/vulnerable services
                        service_full = f"{product} {version}".strip().lower()
                        
                        # Detect old SSL/TLS
                        if 'ssl' in service_full or 'tls' in service_full:
                            if any(old in service_full for old in ['sslv2', 'sslv3', 'tls1.0', 'tls1.1']):
                                risk_score += 2
                                vulnerabilities.append(f"Port {port}: Outdated SSL/TLS version detected")
                        
                        # Detect known vulnerable services
                        if 'apache' in service_full and any(v in version for v in ['2.2', '2.0', '1.']):
                            risk_score += 2
                            vulnerabilities.append(f"Port {port}: Outdated Apache version ({version})")
                        
                        if 'openssh' in service_full:
                            try:
                                major = int(version.split('.')[0]) if version else 0
                                if major < 7:
                                    risk_score += 2
                                    vulnerabilities.append(f"Port {port}: Outdated OpenSSH ({version})")
                            except:
                                pass
            
            # Device type risk multipliers
            if dev_type == "IoT Device":
                risk_score += 2
                vulnerabilities.append("IoT Device - Typically has weak default security")
            elif dev_type == "IP Camera":
                risk_score += 3
                vulnerabilities.append("IP Camera - High risk: often has default credentials")
            elif dev_type == "Network Infrastructure":
                if risk_score > 0:
                    risk_score += 1
                    vulnerabilities.append("Network Infrastructure - Critical asset exposure")
            
            # Unknown vendor = suspicious
            if vendor == "Unknown Vendor" or "unknown" in vendor.lower():
                risk_score += 1
                vulnerabilities.append("Unknown vendor - Unable to verify manufacturer")
            
            # Cap risk score at 10
            risk_score = min(risk_score, 10)
            
            device_info = {
                "id": ip_address.replace('.', ''),
                "name": hostname,
                "type": dev_type,
                "status": "Online" if status == 'up' else "Offline",
                "ip": ip_address,
                "mac": detected_mac,
                "vendor": vendor,
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                "risk_score": risk_score,
                "vulnerabilities": vulnerabilities
            }
            
            risk_level = "LOW" if risk_score < 4 else "MODERATE" if risk_score < 7 else "HIGH"
            print(f"✓ Nmap scan complete for {ip_address}: {hostname} ({vendor}) - Risk: {risk_level} ({risk_score}/10)")
            if vulnerabilities:
                print(f"  └─ Identified {len(vulnerabilities)} security concern(s)")
            
            return device_info
            
        except Exception as e:
            print(f"Nmap scan error for {ip_address}: {e}")
            return None
class TrafficSniffer:
    def __init__(self, callback):
        self.callback = callback
        self.running = False
        self.thread = None
        self.packet_buffer = []  # Stores raw scapy packets
        self.buffer_lock = threading.Lock()
        self.max_buffer = 1000  # Keep last 1000 packets for export

    def packet_handler(self, packet):
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "OTHER"
            length = len(packet)
            
            # Simple aggregation
            self.callback({
                'src': src,
                'dst': dst,
                'proto': proto,
                'len': length,
                'timestamp': time.time()
            })

            # Store for PCAP export
            with self.buffer_lock:
                self.packet_buffer.append(packet)
                if len(self.packet_buffer) > self.max_buffer:
                    self.packet_buffer.pop(0)

    def start(self):
        if self.running: return
        self.running = True
        self.thread = threading.Thread(target=self._sniff_loop)
        self.thread.daemon = True
        self.thread.start()

    def _sniff_loop(self):
        # On macOS, sniff() often needs an explicit interface or it fails
        # 'en0' is the common WiFi interface for Macs
        try:
            from scapy.all import get_if_list
            interfaces = get_if_list()
            if_to_use = 'en0' if 'en0' in interfaces else None
            
            print(f"Starting sniffer on interface: {if_to_use if if_to_use else 'DEFAULT'}")
            sniff(iface=if_to_use, prn=self.packet_handler, store=0, stop_filter=lambda x: not self.running)
        except Exception as e:
            error_msg = str(e)
            if "Permission denied" in error_msg or "Operation not permitted" in error_msg:
                print("CRITICAL: Sniffer failed. Try running with 'sudo'.")
            else:
                print(f"Sniffer error: {error_msg}")
            self.running = False

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join()

    def get_pcap_data(self):
        """
        Generates PCAP data from the current buffer
        """
        import io
        try:
            with self.buffer_lock:
                if not self.packet_buffer:
                    return None
                temp_path = "/tmp/export.pcap"
                wrpcap(temp_path, self.packet_buffer)
                with open(temp_path, 'rb') as f:
                    data = f.read()
                return data
        except Exception as e:
            print(f"PCAP Export Error: {e}")
            return None

class WirelessScanner:
    def __init__(self):
        self.cmd = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport -s"

    def scan(self):
        try:
            import subprocess
            import re
            
            result = subprocess.run(self.cmd.split(), capture_output=True, text=True)
            if result.returncode != 0:
                print(f"Wireless scan failed with code {result.returncode}")
                return []
            
            lines = result.stdout.split('\n')
            if not lines: return []
            
            networks = []
            # Line format usually: SSID BSSID RSSI CHANNEL HT CC SECURITY (excl)
            for line in lines[1:]:
                if not line.strip(): continue
                
                # Find BSSID using regex
                bssid_match = re.search(r'([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', line)
                if bssid_match:
                    bssid = bssid_match.group(0)
                    ssid = line[:bssid_match.start()].strip() or "Hidden Network"
                    
                    # Extract RSSI and Channel from the tail
                    tail = line[bssid_match.end():].strip().split()
                    rssi = tail[0] if len(tail) > 0 else "0"
                    channel = tail[1] if len(tail) > 1 else "0"
                    
                    networks.append({
                        "id": bssid.replace(':', ''),
                        "name": ssid,
                        "ssid": ssid,
                        "status": "Active",
                        "type": "Access Point",
                        "ip": "N/A",
                        "mac": bssid,
                        "vendor": "Wireless Signal",
                        "rssi": rssi,
                        "channel": channel,
                        "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "risk_score": 1,
                        "vulnerabilities": []
                    })
            
            return networks
        except Exception as e:
            print(f"Wireless Discovery Error: {e}")
            return []

class BluetoothScanner:
    def __init__(self):
        self.cmd = "system_profiler SPBluetoothDataType -json"

    def scan(self):
        try:
            import subprocess
            import json
            
            result = subprocess.run(self.cmd.split(), capture_output=True, text=True)
            if result.returncode != 0:
                return []
            
            data = json.loads(result.stdout)
            devices = []
            
            # Navigate nested structure
            bt_info = data.get('SPBluetoothDataType', [])
            if not bt_info: return []
            
            # Mac system_profiler returns an array of controllers, usually one
            for controller in bt_info:
                connected_devices = controller.get('device_title', [])
                if not connected_devices: continue
                
                for dev_wrapper in connected_devices:
                    name = list(dev_wrapper.keys())[0]
                    info = dev_wrapper[name]
                    address = info.get('device_address', 'UNKNOWN')
                    
                    devices.append({
                        "id": address.replace(':', ''),
                        "name": name,
                        "type": "Bluetooth Device",
                        "status": "Online",
                        "ip": "Bluetooth",
                        "mac": address,
                        "vendor": info.get('device_minorType', 'Generic BT'),
                        "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "risk_score": 1,
                        "vulnerabilities": []
                    })
            
            return devices
        except Exception as e:
            print(f"Bluetooth Scan Error: {e}")
            return []
