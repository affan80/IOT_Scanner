#!/usr/bin/env python3
"""
Advanced IoT Scanner with Terminal Access
World-class network reconnaissance tool
"""

import os
import sys
import json
import socket
import subprocess
import threading
import time
import re
import platform
from datetime import datetime
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
import netifaces
import ipaddress
import psutil
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

app = Flask(__name__)
CORS(app)

class TerminalCommander:
    """Execute terminal commands with security"""
    
    def __init__(self):
        self.allowed_commands = {
            'nmap': ['nmap', '-sS', '-sV', '-O', '-A', '-p-', '--script=default,vuln'],
            'arp': ['arp', '-a'],
            'netstat': ['netstat', '-tuln'],
            'ifconfig': ['ifconfig'],
            'ip': ['ip', 'addr', 'show'],
            'iwconfig': ['iwconfig'],
            'route': ['route', '-n'],
            'ping': ['ping', '-c', '1'],
            'traceroute': ['traceroute', '-n'],
            'dig': ['dig', '+short'],
            'whois': ['whois'],
            'mac': ['ip', 'link', 'show']
        }
    
    def execute_command(self, command, args=None):
        """Execute terminal commands safely"""
        try:
            if command not in self.allowed_commands:
                return {"error": "Command not allowed"}
            
            cmd = self.allowed_commands[command].copy()
            if args:
                cmd.extend(args)
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": True,
                "output": result.stdout,
                "error": result.stderr,
                "return_code": result.returncode
            }
        except subprocess.TimeoutExpired:
            return {"error": "Command timed out"}
        except Exception as e:
            return {"error": str(e)}

class NetworkRecon:
    """Advanced network reconnaissance"""
    
    def __init__(self):
        self.commander = TerminalCommander()
        self.executor = ThreadPoolExecutor(max_workers=50)
    
    def get_network_info(self):
        """Get comprehensive network information"""
        interfaces = {}
        for interface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(interface)
            interfaces[interface] = {
                'ipv4': addrs.get(netifaces.AF_INET, []),
                'ipv6': addrs.get(netifaces.AF_INET6, []),
                'mac': addrs.get(netifaces.AF_LINK, [{}])[0].get('addr', 'N/A')
            }
        return interfaces
    
    def get_gateway_info(self):
        """Get gateway and routing information"""
        gateways = netifaces.gateways()
        return {
            'default_gateway': gateways.get('default', {}).get(netifaces.AF_INET),
            'all_gateways': gateways
        }
    
    def scan_with_nmap(self, target, scan_type='fast'):
        """Advanced nmap scanning"""
        scan_types = {
            'fast': ['-sS', '-F'],
            'full': ['-sS', '-sV', '-O', '-A', '-p-', '--script=default,vuln'],
            'stealth': ['-sS', '-T2', '-f'],
            'intense': ['-sS', '-sV', '-O', '-A', '--script=vuln,exploit']
        }
        
        cmd = ['nmap'] + scan_types.get(scan_type, scan_types['fast']) + [target]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            return self.parse_nmap_output(result.stdout)
        except Exception as e:
            return {"error": str(e)}
    
    def parse_nmap_output(self, output):
        """Parse nmap output into structured data"""
        devices = []
        lines = output.split('\n')
        
        current_device = None
        for line in lines:
            line = line.strip()
            
            if line.startswith('Nmap scan report for'):
                if current_device:
                    devices.append(current_device)
                ip = line.split()[-1].strip('()')
                current_device = {
                    'ip': ip,
                    'hostname': '',
                    'ports': [],
                    'os': 'Unknown',
                    'mac': 'N/A',
                    'vendor': 'N/A'
                }
            
            elif line.startswith('MAC Address:'):
                parts = line.split(':', 1)[1].strip().split(' ', 1)
                if len(parts) >= 2:
                    current_device['mac'] = parts[0]
                    current_device['vendor'] = parts[1]
            
            elif line.startswith('Device type:'):
                current_device['os'] = line.split(':', 1)[1].strip()
            
            elif '/tcp' in line and 'open' in line:
                parts = line.split()
                if len(parts) >= 3:
                    port = parts[0].split('/')[0]
                    service = parts[2]
                    version = ' '.join(parts[3:]) if len(parts) > 3 else ''
                    current_device['ports'].append({
                        'port': port,
                        'service': service,
                        'version': version
                    })
        
        if current_device:
            devices.append(current_device)
        
        return devices
    
    def arp_scan(self, network):
        """ARP scan for MAC addresses"""
        try:
            cmd = ['arp-scan', '-l'] if platform.system() != 'Windows' else ['arp', '-a']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            devices = []
            for line in result.stdout.split('\n'):
                if re.match(r'^\d+\.\d+\.\d+\.\d+', line):
                    parts = line.split()
                    if len(parts) >= 2:
                        devices.append({
                            'ip': parts[0],
                            'mac': parts[1],
                            'vendor': ' '.join(parts[2:]) if len(parts) > 2 else 'Unknown'
                        })
            return devices
        except:
            return self.manual_arp_scan(network)
    
    def manual_arp_scan(self, network):
        """Manual ARP scan using scapy"""
        devices = []
        try:
            ans, unans = scapy.arping(network, timeout=2, verbose=False)
            for sent, received in ans:
                devices.append({
                    'ip': received.psrc,
                    'mac': received.hwsrc,
                    'vendor': self.get_mac_vendor(received.hwsrc)
                })
        except Exception as e:
            print(f"ARP scan error: {e}")
        return devices
    
    def get_mac_vendor(self, mac):
        """Get vendor from MAC address"""
        mac_prefix = mac.upper().replace(':', '')[:6]
        # This would normally use a MAC vendor database
        vendors = {
            'B827EB': 'Raspberry Pi Foundation',
            'DCA632': 'Raspberry Pi Trading',
            'E45F01': 'Espressif Inc.',
            '246F28': 'Espressif Inc.',
            '30AEA4': 'Espressif Inc.',
            '3C71BF': 'Espressif Inc.',
            'A4CF12': 'Espressif Inc.',
            '84F3EB': 'Espressif Inc.',
            '001A79': 'Amazon Technologies Inc.',
            'F4F5D8': 'Amazon Technologies Inc.',
            'FC65DE': 'Amazon Technologies Inc.',
            '18742E': 'Google Inc.',
            '546009': 'Google Inc.',
            '001E58': 'Philips Lighting BV',
            '001788': 'Philips Lighting BV',
            '0022A0': 'Samsung Electronics',
            '00267E': 'Samsung Electronics',
            '000D4B': 'Nest Labs Inc.',
            '44650D': 'Nest Labs Inc.',
            '0024E4': 'Belkin International Inc.',
            '94103E': 'Belkin International Inc.',
            '001D6B': 'Apple Inc.',
            'F8E079': 'Apple Inc.',
            '00254B': 'Apple Inc.',
            '0026BB': 'Apple Inc.',
            '002312': 'Apple Inc.',
            '002332': 'Apple Inc.',
            '0023DF': 'Apple Inc.',
            '002436': 'Apple Inc.',
            '0026B0': 'Apple Inc.',
            '002608': 'Apple Inc.',
            '00264A': 'Apple Inc.',
            '002663': 'Apple Inc.'
        }
        return vendors.get(mac_prefix, 'Unknown Vendor')
    
    def port_scan_thread(self, ip, port):
        """Threaded port scanning"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                return port
        except:
            pass
        return None
    
    def fast_port_scan(self, ip, ports=range(1, 1025)):
        """Fast port scanning using threads"""
        open_ports = []
        futures = [self.executor.submit(self.port_scan_thread, ip, port) for port in ports]
        
        for future in as_completed(futures):
            port = future.result()
            if port:
                open_ports.append(port)
        
        return open_ports
    
    def get_device_info(self, ip):
        """Get comprehensive device information"""
        info = {
            'ip': ip,
            'hostname': self.get_hostname(ip),
            'mac': 'N/A',
            'vendor': 'N/A',
            'open_ports': [],
            'services': [],
            'os': 'Unknown',
            'device_type': 'Unknown',
            'vulnerabilities': []
        }
        
        # Get MAC and vendor
        devices = self.arp_scan(ip + '/24')
        for device in devices:
            if device['ip'] == ip:
                info['mac'] = device['mac']
                info['vendor'] = device['vendor']
                break
        
        # Port scan
        info['open_ports'] = self.fast_port_scan(ip)
        
        # Service detection
        for port in info['open_ports']:
            service = self.detect_service(ip, port)
            if service:
                info['services'].append(service)
        
        # Vulnerability assessment
        info['vulnerabilities'] = self.assess_vulnerabilities(info)
        
        return info
    
    def get_hostname(self, ip):
        """Get hostname for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ip
    
    def detect_service(self, ip, port):
        """Detect service running on port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((ip, port))
            
            # Try to get banner
            sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return {
                'port': port,
                'service': self.get_service_name(port),
                'banner': banner[:100] if banner else ''
            }
        except:
            return {
                'port': port,
                'service': self.get_service_name(port),
                'banner': ''
            }
    
    def get_service_name(self, port):
        """Get service name from port"""
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS',
            995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL', 5432: 'PostgreSQL',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 1883: 'MQTT', 8883: 'MQTT-SSL'
        }
        return services.get(port, f'Port-{port}')
    
    def assess_vulnerabilities(self, device):
        """Assess device vulnerabilities"""
        vulnerabilities = []
        
        # Check for common IoT vulnerabilities
        for port in device['open_ports']:
            if port in [21, 22, 23, 80, 443, 8080, 8443]:
                vulnerabilities.append({
                    'type': 'exposed_service',
                    'severity': 'high',
                    'description': f"Service on port {port} exposed to network",
                    'port': port
                })
            
            if port in [23, 135, 139, 445, 1433, 3389]:
                vulnerabilities.append({
                    'type': 'unnecessary_service',
                    'severity': 'medium',
                    'description': f"Potentially unnecessary service on port {port}",
                    'port': port
                })
        
        # Check for default credentials indicators
        if any(port in device['open_ports'] for port in [22, 23, 80, 443]):
            vulnerabilities.append({
                'type': 'default_credentials',
                'severity': 'high',
                'description': 'Check for default credentials on SSH/Telnet/HTTP services'
            })
        
        return vulnerabilities

# Initialize scanner
scanner = NetworkRecon()

@app.route("/")
def home():
    return jsonify({
        "message": "Advanced IoT Scanner API",
        "endpoints": {
            "/scan/advanced": "POST - Advanced network scan",
            "/scan/arp": "POST - ARP scan for MAC addresses",
            "/scan/ports": "POST - Port scan",
            "/network/info": "GET - Network information",
            "/terminal/command": "POST - Execute terminal commands",
            "/device/details": "POST - Get detailed device info"
        }
    })

@app.route("/scan/advanced", methods=["POST"])
def advanced_scan():
    data = request.json
    target = data.get("target", "192.168.1.0/24")
    scan_type = data.get("type", "fast")
    
    results = scanner.scan_with_nmap(target, scan_type)
    return jsonify(results)

@app.route("/scan/arp", methods=["POST"])
def arp_scan():
    data = request.json
    network = data.get("network", "192.168.1.0/24")
    
    devices = scanner.arp_scan(network)
    return jsonify({
        'scan_time': datetime.now().isoformat(),
        'network': network,
        'devices_found': len(devices),
        'devices': devices
    })

@app.route("/network/info", methods=["GET"])
def network_info():
    return jsonify({
        'interfaces': scanner.get_network_info(),
        'gateways': scanner.get_gateway_info(),
        'timestamp': datetime.now().isoformat()
    })

@app.route("/device/details", methods=["POST"])
def device_details():
    data = request.json
    ip = data.get("ip")
    
    if not ip:
        return jsonify({"error": "IP address is required"}), 400
    
    info = scanner.get_device_info(ip)
    return jsonify(info)

@app.route("/terminal/command", methods=["POST"])
def terminal_command():
    data = request.json
    command = data.get("command")
    args = data.get("args", [])
    
    if not command:
        return jsonify({"error": "Command is required"}), 400
    
    result = scanner.commander.execute_command(command, args)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5001)
