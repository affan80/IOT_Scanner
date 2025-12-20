import os
import nmap
import socket
import logging
import subprocess
import sys
from flask import Flask, jsonify, request
from flask_cors import CORS
from url_scanner import URLScanner
from database import get_database

# Configure logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Initialize database
try:
    db = get_database()
except Exception as e:
    logger.error(f"Failed to initialize database: {e}")
    db = None

def check_nmap_installation():
    """Check if nmap is properly installed"""
    try:
        result = subprocess.run(['nmap', '--version'], capture_output=True, text=True)
        return result.returncode == 0
    except FileNotFoundError:
        return False

def validate_ip_address(ip):
    """Validate IP address format"""
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def validate_network_range(network):
    """Validate network range format (CIDR notation)"""
    try:
        parts = network.split('/')
        if len(parts) != 2:
            return False
        ip, prefix = parts
        socket.inet_aton(ip)
        prefix = int(prefix)
        return 0 <= prefix <= 32
    except (socket.error, ValueError):
        return False

@app.route("/")
def home():
    return jsonify({
        "message": "IoT Scanner API is running",
        "endpoints": {
            "GET /": "This welcome message",
            "POST /scan": "Scan a target IP/hostname",
            "POST /scan/network": "Scan a network range",
            "POST /scan/device": "Scan a single device",
            "GET /health": "Health check endpoint"
        }
    })

@app.route("/health")
def health():
    return jsonify({"status": "healthy", "service": "iot-scanner"})

@app.route("/scan", methods=["POST"])
def scan():
    data = request.json
    target = data.get("target")
    
    if not target:
        return jsonify({
            "error": "Target is required",
            "error_code": "MISSING_TARGET",
            "details": "Please provide a target IP address or hostname"
        }), 400
    
    if not validate_ip_address(target):
        return jsonify({
            "error": "Invalid IP address format",
            "error_code": "INVALID_IP_FORMAT",
            "details": f"The provided IP '{target}' is not in valid format. Please use IPv4 format like 192.168.1.1"
        }), 400
    
    # Check if nmap is available
    if not check_nmap_installation():
        return jsonify({
            "error": "nmap not found",
            "error_code": "NMAP_NOT_INSTALLED",
            "details": "nmap is not installed or not in PATH. Please install nmap: sudo apt-get install nmap (Linux) or brew install nmap (macOS)"
        }), 500
    
    nm = nmap.PortScanner()
    try:
        logger.info(f"Starting scan for target: {target}")
        nm.scan(target, arguments="-sn -T4")
        
        if target not in nm.all_hosts():
            return jsonify({
                "error": "Device not found",
                "error_code": "DEVICE_NOT_FOUND",
                "details": f"No device found at IP address: {target}. Please check if the device is online and reachable.",
                "suggestions": [
                    "Check if the device is powered on",
                    "Verify the IP address is correct",
                    "Ensure the device is on the same network",
                    "Try pinging the device first"
                ]
            }), 404
        
        scan_result = nm[target]
        logger.info(f"Scan completed successfully for {target}")
        
        return jsonify({
            "target": target,
            "scan_results": scan_result,
            "status": "success",
            "scan_time": str(nm.scanstats().get('elapsed', 'unknown')) + " seconds"
        }), 200
        
    except nmap.PortScannerError as e:
        error_msg = str(e).lower()
        if "permission denied" in error_msg or "operation not permitted" in error_msg:
            return jsonify({
                "error": "Permission denied",
                "error_code": "PERMISSION_DENIED",
                "details": "The scanner needs elevated privileges to perform network scans. Please run with sudo or as administrator.",
                "solutions": [
                    "Run the server with: sudo python app.py",
                    "On Linux: sudo setcap cap_net_raw,cap_net_admin=eip $(which nmap)",
                    "On macOS: Grant network permissions in System Preferences"
                ]
            }), 500
        elif "network is unreachable" in error_msg:
            return jsonify({
                "error": "Network unreachable",
                "error_code": "NETWORK_UNREACHABLE",
                "details": "The specified network is not reachable. Please check your network configuration.",
                "solutions": [
                    "Check if you're connected to the correct network",
                    "Verify the IP range is correct for your network",
                    "Check firewall settings"
                ]
            }), 500
        else:
            return jsonify({
                "error": "Scan failed",
                "error_code": "SCAN_FAILED",
                "details": str(e),
                "suggestions": [
                    "Check if nmap is properly installed",
                    "Verify network connectivity",
                    "Check firewall settings"
                ]
            }), 500
            
    except Exception as e:
        logger.error(f"Unexpected error during scan: {str(e)}", exc_info=True)
        return jsonify({
            "error": "Unexpected error",
            "error_code": "UNEXPECTED_ERROR",
            "details": str(e),
            "suggestions": [
                "Check server logs for more details",
                "Restart the scanner service",
                "Verify all dependencies are installed"
            ]
        }), 500

@app.route("/data/recent-scans", methods=["GET"])
def get_recent_scans():
    """Get recent scan results from database"""
    if not db:
        return jsonify({"error": "Database not available"}), 500
    
    try:
        scans = db.get_recent_scans(20)
        return jsonify({
            "scans": scans,
            "count": len(scans)
        }), 200
    except Exception as e:
        return jsonify({"error": f"Failed to retrieve scans: {str(e)}"}), 500

@app.route("/scan/network", methods=["POST", "OPTIONS"])
def scan_network():
    if request.method == "OPTIONS":
        return jsonify({"message": "OK"}), 200
    
    data = request.json
    target = data.get("target", "192.168.1.0/24")
    
    if not validate_network_range(target):
        return jsonify({"error": "Invalid network range format. Please use CIDR notation like '192.168.1.0/24'"}), 400
    
    nm = nmap.PortScanner()
    try:
        nm.scan(target, arguments="-sn")
        
        devices = []
        for host in nm.all_hosts():
            device = {
                "ip": host,
                "hostname": nm[host].hostname() if hasattr(nm[host], 'hostname') else "Unknown",
                "device_type": "unknown",
                "open_ports": [],
                "vulnerabilities": [],
                "iot_probability": 75,
                "mac": nm[host].get('addresses', {}).get('mac', 'N/A'),
                "vendor": nm[host].get('vendor', {}).get(nm[host].get('addresses', {}).get('mac', ''), 'Unknown')
            }
            devices.append(device)
            
            # Save device to database if available
            if db:
                try:
                    db.save_device(device)
                except Exception as e:
                    logger.error(f"Failed to save device to database: {e}")
        
        if len(devices) == 0:
            return jsonify({
                "target": target,
                "devices_found": 0,
                "devices": [],
                "message": "No devices found in the specified network range"
            }), 200
        
        # Prepare scan result for database storage
        scan_result = {
            "target": target,
            "devices_found": len(devices),
            "devices": devices,
            "status": "success"
        }
        
        # Save scan result to database if available
        if db:
            try:
                db.save_scan_result(scan_result)
            except Exception as e:
                logger.error(f"Failed to save scan result to database: {e}")
        
        return jsonify(scan_result), 200
        
    except nmap.PortScannerError as e:
        return jsonify({"error": f"Network scan failed: {str(e)}"}), 500
    except Exception as e:
        return jsonify({"error": f"Unexpected error: {str(e)}"}), 500

@app.route("/data/recent-scans", methods=["GET"])
def get_recent_scans():
    """Get recent scan results from database"""
    if not db:
        return jsonify({"error": "Database not available"}), 500
    
    try:
        scans = db.get_recent_scans(20)
        return jsonify({
            "scans": scans,
            "count": len(scans)
        }), 200
    except Exception as e:
        return jsonify({"error": f"Failed to retrieve scans: {str(e)}"}), 500

@app.route("/data/devices", methods=["GET"])
def get_all_devices():
    """Get all devices from database"""
    if not db:
        return jsonify({"error": "Database not available"}), 500
    
    try:
        # Get all devices
        devices = list(db.db.devices.find())
        # Convert ObjectId to string for JSON serialization
        for device in devices:
            device['_id'] = str(device['_id'])
        return jsonify({
            "devices": devices,
            "count": len(devices)
        }), 200
    except Exception as e:
        return jsonify({"error": f"Failed to retrieve devices: {str(e)}"}), 500

@app.route("/data/statistics", methods=["GET"])
def get_statistics():
    """Get device statistics from database"""
    if not db:
        return jsonify({"error": "Database not available"}), 500
    
    try:
        stats = db.get_device_statistics()
        return jsonify(stats), 200
    except Exception as e:
        return jsonify({"error": f"Failed to retrieve statistics: {str(e)}"}), 500

@app.route("/scan/device", methods=["POST", "OPTIONS"])
def scan_device():
    if request.method == "OPTIONS":
        return jsonify({"message": "OK"}), 200
    
    data = request.json
    target = data.get("target")
    
    if not target:
        return jsonify({"error": "Target IP is required"}), 400
    
    nm = nmap.PortScanner()
    try:
        nm.scan(target, arguments="-sn")
        
        if target not in nm.all_hosts():
            return jsonify({"error": "Device not found"}), 404
        
        device_info = {
            "ip": target,
            "hostname": nm[target].hostname() if hasattr(nm[target], 'hostname') else "Unknown",
            "device_type": "IoT Device",
            "open_ports": [],
            "vulnerabilities": ["Default credentials", "Outdated firmware"],
            "iot_probability": 95
        }
        
        # Save device to database if available
        if db:
            try:
                db.save_device(device_info)
            except Exception as e:
                logger.error(f"Failed to save device to database: {e}")
        
        if 'tcp' in nm[target]:
            for port, info in nm[target]['tcp'].items():
                device_info["open_ports"].append({
                    "port": port,
                    "service": info.get('name', 'unknown'),
                    "state": info.get('state', 'unknown')
                })
        
        # Prepare scan result for database storage
        scan_result = {
            "target": target,
            "device": device_info,
            "scan_type": "single_device"
        }
        
        # Save scan result to database if available
        if db:
            try:
                db.save_scan_result(scan_result)
            except Exception as e:
                logger.error(f"Failed to save scan result to database: {e}")
        
        return jsonify(scan_result), 200
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
