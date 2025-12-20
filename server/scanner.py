import random
import time
from datetime import datetime

# Mock Data Constants
VENDORS = ["Espressif", "Apple", "Samsung", "Nest", "Amazon", "Generic", "Raspberry Pi", "TP-Link", "Xiaomi", "Google"]
TYPES = ["Camera", "Thermostat", "Smart Speaker", "Phone", "Workstation", "Smart bulb", "Router", "IoT Hub", "Sensor"]
STATUSES = ["Online", "Offline", "Vulnerable"]

def generate_mac():
    return ":".join(["%02x" % random.randint(0, 255) for _ in range(6)])

def generate_ip():
    return f"192.168.1.{random.randint(2, 254)}"

def scan_network_simulation():
    """
    Simulates a network scan and returns a list of discovered devices.
    """
    # Simulate scanning delay
    time.sleep(1.0) 
    
    discovered_devices = []
    # Generate 3-6 random devices
    for _ in range(random.randint(3, 6)):
        risk_score = random.randint(0, 10)
        status = random.choice(STATUSES)
        
        # Correlate risk with status for realism
        if risk_score > 7:
            status = "Vulnerable"
            
        device = {
            "ip": generate_ip(),
            "mac": generate_mac(),
            "hostname": f"{random.choice(VENDORS)}-{random.choice(TYPES)}-{random.randint(100,999)}".replace(" ", ""),
            "vendor": random.choice(VENDORS),
            "type": random.choice(TYPES),
            "status": status,
            "last_seen": datetime.now().isoformat(),
            "risk_score": risk_score
        }
        discovered_devices.append(device)
        
    return discovered_devices
