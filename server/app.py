import random
import time
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS
from pymongo import MongoClient
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

# MongoDB Configuration
# For local dev, we assume default localhost if not specified
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/iot_asset_manager")
try:
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
    db = client.iot_asset_manager
    devices_collection = db.devices
    # efficient check
    client.server_info()
    print(f"Connected to MongoDB at {MONGO_URI}")
except Exception as e:
    print(f"Failed to connect to MongoDB: {e}")
    # Fallback to in-memory list if Mongo fails for the demo
    devices_collection = None

# Mock Data Generators
VENDORS = ["Espressif", "Apple", "Samsung", "Nest", "Amazon", "Generic", "Raspberry Pi", "TP-Link"]
TYPES = ["Camera", "Thermostat", "Smart Speaker", "Phone", "Laptop", "Smart bulb", "Router"]
STATUSES = ["Online", "Offline", "Vulnerable"]

def generate_mac():
    return ":".join(["%02x" % random.randint(0, 255) for _ in range(6)])

def generate_ip():
    return f"192.168.1.{random.randint(2, 254)}"

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy", "database": "connected" if devices_collection is not None else "disconnected"})

@app.route('/api/scan', methods=['POST'])
def scan_network():
    """
    Simulates a network scan. 
    In a real app, this would use Nmap or ARP scanning.
    Here strictly for educational/demo purposes, we generate mock data.
    """
    # Simulate scanning delay
    time.sleep(1.5) 
    
    new_devices = []
    # Generate 3-5 random devices
    for _ in range(random.randint(3, 5)):
        device = {
            "ip": generate_ip(),
            "mac": generate_mac(),
            "hostname": f"{random.choice(VENDORS)}-{random.choice(TYPES)}-{random.randint(100,999)}",
            "vendor": random.choice(VENDORS),
            "type": random.choice(TYPES),
            "status": random.choice(STATUSES),
            "last_seen": datetime.now().isoformat(),
            "risk_score": random.randint(0, 10) # 0 safe, 10 critical
        }
        new_devices.append(device)
        
    # Save to DB if available
    if devices_collection is not None:
        for d in new_devices:
            # Update if MAC exists, else insert
            devices_collection.update_one(
                {"mac": d["mac"]}, 
                {"$set": d}, 
                upsert=True
            )
            
    return jsonify({"message": "Scan complete", "devices_found": len(new_devices), "data": new_devices})

@app.route('/api/devices', methods=['GET'])
def get_devices():
    if devices_collection is not None:
        devices = list(devices_collection.find({}, {"_id": 0}))
        return jsonify(devices)
    else:
        # Return empty list or basic mock if DB down
        return jsonify([])

@app.route('/api/stats', methods=['GET'])
def get_stats():
    if devices_collection is not None:
        total = devices_collection.count_documents({})
        online = devices_collection.count_documents({"status": "Online"})
        vulnerable = devices_collection.count_documents({"status": "Vulnerable"}) or devices_collection.count_documents({"risk_score": {"$gt": 7}})
        return jsonify({
            "total_devices": total,
            "online_devices": online,
            "vulnerable_devices": vulnerable
        })
    return jsonify({"total_devices": 0, "online_devices": 0, "vulnerable_devices": 0})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
