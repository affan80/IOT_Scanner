"""
MongoDB Database Module for IoT Scanner
Handles storage and retrieval of scan results, device information, and vulnerability assessments
"""

import os
from datetime import datetime
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class IoTDatabase:
    def __init__(self):
        """Initialize MongoDB connection"""
        # Get MongoDB connection string from environment variable or use default
        self.connection_string = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/')
        self.database_name = os.getenv('MONGODB_DATABASE', 'iot_scanner')
        
        try:
            # Connect to MongoDB
            self.client = MongoClient(self.connection_string, serverSelectionTimeoutMS=5000)
            # Test the connection
            self.client.admin.command('ping')
            self.db = self.client[self.database_name]
            logger.info("Successfully connected to MongoDB")
        except (ConnectionFailure, ServerSelectionTimeoutError) as e:
            logger.error(f"Failed to connect to MongoDB: {e}")
            raise Exception(f"Database connection failed: {e}")
    
    def save_scan_result(self, scan_data):
        """
        Save scan result to database
        
        Args:
            scan_data (dict): Scan result data
            
        Returns:
            str: Inserted document ID
        """
        try:
            # Add timestamp
            scan_data['timestamp'] = datetime.utcnow()
            
            # Insert into scans collection
            result = self.db.scans.insert_one(scan_data)
            logger.info(f"Scan result saved with ID: {result.inserted_id}")
            return str(result.inserted_id)
        except Exception as e:
            logger.error(f"Failed to save scan result: {e}")
            raise
    
    def save_device(self, device_data):
        """
        Save device information to database
        
        Args:
            device_data (dict): Device information
            
        Returns:
            str: Inserted document ID
        """
        try:
            # Add timestamp
            device_data['first_seen'] = device_data.get('first_seen', datetime.utcnow())
            device_data['last_seen'] = datetime.utcnow()
            
            # Check if device already exists
            existing_device = self.db.devices.find_one({'ip': device_data.get('ip')})
            
            if existing_device:
                # Update existing device
                result = self.db.devices.update_one(
                    {'ip': device_data.get('ip')},
                    {'$set': device_data}
                )
                logger.info(f"Updated existing device: {device_data.get('ip')}")
                return str(existing_device['_id'])
            else:
                # Insert new device
                result = self.db.devices.insert_one(device_data)
                logger.info(f"New device saved with ID: {result.inserted_id}")
                return str(result.inserted_id)
        except Exception as e:
            logger.error(f"Failed to save device: {e}")
            raise
    
    def get_recent_scans(self, limit=10):
        """
        Get recent scan results
        
        Args:
            limit (int): Number of recent scans to retrieve
            
        Returns:
            list: Recent scan results
        """
        try:
            scans = list(self.db.scans.find().sort('timestamp', -1).limit(limit))
            # Convert ObjectId to string for JSON serialization
            for scan in scans:
                scan['_id'] = str(scan['_id'])
            return scans
        except Exception as e:
            logger.error(f"Failed to retrieve recent scans: {e}")
            return []
    
    def get_devices_by_network(self, network_range):
        """
        Get devices in a specific network range
        
        Args:
            network_range (str): Network range (e.g., '192.168.1.0/24')
            
        Returns:
            list: Devices in the network range
        """
        try:
            # For simplicity, we'll match devices whose IP starts with the network prefix
            # In a production environment, you'd want more sophisticated IP range matching
            network_prefix = '.'.join(network_range.split('.')[:3]) + '.'
            devices = list(self.db.devices.find({'ip': {'$regex': f'^{network_prefix}'}}))
            
            # Convert ObjectId to string for JSON serialization
            for device in devices:
                device['_id'] = str(device['_id'])
            return devices
        except Exception as e:
            logger.error(f"Failed to retrieve devices by network: {e}")
            return []
    
    def get_device_statistics(self):
        """
        Get device statistics
        
        Returns:
            dict: Device statistics
        """
        try:
            total_devices = self.db.devices.count_documents({})
            device_types = list(self.db.devices.aggregate([
                {'$group': {'_id': '$device_type', 'count': {'$sum': 1}}}
            ]))
            
            return {
                'total_devices': total_devices,
                'device_types': {item['_id']: item['count'] for item in device_types if item['_id']}
            }
        except Exception as e:
            logger.error(f"Failed to retrieve device statistics: {e}")
            return {'total_devices': 0, 'device_types': {}}
    
    def close_connection(self):
        """Close MongoDB connection"""
        if self.client:
            self.client.close()
            logger.info("MongoDB connection closed")

# Global database instance
db_instance = None

def get_database():
    """Get singleton database instance"""
    global db_instance
    if db_instance is None:
        db_instance = IoTDatabase()
    return db_instance