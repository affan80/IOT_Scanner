import os
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/iot_asset_manager")

def get_db():
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
        # Verify connection
        client.server_info()
        print(f"Connected to MongoDB at {MONGO_URI}")
        return client.iot_asset_manager
    except Exception as e:
        print(f"Error connecting to MongoDB: {e}")
        return None

db = get_db()
