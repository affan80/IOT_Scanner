import os
import asyncio
import threading
from prisma import Prisma
from dotenv import load_dotenv
from typing import Coroutine, Any

load_dotenv()

# MySQL Connection via Prisma
db = Prisma()

# Create a persistent event loop in a background thread
_loop = None
_loop_thread = None
_loop_ready = threading.Event()

def _run_event_loop():
    """Run event loop in background thread"""
    global _loop
    _loop = asyncio.new_event_loop()
    asyncio.set_event_loop(_loop)
    _loop_ready.set()
    _loop.run_forever()

def start_event_loop():
    """Start the background event loop thread"""
    global _loop_thread
    if _loop_thread is None or not _loop_thread.is_alive():
        _loop_thread = threading.Thread(target=_run_event_loop, daemon=True)
        _loop_thread.start()
        _loop_ready.wait()  # Wait until loop is ready

def run_async(coro: Coroutine) -> Any:
    """Execute an async coroutine in the background event loop"""
    if _loop is None:
        start_event_loop()
    future = asyncio.run_coroutine_threadsafe(coro, _loop)
    return future.result()

async def connect_db():
    """Connect to database"""
    try:
        if not db.is_connected():
            await db.connect()
            print("Connected to MySQL via Prisma")
    except Exception as e:
        print(f"Error connecting to MySQL: {e}")

async def disconnect_db():
    """Disconnect from database"""
    if db.is_connected():
        await db.disconnect()

# Start the event loop when module is imported
start_event_loop()
