import nmap
import socket
import json
import re
import subprocess
import platform
import requests
import threading
import time
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS
import netifaces
import scapy.all as scapy
import ipaddress

app = Flask(__name__)
CORS(app)

class AdvancedIoTScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.device_fingerprints = {
            'mac_vendors': {
                'b8:27:eb': 'Raspberry Pi Foundation',
                'dc:a6:32': 'Raspberry Pi Trading',
                'e4:5f:01': 'Espressif Inc.',
                '24:6f:28': 'Espressif Inc.',
                '30:ae:a4': 'Espressif Inc.',
                '3c:71:bf': 'Espressif Inc.',
                'a4:cf:12': 'Espressif Inc.',
                '84:f3:eb': 'Espressif Inc.',
                '00:1a:79': 'Amazon Technologies Inc.',
                'f4:f5:d8': 'Amazon Technologies Inc.',
                'fc:65:de': 'Amazon Technologies Inc.',
                '18:74:2e': 'Google Inc.',
                '54:60:09': 'Google Inc.',
                '00:1e:58': 'Philips Lighting BV',
                '00:17:88': 'Philips Lighting BV',
                '00:22:a0': 'Samsung Electronics',
                '00:26:7e': 'Samsung Electronics',
                '00:0d:4b': 'Nest Labs Inc.',
                '44:65:0d': 'Nest Labs Inc.',
                '00:24:e4': 'Belkin International Inc.',
                '94:10:3e': 'Belkin International Inc.',
                '00:1d:6b': 'Apple Inc.',
                'f8:e0:79': 'Apple Inc.',
                '00:25:4b': 'Apple Inc.',
                '00:26:bb': 'Apple Inc.',
                '00:23:12': 'Apple Inc.',
                '00:23:32': 'Apple Inc.',
                '00:23:df': 'Apple Inc.',
                '00:24:36': 'Apple Inc.',
                '00:26:b0': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
                '00:26:4a': 'Apple Inc.',
                '00:26:63': 'Apple Inc.',
                '00:26:08': 'Apple Inc.',
            }
        }
