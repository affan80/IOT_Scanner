# Intelligent Risk Assessment System

## Overview
Real-time security risk evaluation based on actual Nmap scan results, open ports, running services, and device characteristics.

## Risk Scoring Algorithm

### Base Score Calculation
Risk scores range from **0 (Secure)** to **10 (Critical)**

### 1. **Critical Ports Analysis** (+3-4 points each)
Highly vulnerable services that should never be publicly exposed:

| Port  | Service        | Risk | Reason                                    |
|-------|----------------|------|-------------------------------------------|
| 21    | FTP            | +3   | Unencrypted file transfer                 |
| 23    | Telnet         | +4   | Unencrypted remote access                 |
| 445   | SMB            | +3   | WannaCry/EternalBlue vulnerability vector |
| 3389  | RDP            | +3   | Remote Desktop - brute force target       |
| 5900  | VNC            | +3   | Remote control exposed                    |
| 27017 | MongoDB        | +4   | Database publicly accessible              |
| 3306  | MySQL          | +3   | Database exposed                          |
| 5432  | PostgreSQL     | +3   | Database exposed                          |
| 6379  | Redis          | +3   | Cache server - no auth by default        |
| 9200  | Elasticsearch  | +3   | Search engine exposed                     |

### 2. **Moderate Risk Ports** (+1-2 points each)
Services that increase attack surface:

| Port  | Service        | Risk | Reason                            |
|-------|----------------|------|-----------------------------------|
| 22    | SSH            | +1   | Secure but brute-force target     |
| 80    | HTTP           | +2   | Unencrypted web traffic           |
| 8080  | HTTP-Alt       | +2   | Unencrypted web (alternate)       |
| 135   | MS-RPC         | +2   | Windows RPC                       |
| 139   | NetBIOS        | +2   | Legacy Windows file sharing       |
| 1433  | MS SQL         | +2   | Database service                  |
| 8000  | HTTP-Dev       | +1   | Development server?               |
| 8888  | HTTP-Panel     | +1   | Control panel?                    |

### 3. **Outdated Software Detection** (+2 points each)
- **Old SSL/TLS**: SSLv2, SSLv3, TLS 1.0, TLS 1.1
- **Outdated Apache**: Versions 2.2, 2.0, 1.x
- **Old OpenSSH**: Versions < 7.0

### 4. **Device Type Risk Multipliers**
Additional risk based on device category:

- **IoT Device**: +2 (weak default security)
- **IP Camera**: +3 (often has default credentials)
- **Network Infrastructure**: +1 (if other vulnerabilities exist)
- **Unknown Vendor**: +1 (unable to verify authenticity)

## Risk Level Classification

| Score  | Level    | Color  | Meaning                                    |
|--------|----------|--------|--------------------------------------------|
| 0-3    | **LOW**      | 🟢 Green  | Minimal exposure, good security posture    |
| 4-6    | **MODERATE** | 🟡 Yellow | Some concerns, review recommended          |
| 7-10   | **HIGH**     | 🔴 Red    | Critical vulnerabilities, immediate action |

## Example Assessments

### Example 1: Secure Workstation
```yaml
Device: MacBook-Pro (192.168.1.100)
Open Ports: None detected
Type: Workstation
Vendor: Apple Inc.

Risk Score: 0/10 (LOW)
Vulnerabilities: None
```

### Example 2: Moderate Risk Router
```yaml
Device: TP-Link Router (192.168.1.1)
Open Ports: 
  - 22 (SSH)
  - 80 (HTTP)
Type: Network Infrastructure
Vendor: TP-Link

Risk Score: 4/10 (MODERATE)
Vulnerabilities:
  - Port 22 (SSH): Secure but brute-force target (+1)
  - Port 80 (HTTP): Unencrypted web traffic (+2)
  - Network Infrastructure - Critical asset exposure (+1)
```

### Example 3: Critical IP Camera
```yaml
Device: IPCAM-01 (192.168.1.50)
Open Ports:
  - 23 (Telnet)
  - 80 (HTTP)
  - 554 (RTSP)
Type: IP Camera
Vendor: Hikvision

Risk Score: 9/10 (HIGH) ⚠️
Vulnerabilities:
  - Port 23 (Telnet): Unencrypted remote access (+4)
  - Port 80 (HTTP): Unencrypted web traffic (+2)
  - IP Camera - High risk: often has default credentials (+3)
```

### Example 4: Exposed Database
```yaml
Device: db-server (192.168.1.200)
Open Ports:
  - 22 (SSH)
  - 3306 (MySQL)
Type: Workstation
Vendor: Unknown Vendor

Risk Score: 5/10 (MODERATE)
Vulnerabilities:
  - Port 22 (SSH): Secure but brute-force target (+1)
  - Port 3306 (MySQL): Database publicly accessible (+3)
  - Unknown vendor - Unable to verify manufacturer (+1)
```

## Backend Implementation

### Scanner Module (`scanner.py`)
```python
def scan_specific_ip(self, ip_address, mac_address=None):
    # Detailed Nmap scan
    self.nm.scan(hosts=ip_address, arguments='-sV -O -T4')
    
    # Analyze open ports
    if 'tcp' in host_data:
        for port, port_data in host_data['tcp'].items():
            if port_state == 'open':
                # Check against CRITICAL_PORTS dict
                # Check against MODERATE_PORTS dict
                # Analyze service versions
    
    # Apply device type multipliers
    # Cap score at 10
    
    return {
        "risk_score": risk_score,  # 0-10
        "vulnerabilities": vulnerabilities  # List of findings
    }
```

## Frontend Display
- **Risk Score Badge**: Color-coded (green/yellow/red)
- **Vulnerabilities List**: Expandable detail view
- **Dashboard Stats**: Count of high-risk devices
- **Sorting**: Sort by risk score (highest first)

## Benefits
✅ **Data-Driven**: Based on actual scan results, not guesses  
✅ **Actionable**: Clear list of security concerns  
✅ **Prioritized**: Focus on highest-risk devices first  
✅ **Educational**: Explains WHY something is risky  
✅ **Real-Time**: Updates as network changes  

## Security Recommendations

### For HIGH Risk Devices (7-10):
1. **Immediate Action Required**
2. Disable unnecessary services
3. Change default credentials
4. Update firmware/software
5. Consider network segmentation

### For MODERATE Risk (4-6):
1. Review within 24-48 hours
2. Enable encryption where possible
3. Monitor access logs
4. Plan security updates

### For LOW Risk (0-3):
1. Maintain current security posture
2. Regular monitoring
3. Keep software updated
