import subprocess
import os
import time

class FirewallManager:
    def __init__(self, db):
        self.db = db
        self.anchor_name = "com.defensegrid.firewall"
        self.conf_path = "/tmp/defense_grid_pf.conf"

    def apply_rules(self, rules):
        """
        Translates our DB rules into pf syntax and applies them.
        """
        try:
            pf_lines = []
            
            # Default policy: We don't want to block everything by default for the user
            # but we will specifically block based on rules.
            
            for rule in rules:
                if rule.get('status') != 'ACTIVE':
                    continue
                
                action = "block" if rule['action'] == 'BLOCK' else "pass"
                direction = "in" if rule['type'] == 'INBOUND' else "out"
                proto = rule['protocol'].lower()
                port = rule['port']
                
                # Simple PF Rule Generation: block in proto tcp from any to any port 80
                line = f"{action} {direction} proto {proto} from any to any port {port}"
                pf_lines.append(line)

            # Write to temp file
            with open(self.conf_path, 'w') as f:
                f.write("\n".join(pf_lines) + "\n")

            # Apply via pfctl
            # We use an anchor to keep it clean and isolated from system rules
            subprocess.run(["sudo", "pfctl", "-a", self.anchor_name, "-f", self.conf_path], check=True)
            print(f"✅ Firewall rules applied to anchor {self.anchor_name}")
            return True
        except Exception as e:
            print(f"❌ Firewall Apply Error: {e}")
            return False

    def get_stats(self):
        """
        Retrieves real-time stats from the macOS PF engine
        """
        stats = {
            "active_connections": 0,
            "blocked_count": 0
        }
        try:
            # Get active connections (states)
            out = subprocess.check_output(["sudo", "pfctl", "-s", "state"], text=True)
            stats["active_connections"] = len(out.strip().split('\n')) if out.strip() else 0
            
            # Get info (blocked packets)
            info = subprocess.check_output(["sudo", "pfctl", "-s", "info"], text=True)
            for line in info.split('\n'):
                if "block" in line.lower() and "packets" in line.lower():
                    # Line looks like: "block         102   0.0/s"
                    parts = line.split()
                    if len(parts) >= 2:
                        stats["blocked_count"] = int(parts[1])
                        break
        except Exception as e:
            print(f"Error fetching PF stats: {e}")
            
        return stats
