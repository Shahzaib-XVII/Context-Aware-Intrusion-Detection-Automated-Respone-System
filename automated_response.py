import json
import logging
import time
import subprocess
import requests
from collections import defaultdict

# --- Configuration ---
LOG_FILE = "/var/log/suricata/eve.json"  # Or your syslog path
PFSENSE_IP = "192.168.1.1"
PFSENSE_USER = "admin"
PFSENSE_SSH_KEY = "/root/.ssh/id_rsa"
BLOCK_THRESHOLD = 5  # Number of malicious events before blocking
TIME_WINDOW = 60  # Time window in seconds for the threshold

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Context Tracking
alert_counts = defaultdict(list)

def add_to_pfsense_blocklist(ip_address):
    """
    Blocks the IP address on pfSense via SSH using easyrule.
    """
    logging.info(f"[RESPONSE] Attempting to block {ip_address} on pfSense...")
    try:
        # Using easyrule on pfSense to add a block rule on the WAN interface
        ssh_cmd = [
            "ssh", 
            "-i", PFSENSE_SSH_KEY, 
            "-o", "StrictHostKeyChecking=no", 
            f"{PFSENSE_USER}@{PFSENSE_IP}", 
            f"easyrule block wan {ip_address}"
        ]
        result = subprocess.run(ssh_cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            logging.info(f"[SUCCESS] Blocked {ip_address} successfully on pfSense WAN.")
        else:
            logging.error(f"[ERROR] Failed to block {ip_address}: {result.stderr}")
    except Exception as e:
        logging.error(f"[ERROR] Exception during blocking: {e}")

def check_context(ip_address, event_type):
    """
    Context-Aware Engine:
    Evaluates if the IP should be blocked based on frequency, threat type, and time window.
    """
    current_time = time.time()
    
    # Clean up old events outside the time window
    alert_counts[ip_address] = [t for t in alert_counts[ip_address] if current_time - t < TIME_WINDOW]
    
    # Add new event
    alert_counts[ip_address].append(current_time)
    
    # Context Rule 1: High severity triggers immediate response
    if event_type == "High Severity":
        logging.warning(f"[CONTEXT] High severity event from {ip_address}. Immediate block initiated.")
        return True
        
    # Context Rule 2: Frequency over time window
    if len(alert_counts[ip_address]) >= BLOCK_THRESHOLD:
        logging.warning(f"[CONTEXT] Threshold exceeded for {ip_address} ({len(alert_counts[ip_address])} events in {TIME_WINDOW}s). Block initiated.")
        return True
        
    return False

def tail_logs():
    """
    Tails the IDS logs (e.g., Suricata eve.json) and processes alerts.
    """
    try:
        # Use subprocess to tail the file
        f = subprocess.Popen(['tail', '-F', LOG_FILE], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        logging.info(f"Listening for alerts on {LOG_FILE}...")
        
        while True:
            line = f.stdout.readline()
            if not line:
                continue
                
            try:
                event = json.loads(line.decode('utf-8'))
                
                if event.get('event_type') == 'alert':
                    src_ip = event['src_ip']
                    signature = event['alert']['signature']
                    severity = event['alert']['severity']
                    
                    logging.info(f"[ALERT] {signature} from {src_ip} (Severity: {severity})")
                    
                    # Determine context severity
                    event_context_type = "High Severity" if severity == 1 else "Standard"
                    
                    if check_context(src_ip, event_context_type):
                        add_to_pfsense_blocklist(src_ip)
                        # Clear history to prevent duplicate blocks
                        alert_counts[src_ip] = []
                        
            except json.JSONDecodeError:
                pass # Not a JSON line, ignore
    except FileNotFoundError:
        logging.error(f"Log file {LOG_FILE} not found. Please ensure Suricata/IDS is running.")
    except KeyboardInterrupt:
        logging.info("Shutting down automated response system.")

if __name__ == "__main__":
    tail_logs()
