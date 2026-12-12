"""Simple script to send network traffic attacks to the backend."""

import csv
import time
import random
import requests

BACKEND_URL = "http://localhost:4000"

def send_attack(payload):
    """Send attack data to the backend."""
    try:
        response = requests.post(f"{BACKEND_URL}/api/attack", json=payload, timeout=5)
        if response.status_code == 200:
            print(f"Sent: {payload['attack_type']} ({payload['severity']}) - {payload['src_ip']} -> {payload['dst_ip']}")
            return True
        else:
            print(f"Failed: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"Error: {e}")
        return False

def main():
    print("Starting network traffic attack simulation...")
    
    # Read CSV data
    with open('data/sample_network_traffic.csv', 'r') as file:
        reader = csv.DictReader(file)
        traffic_data = list(reader)
    
    print(f"Loaded {len(traffic_data)} events")
    
    # Filter for attack events
    attack_events = [event for event in traffic_data if event["label"] == "attack"]
    print(f"Found {len(attack_events)} attack events")
    
    # Send each attack
    for i, event in enumerate(attack_events):
        payload = {
            "src_ip": event["src_ip"],
            "dst_ip": event["dst_ip"],
            "src_port": int(event["src_port"]),
            "dst_port": int(event["dst_port"]),
            "protocol": event["protocol"],
            "packet_size": int(event["packet_size"]),
            "duration": float(event["duration"]),
            "payload_entropy": float(event["payload_entropy"]),
            "connection_count": int(event["connection_count"]),
            "attack_type": event["attack_type"] if event["attack_type"] else "normal",
            "severity": event["severity"] if event["severity"] else "low",
            "observed_at": event["timestamp"]
        }
        
        print(f"[{i+1}/{len(attack_events)}] ", end="")
        send_attack(payload)
        
        # Small delay between attacks
        time.sleep(0.5)
    
    print("\nSimulation complete!")

if __name__ == "__main__":
    main()