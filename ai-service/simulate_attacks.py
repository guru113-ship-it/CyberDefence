"""Script to simulate network traffic attacks from the sample dataset."""

import csv
import time
import random
import requests
from datetime import datetime, timezone

AI_SERVICE_URL = "http://localhost:8000"
BACKEND_URL = "http://localhost:4000"

def read_network_traffic_data():
    """Read the sample network traffic CSV file."""
    traffic_data = []
    with open('data/sample_network_traffic.csv', 'r') as file:
        reader = csv.DictReader(file)
        for row in reader:
            traffic_data.append(row)
    return traffic_data

def simulate_attack(event_data):
    """Send attack data to the backend for processing and display."""
    payload = {
        "src_ip": event_data["src_ip"],
        "dst_ip": event_data["dst_ip"],
        "src_port": int(event_data["src_port"]),
        "dst_port": int(event_data["dst_port"]),
        "protocol": event_data["protocol"],
        "packet_size": int(event_data["packet_size"]),
        "duration": float(event_data["duration"]),
        "payload_entropy": float(event_data["payload_entropy"]),
        "connection_count": int(event_data["connection_count"]),
        "attack_type": event_data["attack_type"] if event_data["attack_type"] else "normal",
        "severity": event_data["severity"] if event_data["severity"] else "low",
        "observed_at": event_data["timestamp"]
    }
    
    try:
        # Send directly to backend API for immediate display
        response = requests.post(f"{BACKEND_URL}/api/attack", json=payload, timeout=5)
        if response.status_code == 200:
            print(f"Sent attack: {payload['attack_type']} ({payload['severity']}) - {payload['src_ip']} -> {payload['dst_ip']}")
            return True
        else:
            print(f"Failed to send attack: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"Error sending attack: {e}")
        return False

def main():
    """Main simulation loop."""
    print("Starting network traffic attack simulation...")
    print(f"AI Service: {AI_SERVICE_URL}")
    print(f"Backend: {BACKEND_URL}")
    
    traffic_data = read_network_traffic_data()
    print(f"Loaded {len(traffic_data)} network traffic events")
    
    # Filter for attack events only
    attack_events = [event for event in traffic_data if event["label"] == "attack"]
    print(f"Found {len(attack_events)} attack events to simulate")
    
    # Simulate attacks with random delays
    for i, event in enumerate(attack_events):
        print(f"\n[{i+1}/{len(attack_events)}] Simulating attack...")
        simulate_attack(event)
        
        # Random delay between attacks (1-3 seconds)
        delay = random.uniform(1, 3)
        print(f"Waiting {delay:.1f}s before next attack...")
        time.sleep(delay)
    
    print("\nSimulation complete!")

if __name__ == "__main__":
    main()