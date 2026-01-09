"""
Create a balanced test set with both benign and malicious alerts.

This script:
1. Samples benign alerts from the main dataset
2. Samples attack alerts from attack-specific CSV files
3. Creates a balanced test set (50% benign, 50% malicious)
"""

import os
import pandas as pd
import numpy as np
import json
import random

def create_balanced_test_set(
    benign_count=100,
    attack_count=100,
    output_file="data/raw/alerts_balanced_test.jsonl"
):
    """
    Create a balanced test set with both benign and attack alerts.
    
    Args:
        benign_count: Number of benign alerts to sample
        attack_count: Number of attack alerts to sample (total across all attack types)
        output_file: Output file path
    """
    print(f"[INFO] Creating balanced test set: {benign_count} benign + {attack_count} attacks")
    
    # Step 1: Sample benign alerts
    print("[1/4] Sampling benign alerts...")
    all_alerts = []
    benign_found = 0
    
    with open("data/raw/alerts.jsonl", "r", encoding="utf-8") as f:
        for line in f:
            alert = json.loads(line.strip())
            if alert.get("label") == "BENIGN":
                all_alerts.append(alert)
                benign_found += 1
                if benign_found >= benign_count:
                    break
    
    print(f"  [OK] Found {benign_found} benign alerts")
    
    # Step 2: Sample attack alerts from CSV files
    print("[2/4] Sampling attack alerts from CSV files...")
    
    attack_files = {
        "DDoS": "data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "PortScan": "data/raw/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "WebAttack": "data/raw/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    }
    
    attacks_per_type = attack_count // len(attack_files)
    attack_alerts = []
    
    for attack_type, file_path in attack_files.items():
        if not os.path.exists(file_path):
            print(f"  [WARNING] Skipping {attack_type} - file not found: {file_path}")
            continue
            
        print(f"  Reading {attack_type} from {file_path}...")
        df = pd.read_csv(file_path)
        df.columns = df.columns.str.strip()
        
        # Filter for this attack type
        attack_df = df[df["Label"].str.contains(attack_type, case=False, na=False)]
        
        if len(attack_df) == 0:
            print(f"  [WARNING] No {attack_type} alerts found in file")
            continue
        
        # Sample attacks
        sample = attack_df.head(attacks_per_type)
        
        # Transform to alert format (matching data_ingestion.py format)
        for _, row in sample.iterrows():
            alert = {
                "Timestamp": pd.Timestamp.now().timestamp() * 1000,
                "src_ip": f"10.0.{np.random.randint(0, 255)}.{np.random.randint(1, 254)}",
                "dst_ip": f"192.168.{np.random.randint(0, 255)}.{np.random.randint(1, 254)}",
                "dst_port": int(row.get("Destination Port", 80)),
                "protocol": "TCP",
                "flow_duration": int(row.get("Flow Duration", 0)),
                "fwd_pkts": int(row.get("Total Fwd Packets", 0)),
                "bwd_pkts": int(row.get("Total Backward Packets", 0)),
                "bytes_per_sec": float(row.get("Flow Bytes/s", 0)),
                "packets_per_sec": float(row.get("Flow Packets/s", 0)),
                "label": str(row["Label"]).strip()  # Preserve attack label
            }
            attack_alerts.append(alert)
        
        print(f"  [OK] Added {len([a for a in attack_alerts if attack_type in a.get('label', '')])} {attack_type} alerts")
    
    print(f"[3/4] Combined {len(all_alerts)} benign + {len(attack_alerts)} attack alerts")
    
    # Step 3: Combine and shuffle
    combined = all_alerts + attack_alerts
    random.seed(42)  # For reproducibility
    random.shuffle(combined)
    
    # Step 4: Save to file
    print(f"[4/4] Saving to {output_file}...")
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    with open(output_file, "w", encoding="utf-8") as f:
        for alert in combined:
            f.write(json.dumps(alert) + "\n")
    
    # Statistics
    benign_count = sum(1 for a in combined if a.get("label") == "BENIGN")
    attack_count = len(combined) - benign_count
    
    print(f"\n[SUCCESS] Created balanced test set:")
    print(f"  Total alerts: {len(combined)}")
    print(f"  Benign: {benign_count} ({benign_count/len(combined)*100:.1f}%)")
    print(f"  Attacks: {attack_count} ({attack_count/len(combined)*100:.1f}%)")
    print(f"  Output: {output_file}")
    
    # Show label distribution
    from collections import Counter
    labels = Counter(a.get("label", "UNKNOWN") for a in combined)
    print(f"\nLabel distribution:")
    for label, count in labels.most_common():
        print(f"  {label}: {count}")
    
    return output_file


if __name__ == "__main__":
    # Create balanced test set: 100 benign + 100 attacks
    create_balanced_test_set(
        benign_count=100,
        attack_count=100,
        output_file="data/raw/alerts_balanced_test.jsonl"
    )

