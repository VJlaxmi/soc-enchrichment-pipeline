"""Analyze false positives to tune heuristics."""

import pandas as pd
import json

# Load enriched data
df = pd.read_json('data/processed/enriched_alerts.jsonl', lines=True)

# False positives: Benign alerts flagged as malicious
fp = df[(df['label'] == 'BENIGN') & (df['is_malicious'] == True)]

# True positives: Attack alerts correctly detected
tp = df[(df['label'].str.contains('DDoS|PortScan', case=False, na=False)) & (df['is_malicious'] == True)]

# False negatives: Attack alerts missed
fn = df[(df['label'].str.contains('DDoS|PortScan', case=False, na=False)) & (df['is_malicious'] == False)]

print("="*60)
print("FALSE POSITIVES ANALYSIS")
print("="*60)
print(f"Total False Positives: {len(fp)}")
if len(fp) > 0:
    print(f"\nAverage values for False Positives:")
    print(f"  risk_score: {fp['risk_score'].mean():.2f}")
    print(f"  packets_per_sec: {fp['packets_per_sec'].mean():.2f}")
    print(f"  bytes_per_sec: {fp['bytes_per_sec'].mean():.2f}")
    print(f"  flow_duration: {fp['flow_duration'].mean():.2f}")
    print(f"  fwd_pkts: {fp['fwd_pkts'].mean():.2f}")
    print(f"  bwd_pkts: {fp['bwd_pkts'].mean():.2f}")
    print(f"  Most common dst_port: {fp['dst_port'].mode()[0] if len(fp['dst_port'].mode()) > 0 else 'N/A'}")

print("\n" + "="*60)
print("TRUE POSITIVES ANALYSIS")
print("="*60)
print(f"Total True Positives: {len(tp)}")
if len(tp) > 0:
    print(f"\nAverage values for True Positives:")
    print(f"  risk_score: {tp['risk_score'].mean():.2f}")
    print(f"  packets_per_sec: {tp['packets_per_sec'].mean():.2f}")
    print(f"  bytes_per_sec: {tp['bytes_per_sec'].mean():.2f}")
    print(f"  flow_duration: {tp['flow_duration'].mean():.2f}")
    print(f"  fwd_pkts: {tp['fwd_pkts'].mean():.2f}")
    print(f"  bwd_pkts: {tp['bwd_pkts'].mean():.2f}")

print("\n" + "="*60)
print("FALSE NEGATIVES ANALYSIS")
print("="*60)
print(f"Total False Negatives: {len(fn)}")
if len(fn) > 0:
    print(f"\nAverage values for False Negatives:")
    print(f"  risk_score: {fn['risk_score'].mean():.2f}")
    print(f"  packets_per_sec: {fn['packets_per_sec'].mean():.2f}")
    print(f"  flow_duration: {fn['flow_duration'].mean():.2f}")


