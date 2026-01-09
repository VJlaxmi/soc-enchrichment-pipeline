"""
Evaluate results for balanced test set.

Usage:
  python scripts/evaluate_balanced_test.py
"""

import os
import sys

# Ensure project root is on PYTHONPATH
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.append(PROJECT_ROOT)

from scripts.evaluate_results import generate_report, print_report
import json


def main():
    """Evaluate balanced test set."""
    raw_file = "data/raw/alerts_balanced_test.jsonl"
    enriched_file = "data/processed/enriched_alerts.jsonl"
    
    try:
        report = generate_report(raw_file, enriched_file)
        print_report(report)
        
        # Save report to file
        with open("data/processed/evaluation_report_balanced.json", "w") as f:
            json.dump(report, f, indent=2)
        print(f"\nDetailed report saved to: data/processed/evaluation_report_balanced.json")
        
        # Additional analysis
        print("\n" + "="*60)
        print("ADDITIONAL ANALYSIS")
        print("="*60)
        
        # Load enriched data for detailed analysis
        import pandas as pd
        enriched_df = pd.read_json(enriched_file, lines=True)
        
        # Attack detection analysis
        attack_alerts = enriched_df[enriched_df['label'].str.contains('Attack|DDoS|PortScan', case=False, na=False)]
        benign_alerts = enriched_df[enriched_df['label'] == 'BENIGN']
        
        print(f"\nAttack Alerts Analysis:")
        print(f"  Total attack alerts: {len(attack_alerts)}")
        print(f"  Detected as malicious: {attack_alerts['is_malicious'].sum()}")
        print(f"  Detection rate: {(attack_alerts['is_malicious'].sum() / len(attack_alerts) * 100):.1f}%")
        print(f"  Average risk score: {attack_alerts['risk_score'].mean():.2f}")
        
        print(f"\nBenign Alerts Analysis:")
        print(f"  Total benign alerts: {len(benign_alerts)}")
        print(f"  False positives: {(benign_alerts['is_malicious'] == True).sum()}")
        print(f"  False positive rate: {((benign_alerts['is_malicious'] == True).sum() / len(benign_alerts) * 100):.1f}%")
        print(f"  Average risk score: {benign_alerts['risk_score'].mean():.2f}")
        
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print("Make sure to run the enrichment pipeline first!")
    except Exception as e:
        print(f"Error during evaluation: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()

