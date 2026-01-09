"""
Evaluation Script for SOC Alert Enrichment System

This script evaluates the performance of the enrichment pipeline by measuring
key metrics like alert reduction rate, false positive reduction, and enrichment quality.
"""

import json
import pandas as pd
import numpy as np
from typing import Dict, List, Any
import matplotlib.pyplot as plt
import seaborn as sns

def load_alerts(file_path: str) -> pd.DataFrame:
    """Load alerts from JSONL file."""
    alerts = []
    with open(file_path, 'r') as f:
        for line in f:
            try:
                alert = json.loads(line.strip())
                alerts.append(alert)
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(alerts)

def calculate_baseline_metrics(df: pd.DataFrame) -> Dict[str, float]:
    """Calculate baseline metrics from raw alerts."""
    total_alerts = len(df)
    
    # Count malicious vs benign based on label
    attack_patterns = ['Attack', 'DDoS', 'PortScan', 'Infiltration', 'Brute Force', 'XSS', 'SQL Injection']
    malicious_count = len(df[df['label'].str.contains('|'.join(attack_patterns), case=False, na=False)])
    benign_count = total_alerts - malicious_count
    
    # Calculate rates
    malicious_rate = (malicious_count / total_alerts) * 100 if total_alerts > 0 else 0
    benign_rate = (benign_count / total_alerts) * 100 if total_alerts > 0 else 0
    
    return {
        'total_alerts': total_alerts,
        'malicious_alerts': malicious_count,
        'benign_alerts': benign_count,
        'malicious_rate_percent': round(malicious_rate, 2),
        'benign_rate_percent': round(benign_rate, 2)
    }

def calculate_enrichment_metrics(df: pd.DataFrame) -> Dict[str, Any]:
    """Calculate enrichment-specific metrics."""
    total_alerts = len(df)
    
    # Count alerts with enrichment data
    enriched_count = len(df[df['vt_reputation'].notna() | df['abuse_confidence'].notna()])
    enrichment_rate = (enriched_count / total_alerts) * 100 if total_alerts > 0 else 0
    
    # Risk scoring metrics
    risk_scores = df['risk_score'].dropna()
    avg_risk_score = risk_scores.mean() if len(risk_scores) > 0 else 0
    
    # High risk alerts (risk_score > 50)
    high_risk_count = len(df[df['risk_score'] > 50])
    high_risk_rate = (high_risk_count / total_alerts) * 100 if total_alerts > 0 else 0
    
    # Alert prioritization
    prioritized_count = len(df[df['is_malicious'] == True])
    prioritization_rate = (prioritized_count / total_alerts) * 100 if total_alerts > 0 else 0
    
    return {
        'total_alerts': total_alerts,
        'enriched_alerts': enriched_count,
        'enrichment_rate_percent': round(enrichment_rate, 2),
        'avg_risk_score': round(avg_risk_score, 2),
        'high_risk_alerts': high_risk_count,
        'high_risk_rate_percent': round(high_risk_rate, 2),
        'prioritized_alerts': prioritized_count,
        'prioritization_rate_percent': round(prioritization_rate, 2)
    }

def calculate_accuracy_metrics(df: pd.DataFrame) -> Dict[str, float]:
    """Calculate accuracy metrics by comparing predictions with ground truth."""
    # Filter alerts that have both ground truth and predictions
    valid_alerts = df.dropna(subset=['label', 'is_malicious'])
    
    if len(valid_alerts) == 0:
        return {'accuracy': 0, 'precision': 0, 'recall': 0, 'f1_score': 0}
    
    # Convert labels to binary (1 for malicious, 0 for benign)
    # Check for attack patterns: Attack, DDoS, PortScan, Infiltration, etc.
    attack_patterns = ['Attack', 'DDoS', 'PortScan', 'Infiltration', 'Brute Force', 'XSS', 'SQL Injection']
    y_true = valid_alerts['label'].str.contains('|'.join(attack_patterns), case=False, na=False).astype(int)
    y_pred = valid_alerts['is_malicious'].astype(int)
    
    # Calculate metrics
    tp = ((y_true == 1) & (y_pred == 1)).sum()
    tn = ((y_true == 0) & (y_pred == 0)).sum()
    fp = ((y_true == 0) & (y_pred == 1)).sum()
    fn = ((y_true == 1) & (y_pred == 0)).sum()
    
    accuracy = (tp + tn) / len(valid_alerts) if len(valid_alerts) > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    return {
        'accuracy': round(accuracy, 3),
        'precision': round(precision, 3),
        'recall': round(recall, 3),
        'f1_score': round(f1_score, 3),
        'true_positives': int(tp),
        'true_negatives': int(tn),
        'false_positives': int(fp),
        'false_negatives': int(fn)
    }

def generate_report(raw_file: str, enriched_file: str) -> Dict[str, Any]:
    """Generate comprehensive evaluation report."""
    print("Loading data...")
    raw_df = load_alerts(raw_file)
    enriched_df = load_alerts(enriched_file)
    
    print(f"Loaded {len(raw_df)} raw alerts and {len(enriched_df)} enriched alerts")
    
    # Calculate metrics
    baseline_metrics = calculate_baseline_metrics(raw_df)
    enrichment_metrics = calculate_enrichment_metrics(enriched_df)
    accuracy_metrics = calculate_accuracy_metrics(enriched_df)
    
    # Calculate alert reduction (simulation - in real scenario, this would be based on analyst decisions)
    # For now, we'll simulate based on risk scores
    high_risk_alerts = len(enriched_df[enriched_df['risk_score'] > 50])
    total_alerts = len(enriched_df)
    alert_reduction_rate = ((total_alerts - high_risk_alerts) / total_alerts) * 100 if total_alerts > 0 else 0
    
    report = {
        'baseline_metrics': baseline_metrics,
        'enrichment_metrics': enrichment_metrics,
        'accuracy_metrics': accuracy_metrics,
        'alert_reduction_rate_percent': round(alert_reduction_rate, 2),
        'evaluation_timestamp': pd.Timestamp.now().isoformat()
    }
    
    return report

def print_report(report: Dict[str, Any]):
    """Print formatted evaluation report."""
    print("\n" + "="*60)
    print("SOC ALERT ENRICHMENT SYSTEM - EVALUATION REPORT")
    print("="*60)
    
    print(f"\nBASELINE METRICS (Raw Alerts)")
    print(f"  Total Alerts: {report['baseline_metrics']['total_alerts']:,}")
    print(f"  Malicious Alerts: {report['baseline_metrics']['malicious_alerts']:,} ({report['baseline_metrics']['malicious_rate_percent']}%)")
    print(f"  Benign Alerts: {report['baseline_metrics']['benign_alerts']:,} ({report['baseline_metrics']['benign_rate_percent']}%)")
    
    print(f"\nENRICHMENT METRICS")
    print(f"  Enriched Alerts: {report['enrichment_metrics']['enriched_alerts']:,} ({report['enrichment_metrics']['enrichment_rate_percent']}%)")
    print(f"  Average Risk Score: {report['enrichment_metrics']['avg_risk_score']}")
    print(f"  High Risk Alerts: {report['enrichment_metrics']['high_risk_alerts']:,} ({report['enrichment_metrics']['high_risk_rate_percent']}%)")
    print(f"  Prioritized Alerts: {report['enrichment_metrics']['prioritized_alerts']:,} ({report['enrichment_metrics']['prioritization_rate_percent']}%)")
    
    print(f"\nACCURACY METRICS")
    print(f"  Accuracy: {report['accuracy_metrics']['accuracy']}")
    print(f"  Precision: {report['accuracy_metrics']['precision']}")
    print(f"  Recall: {report['accuracy_metrics']['recall']}")
    print(f"  F1-Score: {report['accuracy_metrics']['f1_score']}")
    print(f"  True Positives: {report['accuracy_metrics']['true_positives']}")
    print(f"  False Positives: {report['accuracy_metrics']['false_positives']}")
    
    print(f"\nALERT REDUCTION")
    print(f"  Alert Reduction Rate: {report['alert_reduction_rate_percent']}%")
    print(f"  (Simulated - based on risk score > 50)")
    
    print(f"\nEvaluation completed at: {report['evaluation_timestamp']}")
    print("="*60)

def main():
    """Main evaluation function."""
    raw_file = "data/raw/alerts.jsonl"
    enriched_file = "data/processed/enriched_alerts.jsonl"
    
    try:
        report = generate_report(raw_file, enriched_file)
        print_report(report)
        
        # Save report to file
        with open("data/processed/evaluation_report.json", "w") as f:
            json.dump(report, f, indent=2)
        print(f"\nDetailed report saved to: data/processed/evaluation_report.json")
        
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print("Make sure to run the data ingestion and enrichment pipeline first!")
    except Exception as e:
        print(f"Error during evaluation: {e}")

if __name__ == "__main__":
    main()
