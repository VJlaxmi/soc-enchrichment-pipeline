"""
Test Script for SOC Alert Enrichment Pipeline

This script tests the complete pipeline with a small sample to ensure everything works.
"""

import os
import sys
import json
import pandas as pd
from dotenv import load_dotenv

# Add the project root to Python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.orchestrator_agent import OrchestratorAgent
from agents.threat_intelligence_agent import enrich_alert
from agents.risk_assessment_agent import score_alert

def create_test_alerts():
    """Create a small set of test alerts for testing."""
    test_alerts = [
        {
            "Timestamp": "2025-01-01T10:00:00",
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "dst_port": 80,
            "protocol": "TCP",
            "flow_duration": 1000,
            "fwd_pkts": 10,
            "bwd_pkts": 5,
            "bytes_per_sec": 1000,
            "packets_per_sec": 10,
            "label": "BENIGN"
        },
        {
            "Timestamp": "2025-01-01T10:01:00",
            "src_ip": "192.168.1.101",
            "dst_ip": "10.0.0.2",
            "dst_port": 443,
            "protocol": "TCP",
            "flow_duration": 2000,
            "fwd_pkts": 20,
            "bwd_pkts": 15,
            "bytes_per_sec": 2000,
            "packets_per_sec": 20,
            "label": "BENIGN"
        },
        {
            "Timestamp": "2025-01-01T10:02:00",
            "src_ip": "192.168.1.102",
            "dst_ip": "10.0.0.3",
            "dst_port": 22,
            "protocol": "TCP",
            "flow_duration": 5000,
            "fwd_pkts": 100,
            "bwd_pkts": 50,
            "bytes_per_sec": 5000,
            "packets_per_sec": 50,
            "label": "BENIGN"
        }
    ]
    
    # Save test alerts
    os.makedirs("data/raw", exist_ok=True)
    with open("data/raw/test_alerts.jsonl", "w") as f:
        for alert in test_alerts:
            f.write(json.dumps(alert) + "\n")
    
    print(f"✅ Created {len(test_alerts)} test alerts")
    return test_alerts

def test_individual_agents():
    """Test individual agents."""
    print("\n🧪 Testing Individual Agents...")
    
    # Create test alert
    test_alert = {
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "dst_port": 80,
        "label": "BENIGN"
    }
    
    # Test Threat Intelligence Agent
    print("  Testing Threat Intelligence Agent...")
    try:
        enriched = enrich_alert(test_alert.copy())
        print(f"    ✅ TI Agent: {enriched.get('vt_reputation', 'N/A')}, {enriched.get('abuse_confidence', 'N/A')}")
    except Exception as e:
        print(f"    ❌ TI Agent Error: {e}")
    
    # Test Risk Assessment Agent
    print("  Testing Risk Assessment Agent...")
    try:
        scored = score_alert(test_alert.copy())
        print(f"    ✅ Risk Agent: Score={scored.get('risk_score', 'N/A')}, Malicious={scored.get('is_malicious', 'N/A')}")
    except Exception as e:
        print(f"    ❌ Risk Agent Error: {e}")

def test_orchestrator():
    """Test the orchestrator agent."""
    print("\n🎯 Testing Orchestrator Agent...")
    
    # Create test alerts
    test_alerts = create_test_alerts()
    
    # Initialize orchestrator
    config = {
        "enable_context_analysis": True
    }
    orchestrator = OrchestratorAgent(config)
    
    # Process alerts
    print("  Processing test alerts...")
    enriched_alerts = []
    
    for i, alert in enumerate(test_alerts):
        print(f"    Processing alert {i+1}/{len(test_alerts)}: {alert['src_ip']}")
        enriched = orchestrator.process_alert(alert)
        enriched_alerts.append(enriched)
    
    # Save results
    os.makedirs("data/processed", exist_ok=True)
    with open("data/processed/test_enriched_alerts.jsonl", "w") as f:
        for alert in enriched_alerts:
            f.write(json.dumps(alert) + "\n")
    
    # Print statistics
    stats = orchestrator.get_statistics()
    print(f"\n  📊 Processing Statistics:")
    print(f"    Total Processed: {stats['total_processed']}")
    print(f"    Successful: {stats['successful_enrichments']}")
    print(f"    Failed: {stats['failed_enrichments']}")
    print(f"    Success Rate: {stats['success_rate_percent']}%")
    print(f"    High Risk: {stats['high_risk_alerts']}")
    
    return enriched_alerts

def test_evaluation():
    """Test the evaluation script."""
    print("\n📊 Testing Evaluation...")
    
    try:
        from scripts.evaluate_results import generate_report, print_report
        
        # Generate report using test data
        report = generate_report("data/raw/test_alerts.jsonl", "data/processed/test_enriched_alerts.jsonl")
        print_report(report)
        
    except Exception as e:
        print(f"    ❌ Evaluation Error: {e}")

def main():
    """Main test function."""
    print("🚀 SOC Alert Enrichment Pipeline - Test Suite")
    print("=" * 50)
    
    # Load environment variables
    load_dotenv()
    
    # Check if API keys are available
    vt_key = os.getenv("VT_API_KEY")
    abuse_key = os.getenv("ABUSE_API_KEY")
    
    if not vt_key or not abuse_key:
        print("⚠️  Warning: API keys not found in environment variables")
        print("   The threat intelligence enrichment will be limited")
        print("   Create a .env file with your API keys for full functionality")
    else:
        print("✅ API keys found - full functionality available")
    
    # Run tests
    test_individual_agents()
    enriched_alerts = test_orchestrator()
    test_evaluation()
    
    print("\n🎉 Test Suite Completed!")
    print("   Check the data/processed/ directory for results")
    
    # Show sample enriched alert
    if enriched_alerts:
        print("\n📄 Sample Enriched Alert:")
        sample = enriched_alerts[0]
        for key, value in sample.items():
            print(f"    {key}: {value}")

if __name__ == "__main__":
    main()
