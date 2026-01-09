#!/usr/bin/env python3
"""
Correlation Analysis Test Script

This script tests the correlation agent functionality with various
alert patterns and scenarios.
"""

import sys
import os
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any

# Add the project root to the Python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents import CorrelationAgent

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def create_port_scan_alerts() -> List[Dict[str, Any]]:
    """Create alerts that simulate a port scan attack."""
    base_time = datetime.utcnow()
    alerts = []
    
    # Simulate port scan from single IP
    source_ip = '203.0.113.100'
    dest_ip = '10.0.0.50'
    
    ports = [22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389, 5432, 3306]
    
    for i, port in enumerate(ports):
        alert = {
            'id': f'port_scan_{i+1:03d}',
            'timestamp': (base_time - timedelta(minutes=30-i)).isoformat(),
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': 12345 + i,
            'dest_port': port,
            'protocol': 'TCP',
            'event_type': 'port_scan',
            'severity': 'medium',
            'description': f'Port scan attempt on port {port}',
            'user': None,
            'asset': 'web_server_01'
        }
        alerts.append(alert)
    
    return alerts


def create_brute_force_alerts() -> List[Dict[str, Any]]:
    """Create alerts that simulate a brute force attack."""
    base_time = datetime.utcnow()
    alerts = []
    
    # Simulate brute force attack
    source_ip = '10.0.0.200'
    dest_ip = '10.0.0.50'
    usernames = ['admin', 'root', 'administrator', 'user', 'test']
    
    for i in range(15):  # 15 failed attempts
        alert = {
            'id': f'brute_force_{i+1:03d}',
            'timestamp': (base_time - timedelta(minutes=20-i)).isoformat(),
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': 22,
            'dest_port': 22,
            'protocol': 'TCP',
            'event_type': 'failed_login',
            'severity': 'high',
            'description': f'Failed SSH login attempt for user {usernames[i % len(usernames)]}',
            'user': usernames[i % len(usernames)],
            'asset': 'web_server_01'
        }
        alerts.append(alert)
    
    return alerts


def create_mixed_attack_alerts() -> List[Dict[str, Any]]:
    """Create a mix of different attack patterns."""
    base_time = datetime.utcnow()
    alerts = []
    
    # Multiple source IPs targeting same destination
    source_ips = ['203.0.113.10', '203.0.113.11', '203.0.113.12']
    dest_ip = '10.0.0.100'
    
    for i, source_ip in enumerate(source_ips):
        # Each IP makes multiple connection attempts
        for j in range(5):
            alert = {
                'id': f'mixed_attack_{i*5+j+1:03d}',
                'timestamp': (base_time - timedelta(minutes=15-j)).isoformat(),
                'source_ip': source_ip,
                'dest_ip': dest_ip,
                'source_port': 12345 + j,
                'dest_port': 80 + j,
                'protocol': 'TCP',
                'event_type': 'suspicious_connection',
                'severity': 'medium',
                'description': f'Suspicious connection from {source_ip}',
                'user': None,
                'asset': 'web_server_02'
            }
            alerts.append(alert)
    
    return alerts


def create_temporal_correlation_alerts() -> List[Dict[str, Any]]:
    """Create alerts that should correlate based on timing."""
    base_time = datetime.utcnow()
    alerts = []
    
    # Same source IP, different times but within correlation window
    source_ip = '192.168.1.50'
    
    # First batch of alerts
    for i in range(3):
        alert = {
            'id': f'temporal_1_{i+1:03d}',
            'timestamp': (base_time - timedelta(minutes=45-i)).isoformat(),
            'source_ip': source_ip,
            'dest_ip': f'10.0.0.{50+i}',
            'source_port': 12345 + i,
            'dest_port': 80,
            'protocol': 'TCP',
            'event_type': 'suspicious_connection',
            'severity': 'medium',
            'description': f'First batch alert {i+1}',
            'user': None,
            'asset': f'web_server_{50+i}'
        }
        alerts.append(alert)
    
    # Second batch of alerts (should not correlate with first batch)
    for i in range(2):
        alert = {
            'id': f'temporal_2_{i+1:03d}',
            'timestamp': (base_time - timedelta(minutes=5-i)).isoformat(),
            'source_ip': source_ip,
            'dest_ip': f'10.0.0.{60+i}',
            'source_port': 12350 + i,
            'dest_port': 443,
            'protocol': 'TCP',
            'event_type': 'suspicious_connection',
            'severity': 'high',
            'description': f'Second batch alert {i+1}',
            'user': None,
            'asset': f'web_server_{60+i}'
        }
        alerts.append(alert)
    
    return alerts


def test_correlation_scenarios():
    """Test different correlation scenarios."""
    logger.info("Testing correlation scenarios...")
    
    # Create correlation agent with test config
    config = {
        'correlation': {
            'correlation_window_minutes': 60,
            'min_correlation_confidence': 0.5,
            'correlation_rules': []
        }
    }
    
    correlation_agent = CorrelationAgent(config)
    
    # Test scenarios
    scenarios = [
        ('Port Scan Pattern', create_port_scan_alerts()),
        ('Brute Force Pattern', create_brute_force_alerts()),
        ('Mixed Attack Pattern', create_mixed_attack_alerts()),
        ('Temporal Correlation', create_temporal_correlation_alerts())
    ]
    
    all_results = {}
    
    for scenario_name, alerts in scenarios:
        logger.info(f"\n--- Testing {scenario_name} ---")
        logger.info(f"Number of alerts: {len(alerts)}")
        
        # Run correlation analysis
        correlations = correlation_agent.correlate_alerts(alerts)
        
        logger.info(f"Found {len(correlations)} correlations")
        
        # Display results
        for i, correlation in enumerate(correlations):
            logger.info(f"  Correlation {i+1}:")
            logger.info(f"    ID: {correlation.correlation_id}")
            logger.info(f"    Rule: {correlation.rule_id}")
            logger.info(f"    Alerts: {correlation.alert_ids}")
            logger.info(f"    Confidence: {correlation.confidence:.2f}")
            logger.info(f"    Description: {correlation.description}")
        
        all_results[scenario_name] = {
            'alert_count': len(alerts),
            'correlation_count': len(correlations),
            'correlations': [
                {
                    'id': c.correlation_id,
                    'rule_id': c.rule_id,
                    'alert_ids': c.alert_ids,
                    'confidence': c.confidence,
                    'description': c.description
                } for c in correlations
            ]
        }
    
    return all_results


def test_correlation_rules():
    """Test specific correlation rules."""
    logger.info("Testing correlation rules...")
    
    # Create custom correlation rules
    config = {
        'correlation': {
            'correlation_window_minutes': 60,
            'min_correlation_confidence': 0.3,
            'correlation_rules': [
                {
                    'id': 'same_source_ip',
                    'name': 'Same Source IP',
                    'description': 'Correlate alerts from the same source IP',
                    'enabled': True,
                    'priority': 1,
                    'conditions': [
                        {'field': 'source_ip', 'operator': 'equals', 'value': None}
                    ]
                },
                {
                    'id': 'port_scan_pattern',
                    'name': 'Port Scan Pattern',
                    'description': 'Detect port scanning patterns',
                    'enabled': True,
                    'priority': 2,
                    'conditions': [
                        {'field': 'event_type', 'operator': 'equals', 'value': 'port_scan'},
                        {'field': 'count', 'operator': 'greater_than', 'value': 5}
                    ]
                },
                {
                    'id': 'brute_force_pattern',
                    'name': 'Brute Force Pattern',
                    'description': 'Detect brute force attack patterns',
                    'enabled': True,
                    'priority': 3,
                    'conditions': [
                        {'field': 'event_type', 'operator': 'equals', 'value': 'failed_login'},
                        {'field': 'count', 'operator': 'greater_than', 'value': 3}
                    ]
                }
            ]
        }
    }
    
    correlation_agent = CorrelationAgent(config)
    
    # Test with port scan alerts
    port_scan_alerts = create_port_scan_alerts()
    correlations = correlation_agent.correlate_alerts(port_scan_alerts)
    
    logger.info(f"Port scan correlation test: {len(correlations)} correlations found")
    
    # Test with brute force alerts
    brute_force_alerts = create_brute_force_alerts()
    correlations = correlation_agent.correlate_alerts(brute_force_alerts)
    
    logger.info(f"Brute force correlation test: {len(correlations)} correlations found")
    
    return correlations


def test_correlation_performance():
    """Test correlation performance with large datasets."""
    logger.info("Testing correlation performance...")
    
    config = {
        'correlation': {
            'correlation_window_minutes': 60,
            'min_correlation_confidence': 0.5,
            'correlation_rules': []
        }
    }
    
    correlation_agent = CorrelationAgent(config)
    
    # Create large dataset
    large_alerts = []
    base_time = datetime.utcnow()
    
    # Generate 1000 alerts with various patterns
    for i in range(1000):
        alert = {
            'id': f'perf_test_{i:04d}',
            'timestamp': (base_time - timedelta(minutes=i)).isoformat(),
            'source_ip': f'192.168.1.{(i % 50) + 1}',
            'dest_ip': f'10.0.0.{(i % 20) + 1}',
            'source_port': 12345 + (i % 100),
            'dest_port': 80 + (i % 10),
            'protocol': 'TCP',
            'event_type': 'suspicious_connection' if i % 3 == 0 else 'port_scan',
            'severity': 'medium',
            'description': f'Performance test alert {i}',
            'user': None,
            'asset': f'web_server_{(i % 10) + 1}'
        }
        large_alerts.append(alert)
    
    # Measure correlation time
    import time
    start_time = time.time()
    correlations = correlation_agent.correlate_alerts(large_alerts)
    end_time = time.time()
    
    processing_time = end_time - start_time
    
    logger.info(f"Processed {len(large_alerts)} alerts in {processing_time:.2f} seconds")
    logger.info(f"Found {len(correlations)} correlations")
    logger.info(f"Processing rate: {len(large_alerts)/processing_time:.2f} alerts/second")
    
    return {
        'alert_count': len(large_alerts),
        'correlation_count': len(correlations),
        'processing_time': processing_time,
        'processing_rate': len(large_alerts)/processing_time
    }


def main():
    """Main test function."""
    logger.info("Starting Correlation Analysis Tests")
    logger.info("=" * 50)
    
    try:
        # Test correlation scenarios
        scenario_results = test_correlation_scenarios()
        logger.info("✓ Correlation scenarios test passed")
        
        # Test correlation rules
        rule_results = test_correlation_rules()
        logger.info("✓ Correlation rules test passed")
        
        # Test performance
        performance_results = test_correlation_performance()
        logger.info("✓ Correlation performance test passed")
        
        logger.info("=" * 50)
        logger.info("All correlation tests completed successfully!")
        
        # Save results
        results = {
            'scenario_results': scenario_results,
            'rule_results_count': len(rule_results),
            'performance_results': performance_results,
            'test_timestamp': datetime.utcnow().isoformat()
        }
        
        with open('correlation_test_results.json', 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        logger.info("Correlation test results saved to correlation_test_results.json")
        
    except Exception as e:
        logger.error(f"Correlation test failed with error: {str(e)}")
        raise


if __name__ == "__main__":
    main()
