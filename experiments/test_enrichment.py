#!/usr/bin/env python3
"""
Test script for SOC Alert Enrichment System

This script demonstrates basic functionality of the enrichment system
and can be used for testing and validation.
"""

import sys
import os
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any

# Add the project root to the Python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents import EnrichmentAgent, CorrelationAgent, NotificationAgent

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def create_sample_alerts() -> List[Dict[str, Any]]:
    """Create sample SOC alerts for testing."""
    base_time = datetime.utcnow()
    
    alerts = [
        {
            'id': 'alert_001',
            'timestamp': (base_time - timedelta(minutes=30)).isoformat(),
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.0.50',
            'source_port': 12345,
            'dest_port': 80,
            'protocol': 'TCP',
            'event_type': 'suspicious_connection',
            'severity': 'high',
            'description': 'Suspicious connection from external IP',
            'user': 'admin',
            'asset': 'web_server_01'
        },
        {
            'id': 'alert_002',
            'timestamp': (base_time - timedelta(minutes=25)).isoformat(),
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.0.51',
            'source_port': 12346,
            'dest_port': 443,
            'protocol': 'TCP',
            'event_type': 'suspicious_connection',
            'severity': 'medium',
            'description': 'Another connection from same external IP',
            'user': 'admin',
            'asset': 'web_server_02'
        },
        {
            'id': 'alert_003',
            'timestamp': (base_time - timedelta(minutes=20)).isoformat(),
            'source_ip': '10.0.0.100',
            'dest_ip': '10.0.0.50',
            'source_port': 22,
            'dest_port': 22,
            'protocol': 'TCP',
            'event_type': 'failed_login',
            'severity': 'high',
            'description': 'Multiple failed SSH login attempts',
            'user': 'root',
            'asset': 'web_server_01'
        },
        {
            'id': 'alert_004',
            'timestamp': (base_time - timedelta(minutes=15)).isoformat(),
            'source_ip': '10.0.0.100',
            'dest_ip': '10.0.0.50',
            'source_port': 22,
            'dest_port': 22,
            'protocol': 'TCP',
            'event_type': 'failed_login',
            'severity': 'high',
            'description': 'Continued failed SSH login attempts',
            'user': 'root',
            'asset': 'web_server_01'
        },
        {
            'id': 'alert_005',
            'timestamp': (base_time - timedelta(minutes=10)).isoformat(),
            'source_ip': '203.0.113.50',
            'dest_ip': '10.0.0.100',
            'source_port': 80,
            'dest_port': 80,
            'protocol': 'TCP',
            'event_type': 'port_scan',
            'severity': 'medium',
            'description': 'Port scan detected on web server',
            'user': None,
            'asset': 'web_server_03'
        }
    ]
    
    return alerts


def create_test_config() -> Dict[str, Any]:
    """Create test configuration."""
    return {
        'threat_intelligence': {
            'api_keys': {
                'virustotal': 'test_key',
                'shodan': 'test_key',
                'abuseipdb': 'test_key'
            },
            'timeout': 10,
            'retry_attempts': 2
        },
        'context_analysis': {
            'historical_window_days': 7,
            'network_analysis': True,
            'user_behavior_analysis': True
        },
        'risk_assessment': {
            'risk_thresholds': {
                'critical': 0.9,
                'high': 0.7,
                'medium': 0.5,
                'low': 0.3
            }
        },
        'enrichment': {
            'parallel_processing': False,  # Use sequential for testing
            'max_workers': 2,
            'batch_size': 10,
            'timeout_seconds': 60
        },
        'correlation': {
            'correlation_window_minutes': 60,
            'min_correlation_confidence': 0.5,
            'correlation_rules': []
        },
        'notification': {
            'default_recipients': {
                'critical': 'security@company.com',
                'high': 'security@company.com',
                'medium': 'soc@company.com',
                'low': 'soc@company.com',
                'default': 'admin@company.com'
            },
            'notification_templates': []
        }
    }


def test_single_alert_enrichment():
    """Test enrichment of a single alert."""
    logger.info("Testing single alert enrichment...")
    
    config = create_test_config()
    enrichment_agent = EnrichmentAgent(config)
    
    # Create a single test alert
    alert = create_sample_alerts()[0]
    
    # Enrich the alert
    enriched_alert = enrichment_agent.enrich_alert(alert)
    
    # Display results
    logger.info(f"Original alert ID: {alert['id']}")
    logger.info(f"Enriched alert keys: {list(enriched_alert.keys())}")
    
    if 'threat_intelligence' in enriched_alert:
        logger.info(f"Threat intelligence data: {len(enriched_alert['threat_intelligence'])} items")
    
    if 'context_analysis' in enriched_alert:
        logger.info(f"Context analysis data: {len(enriched_alert['context_analysis'])} items")
    
    if 'risk_assessment' in enriched_alert:
        risk_level = enriched_alert['risk_assessment'].get('overall_risk', 'unknown')
        risk_score = enriched_alert['risk_assessment'].get('risk_score', 0.0)
        logger.info(f"Risk assessment: {risk_level} (score: {risk_score:.2f})")
    
    return enriched_alert


def test_batch_enrichment():
    """Test batch enrichment of multiple alerts."""
    logger.info("Testing batch alert enrichment...")
    
    config = create_test_config()
    enrichment_agent = EnrichmentAgent(config)
    
    # Create sample alerts
    alerts = create_sample_alerts()
    
    # Enrich all alerts
    enriched_alerts = enrichment_agent.enrich_batch(alerts)
    
    logger.info(f"Processed {len(enriched_alerts)} alerts")
    
    # Display summary
    risk_levels = {}
    for alert in enriched_alerts:
        if 'risk_assessment' in alert:
            risk_level = alert['risk_assessment'].get('overall_risk', 'unknown')
            risk_levels[risk_level] = risk_levels.get(risk_level, 0) + 1
    
    logger.info(f"Risk level distribution: {risk_levels}")
    
    return enriched_alerts


def test_correlation_analysis():
    """Test correlation analysis."""
    logger.info("Testing correlation analysis...")
    
    config = create_test_config()
    correlation_agent = CorrelationAgent(config)
    
    # Create sample alerts
    alerts = create_sample_alerts()
    
    # Run correlation analysis
    correlations = correlation_agent.correlate_alerts(alerts)
    
    logger.info(f"Found {len(correlations)} correlations")
    
    for correlation in correlations:
        logger.info(f"Correlation: {correlation.correlation_id}")
        logger.info(f"  Rule: {correlation.rule_id}")
        logger.info(f"  Alerts: {correlation.alert_ids}")
        logger.info(f"  Confidence: {correlation.confidence:.2f}")
        logger.info(f"  Description: {correlation.description}")
    
    return correlations


def test_notification_system():
    """Test notification system."""
    logger.info("Testing notification system...")
    
    config = create_test_config()
    notification_agent = NotificationAgent(config)
    
    # Create a test alert
    alert = create_sample_alerts()[0]
    
    # Send notifications
    notifications = notification_agent.send_alert_notification(alert)
    
    logger.info(f"Sent {len(notifications)} notifications")
    
    for notification in notifications:
        logger.info(f"Notification: {notification.notification_id}")
        logger.info(f"  Channel: {notification.channel.value}")
        logger.info(f"  Priority: {notification.priority.value}")
        logger.info(f"  Subject: {notification.subject}")
    
    return notifications


def main():
    """Main test function."""
    logger.info("Starting SOC Alert Enrichment System Tests")
    logger.info("=" * 50)
    
    try:
        # Test single alert enrichment
        enriched_alert = test_single_alert_enrichment()
        logger.info("✓ Single alert enrichment test passed")
        
        # Test batch enrichment
        enriched_alerts = test_batch_enrichment()
        logger.info("✓ Batch enrichment test passed")
        
        # Test correlation analysis
        correlations = test_correlation_analysis()
        logger.info("✓ Correlation analysis test passed")
        
        # Test notification system
        notifications = test_notification_system()
        logger.info("✓ Notification system test passed")
        
        logger.info("=" * 50)
        logger.info("All tests completed successfully!")
        
        # Save results to file
        results = {
            'enriched_alert': enriched_alert,
            'enriched_alerts_count': len(enriched_alerts),
            'correlations_count': len(correlations),
            'notifications_count': len(notifications),
            'test_timestamp': datetime.utcnow().isoformat()
        }
        
        with open('test_results.json', 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        logger.info("Test results saved to test_results.json")
        
    except Exception as e:
        logger.error(f"Test failed with error: {str(e)}")
        raise


if __name__ == "__main__":
    main()
