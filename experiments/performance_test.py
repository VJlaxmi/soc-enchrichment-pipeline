#!/usr/bin/env python3
"""
Performance Test Script for SOC Alert Enrichment System

This script tests the performance characteristics of the enrichment system
under various load conditions and configurations.
"""

import sys
import os
import json
import time
import logging
import psutil
from datetime import datetime, timedelta
from typing import Dict, List, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import statistics

# Add the project root to the Python path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents import EnrichmentAgent, CorrelationAgent

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class PerformanceMonitor:
    """Monitor system performance during tests."""
    
    def __init__(self):
        self.start_time = None
        self.end_time = None
        self.cpu_samples = []
        self.memory_samples = []
        self.monitoring = False
    
    def start_monitoring(self):
        """Start performance monitoring."""
        self.start_time = time.time()
        self.monitoring = True
        self.cpu_samples = []
        self.memory_samples = []
    
    def stop_monitoring(self):
        """Stop performance monitoring."""
        self.end_time = time.time()
        self.monitoring = False
    
    def sample_performance(self):
        """Sample current performance metrics."""
        if self.monitoring:
            cpu_percent = psutil.cpu_percent()
            memory_percent = psutil.virtual_memory().percent
            self.cpu_samples.append(cpu_percent)
            self.memory_samples.append(memory_percent)
    
    def get_summary(self) -> Dict[str, Any]:
        """Get performance summary."""
        if not self.cpu_samples:
            return {}
        
        return {
            'duration_seconds': self.end_time - self.start_time if self.end_time else 0,
            'cpu_avg': statistics.mean(self.cpu_samples),
            'cpu_max': max(self.cpu_samples),
            'cpu_min': min(self.cpu_samples),
            'memory_avg': statistics.mean(self.memory_samples),
            'memory_max': max(self.memory_samples),
            'memory_min': min(self.memory_samples),
            'samples_count': len(self.cpu_samples)
        }


def create_test_alerts(count: int, pattern: str = 'random') -> List[Dict[str, Any]]:
    """Create test alerts for performance testing."""
    base_time = datetime.utcnow()
    alerts = []
    
    for i in range(count):
        if pattern == 'random':
            # Random pattern
            source_ip = f'192.168.1.{(i % 50) + 1}'
            dest_ip = f'10.0.0.{(i % 20) + 1}'
            event_type = ['suspicious_connection', 'port_scan', 'failed_login'][i % 3]
            severity = ['low', 'medium', 'high', 'critical'][i % 4]
        elif pattern == 'same_source':
            # Same source IP pattern
            source_ip = '203.0.113.100'
            dest_ip = f'10.0.0.{(i % 10) + 1}'
            event_type = 'suspicious_connection'
            severity = 'medium'
        elif pattern == 'port_scan':
            # Port scan pattern
            source_ip = f'192.168.1.{(i % 5) + 1}'
            dest_ip = '10.0.0.50'
            event_type = 'port_scan'
            severity = 'medium'
        else:
            # Default pattern
            source_ip = f'192.168.1.{(i % 10) + 1}'
            dest_ip = f'10.0.0.{(i % 5) + 1}'
            event_type = 'suspicious_connection'
            severity = 'medium'
        
        alert = {
            'id': f'perf_test_{i:06d}',
            'timestamp': (base_time - timedelta(minutes=i)).isoformat(),
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': 12345 + (i % 1000),
            'dest_port': 80 + (i % 100),
            'protocol': 'TCP',
            'event_type': event_type,
            'severity': severity,
            'description': f'Performance test alert {i}',
            'user': f'user_{i % 10}',
            'asset': f'asset_{i % 20}'
        }
        alerts.append(alert)
    
    return alerts


def create_test_config(parallel: bool = True, max_workers: int = 4) -> Dict[str, Any]:
    """Create test configuration."""
    return {
        'threat_intelligence': {
            'api_keys': {'test': 'mock_key'},
            'timeout': 5,
            'retry_attempts': 1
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
            'parallel_processing': parallel,
            'max_workers': max_workers,
            'batch_size': 50,
            'timeout_seconds': 60
        },
        'correlation': {
            'correlation_window_minutes': 60,
            'min_correlation_confidence': 0.5,
            'correlation_rules': []
        },
        'notification': {
            'default_recipients': {'default': 'test@company.com'},
            'notification_templates': []
        }
    }


def test_enrichment_performance(alert_count: int, parallel: bool = True, max_workers: int = 4) -> Dict[str, Any]:
    """Test enrichment performance with different configurations."""
    logger.info(f"Testing enrichment performance: {alert_count} alerts, parallel={parallel}, workers={max_workers}")
    
    # Create test configuration
    config = create_test_config(parallel, max_workers)
    enrichment_agent = EnrichmentAgent(config)
    
    # Create test alerts
    alerts = create_test_alerts(alert_count, 'random')
    
    # Monitor performance
    monitor = PerformanceMonitor()
    monitor.start_monitoring()
    
    # Run enrichment
    start_time = time.time()
    enriched_alerts = enrichment_agent.enrich_batch(alerts)
    end_time = time.time()
    
    monitor.stop_monitoring()
    
    # Calculate metrics
    processing_time = end_time - start_time
    alerts_per_second = len(alerts) / processing_time if processing_time > 0 else 0
    
    performance_summary = monitor.get_summary()
    
    results = {
        'alert_count': len(alerts),
        'enriched_count': len(enriched_alerts),
        'processing_time': processing_time,
        'alerts_per_second': alerts_per_second,
        'parallel_processing': parallel,
        'max_workers': max_workers,
        'performance_metrics': performance_summary
    }
    
    logger.info(f"Processed {len(alerts)} alerts in {processing_time:.2f} seconds")
    logger.info(f"Rate: {alerts_per_second:.2f} alerts/second")
    
    return results


def test_correlation_performance(alert_count: int) -> Dict[str, Any]:
    """Test correlation performance."""
    logger.info(f"Testing correlation performance: {alert_count} alerts")
    
    # Create test configuration
    config = create_test_config()
    correlation_agent = CorrelationAgent(config)
    
    # Create test alerts with correlation patterns
    alerts = create_test_alerts(alert_count, 'same_source')
    
    # Monitor performance
    monitor = PerformanceMonitor()
    monitor.start_monitoring()
    
    # Run correlation
    start_time = time.time()
    correlations = correlation_agent.correlate_alerts(alerts)
    end_time = time.time()
    
    monitor.stop_monitoring()
    
    # Calculate metrics
    processing_time = end_time - start_time
    alerts_per_second = len(alerts) / processing_time if processing_time > 0 else 0
    
    performance_summary = monitor.get_summary()
    
    results = {
        'alert_count': len(alerts),
        'correlation_count': len(correlations),
        'processing_time': processing_time,
        'alerts_per_second': alerts_per_second,
        'performance_metrics': performance_summary
    }
    
    logger.info(f"Processed {len(alerts)} alerts in {processing_time:.2f} seconds")
    logger.info(f"Found {len(correlations)} correlations")
    logger.info(f"Rate: {alerts_per_second:.2f} alerts/second")
    
    return results


def test_scalability():
    """Test system scalability with increasing load."""
    logger.info("Testing system scalability...")
    
    test_sizes = [10, 50, 100, 200, 500, 1000]
    results = []
    
    for size in test_sizes:
        logger.info(f"Testing with {size} alerts...")
        
        # Test sequential processing
        seq_result = test_enrichment_performance(size, parallel=False, max_workers=1)
        seq_result['test_type'] = 'sequential'
        results.append(seq_result)
        
        # Test parallel processing
        par_result = test_enrichment_performance(size, parallel=True, max_workers=4)
        par_result['test_type'] = 'parallel'
        results.append(par_result)
        
        # Test correlation
        corr_result = test_correlation_performance(size)
        corr_result['test_type'] = 'correlation'
        results.append(corr_result)
    
    return results


def test_worker_scaling():
    """Test performance with different worker counts."""
    logger.info("Testing worker scaling...")
    
    alert_count = 200
    worker_counts = [1, 2, 4, 8, 16]
    results = []
    
    for workers in worker_counts:
        logger.info(f"Testing with {workers} workers...")
        
        result = test_enrichment_performance(alert_count, parallel=True, max_workers=workers)
        result['test_type'] = 'worker_scaling'
        results.append(result)
    
    return results


def test_memory_usage():
    """Test memory usage patterns."""
    logger.info("Testing memory usage...")
    
    # Get initial memory usage
    initial_memory = psutil.virtual_memory().used / (1024 * 1024)  # MB
    
    # Test with different batch sizes
    batch_sizes = [10, 50, 100, 200, 500]
    results = []
    
    for batch_size in batch_sizes:
        logger.info(f"Testing batch size: {batch_size}")
        
        # Create configuration with specific batch size
        config = create_test_config(parallel=True, max_workers=4)
        config['enrichment']['batch_size'] = batch_size
        
        enrichment_agent = EnrichmentAgent(config)
        
        # Create test alerts
        alerts = create_test_alerts(batch_size, 'random')
        
        # Measure memory before processing
        memory_before = psutil.virtual_memory().used / (1024 * 1024)
        
        # Process alerts
        enriched_alerts = enrichment_agent.enrich_batch(alerts)
        
        # Measure memory after processing
        memory_after = psutil.virtual_memory().used / (1024 * 1024)
        
        memory_delta = memory_after - memory_before
        
        result = {
            'batch_size': batch_size,
            'alert_count': len(alerts),
            'memory_before_mb': memory_before,
            'memory_after_mb': memory_after,
            'memory_delta_mb': memory_delta,
            'memory_per_alert_mb': memory_delta / len(alerts) if len(alerts) > 0 else 0
        }
        
        results.append(result)
        
        logger.info(f"Memory delta: {memory_delta:.2f} MB ({memory_delta/len(alerts):.4f} MB/alert)")
    
    return results


def test_concurrent_processing():
    """Test concurrent processing capabilities."""
    logger.info("Testing concurrent processing...")
    
    def process_batch(batch_id: int, batch_size: int) -> Dict[str, Any]:
        """Process a batch of alerts."""
        config = create_test_config(parallel=True, max_workers=2)
        enrichment_agent = EnrichmentAgent(config)
        
        alerts = create_test_alerts(batch_size, 'random')
        
        start_time = time.time()
        enriched_alerts = enrichment_agent.enrich_batch(alerts)
        end_time = time.time()
        
        return {
            'batch_id': batch_id,
            'alert_count': len(alerts),
            'processing_time': end_time - start_time,
            'alerts_per_second': len(alerts) / (end_time - start_time)
        }
    
    # Test concurrent processing
    batch_sizes = [50, 100, 150, 200]
    num_batches = 4
    
    start_time = time.time()
    
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [
            executor.submit(process_batch, i, batch_sizes[i % len(batch_sizes)])
            for i in range(num_batches)
        ]
        
        results = []
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
    
    end_time = time.time()
    total_time = end_time - start_time
    
    total_alerts = sum(r['alert_count'] for r in results)
    total_processing_time = sum(r['processing_time'] for r in results)
    
    concurrent_result = {
        'num_batches': num_batches,
        'total_alerts': total_alerts,
        'total_time': total_time,
        'total_processing_time': total_processing_time,
        'concurrency_efficiency': total_processing_time / total_time if total_time > 0 else 0,
        'overall_rate': total_alerts / total_time if total_time > 0 else 0,
        'batch_results': results
    }
    
    logger.info(f"Processed {total_alerts} alerts in {total_time:.2f} seconds")
    logger.info(f"Concurrency efficiency: {concurrent_result['concurrency_efficiency']:.2f}")
    
    return concurrent_result


def main():
    """Main performance test function."""
    logger.info("Starting Performance Tests")
    logger.info("=" * 50)
    
    all_results = {}
    
    try:
        # Test scalability
        logger.info("Running scalability tests...")
        scalability_results = test_scalability()
        all_results['scalability'] = scalability_results
        logger.info("✓ Scalability tests completed")
        
        # Test worker scaling
        logger.info("Running worker scaling tests...")
        worker_results = test_worker_scaling()
        all_results['worker_scaling'] = worker_results
        logger.info("✓ Worker scaling tests completed")
        
        # Test memory usage
        logger.info("Running memory usage tests...")
        memory_results = test_memory_usage()
        all_results['memory_usage'] = memory_results
        logger.info("✓ Memory usage tests completed")
        
        # Test concurrent processing
        logger.info("Running concurrent processing tests...")
        concurrent_results = test_concurrent_processing()
        all_results['concurrent_processing'] = concurrent_results
        logger.info("✓ Concurrent processing tests completed")
        
        logger.info("=" * 50)
        logger.info("All performance tests completed successfully!")
        
        # Save results
        all_results['test_timestamp'] = datetime.utcnow().isoformat()
        all_results['system_info'] = {
            'cpu_count': psutil.cpu_count(),
            'memory_total_gb': psutil.virtual_memory().total / (1024**3),
            'python_version': sys.version
        }
        
        with open('performance_test_results.json', 'w') as f:
            json.dump(all_results, f, indent=2, default=str)
        
        logger.info("Performance test results saved to performance_test_results.json")
        
        # Print summary
        print("\n" + "="*50)
        print("PERFORMANCE TEST SUMMARY")
        print("="*50)
        
        # Scalability summary
        if 'scalability' in all_results:
            print("\nScalability Results:")
            for result in all_results['scalability']:
                if result['test_type'] == 'parallel':
                    print(f"  {result['alert_count']} alerts: {result['alerts_per_second']:.2f} alerts/sec")
        
        # Worker scaling summary
        if 'worker_scaling' in all_results:
            print("\nWorker Scaling Results:")
            for result in all_results['worker_scaling']:
                print(f"  {result['max_workers']} workers: {result['alerts_per_second']:.2f} alerts/sec")
        
        # Memory usage summary
        if 'memory_usage' in all_results:
            print("\nMemory Usage Results:")
            for result in all_results['memory_usage']:
                print(f"  Batch size {result['batch_size']}: {result['memory_per_alert_mb']:.4f} MB/alert")
        
    except Exception as e:
        logger.error(f"Performance test failed with error: {str(e)}")
        raise


if __name__ == "__main__":
    main()
