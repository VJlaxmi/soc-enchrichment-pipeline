"""
Correlation Agent

This agent identifies relationships and correlations between SOC alerts
to detect patterns, campaigns, and potential attack sequences.
"""

import logging
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class CorrelationRule:
    """Data structure for correlation rules."""
    rule_id: str
    name: str
    description: str
    conditions: List[Dict[str, Any]]
    action: str
    priority: int
    enabled: bool


@dataclass
class CorrelationResult:
    """Data structure for correlation results."""
    correlation_id: str
    rule_id: str
    alert_ids: List[str]
    confidence: float
    description: str
    timestamp: datetime
    metadata: Dict[str, Any]


class CorrelationAgent:
    """
    Agent responsible for correlating SOC alerts to identify patterns and relationships.
    
    This agent analyzes alerts to find correlations based on various criteria such as
    source IPs, attack patterns, time windows, and other attributes.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize the Correlation Agent.
        
        Args:
            config: Configuration dictionary containing correlation rules and settings
        """
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        
        # Load correlation rules
        self.correlation_rules = self._load_correlation_rules()
        
        # Correlation settings
        self.correlation_window = timedelta(
            minutes=config.get('correlation_window_minutes', 60)
        )
        self.min_correlation_confidence = config.get('min_correlation_confidence', 0.7)
        
    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> List[CorrelationResult]:
        """
        Correlate a list of alerts to identify patterns and relationships.
        
        Args:
            alerts: List of SOC alert data to correlate
            
        Returns:
            List of correlation results
        """
        self.logger.info(f"Starting correlation analysis for {len(alerts)} alerts")
        
        correlation_results = []
        
        # Group alerts by time windows
        time_groups = self._group_alerts_by_time(alerts)
        
        # Apply correlation rules to each time group
        for time_group in time_groups:
            group_correlations = self._apply_correlation_rules(time_group)
            correlation_results.extend(group_correlations)
        
        # Filter results by confidence threshold
        filtered_results = [
            result for result in correlation_results 
            if result.confidence >= self.min_correlation_confidence
        ]
        
        self.logger.info(f"Found {len(filtered_results)} correlations")
        
        return filtered_results
    
    def _load_correlation_rules(self) -> List[CorrelationRule]:
        """Load correlation rules from configuration."""
        rules_config = self.config.get('correlation_rules', [])
        
        rules = []
        for rule_config in rules_config:
            rule = CorrelationRule(
                rule_id=rule_config.get('id', ''),
                name=rule_config.get('name', ''),
                description=rule_config.get('description', ''),
                conditions=rule_config.get('conditions', []),
                action=rule_config.get('action', ''),
                priority=rule_config.get('priority', 1),
                enabled=rule_config.get('enabled', True)
            )
            rules.append(rule)
        
        # Add default rules if none configured
        if not rules:
            rules = self._get_default_correlation_rules()
        
        return rules
    
    def _get_default_correlation_rules(self) -> List[CorrelationRule]:
        """Get default correlation rules."""
        return [
            CorrelationRule(
                rule_id='same_source_ip',
                name='Same Source IP',
                description='Correlate alerts from the same source IP',
                conditions=[
                    {'field': 'source_ip', 'operator': 'equals', 'value': None}
                ],
                action='group',
                priority=1,
                enabled=True
            ),
            CorrelationRule(
                rule_id='port_scan_pattern',
                name='Port Scan Pattern',
                description='Detect port scanning patterns',
                conditions=[
                    {'field': 'event_type', 'operator': 'equals', 'value': 'port_scan'},
                    {'field': 'count', 'operator': 'greater_than', 'value': 10}
                ],
                action='escalate',
                priority=2,
                enabled=True
            ),
            CorrelationRule(
                rule_id='brute_force_pattern',
                name='Brute Force Pattern',
                description='Detect brute force attack patterns',
                conditions=[
                    {'field': 'event_type', 'operator': 'equals', 'value': 'failed_login'},
                    {'field': 'count', 'operator': 'greater_than', 'value': 5}
                ],
                action='escalate',
                priority=3,
                enabled=True
            )
        ]
    
    def _group_alerts_by_time(self, alerts: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        """
        Group alerts by time windows for correlation analysis.
        
        Args:
            alerts: List of alerts to group
            
        Returns:
            List of alert groups
        """
        if not alerts:
            return []
        
        # Sort alerts by timestamp
        sorted_alerts = sorted(alerts, key=lambda x: x.get('timestamp', ''))
        
        groups = []
        current_group = [sorted_alerts[0]]
        current_time = self._parse_timestamp(sorted_alerts[0].get('timestamp', ''))
        
        for alert in sorted_alerts[1:]:
            alert_time = self._parse_timestamp(alert.get('timestamp', ''))
            
            # If alert is within correlation window, add to current group
            if alert_time - current_time <= self.correlation_window:
                current_group.append(alert)
            else:
                # Start new group
                if len(current_group) > 1:  # Only include groups with multiple alerts
                    groups.append(current_group)
                current_group = [alert]
                current_time = alert_time
        
        # Add the last group if it has multiple alerts
        if len(current_group) > 1:
            groups.append(current_group)
        
        return groups
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse timestamp string to datetime object."""
        try:
            if 'T' in timestamp_str:
                return datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            else:
                return datetime.fromisoformat(timestamp_str)
        except:
            return datetime.utcnow()
    
    def _apply_correlation_rules(self, alert_group: List[Dict[str, Any]]) -> List[CorrelationResult]:
        """
        Apply correlation rules to a group of alerts.
        
        Args:
            alert_group: Group of alerts to analyze
            
        Returns:
            List of correlation results
        """
        results = []
        
        for rule in self.correlation_rules:
            if not rule.enabled:
                continue
                
            try:
                correlation = self._evaluate_correlation_rule(rule, alert_group)
                if correlation:
                    results.append(correlation)
            except Exception as e:
                self.logger.error(f"Error evaluating rule {rule.rule_id}: {str(e)}")
        
        return results
    
    def _evaluate_correlation_rule(self, rule: CorrelationRule, alert_group: List[Dict[str, Any]]) -> Optional[CorrelationResult]:
        """
        Evaluate a specific correlation rule against a group of alerts.
        
        Args:
            rule: The correlation rule to evaluate
            alert_group: Group of alerts to analyze
            
        Returns:
            CorrelationResult if rule matches, None otherwise
        """
        if rule.rule_id == 'same_source_ip':
            return self._correlate_same_source_ip(rule, alert_group)
        elif rule.rule_id == 'port_scan_pattern':
            return self._correlate_port_scan_pattern(rule, alert_group)
        elif rule.rule_id == 'brute_force_pattern':
            return self._correlate_brute_force_pattern(rule, alert_group)
        else:
            # Generic rule evaluation
            return self._evaluate_generic_rule(rule, alert_group)
    
    def _correlate_same_source_ip(self, rule: CorrelationRule, alert_group: List[Dict[str, Any]]) -> Optional[CorrelationResult]:
        """Correlate alerts from the same source IP."""
        ip_groups = defaultdict(list)
        
        for alert in alert_group:
            source_ip = alert.get('source_ip')
            if source_ip:
                ip_groups[source_ip].append(alert)
        
        # Find IPs with multiple alerts
        for ip, ip_alerts in ip_groups.items():
            if len(ip_alerts) > 1:
                return CorrelationResult(
                    correlation_id=f"same_ip_{ip}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}",
                    rule_id=rule.rule_id,
                    alert_ids=[alert.get('id', '') for alert in ip_alerts],
                    confidence=min(1.0, len(ip_alerts) * 0.2),
                    description=f"Multiple alerts from source IP {ip}",
                    timestamp=datetime.utcnow(),
                    metadata={'source_ip': ip, 'alert_count': len(ip_alerts)}
                )
        
        return None
    
    def _correlate_port_scan_pattern(self, rule: CorrelationRule, alert_group: List[Dict[str, Any]]) -> Optional[CorrelationResult]:
        """Correlate port scan patterns."""
        port_scan_alerts = [
            alert for alert in alert_group 
            if alert.get('event_type') == 'port_scan'
        ]
        
        if len(port_scan_alerts) >= 10:
            return CorrelationResult(
                correlation_id=f"port_scan_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}",
                rule_id=rule.rule_id,
                alert_ids=[alert.get('id', '') for alert in port_scan_alerts],
                confidence=min(1.0, len(port_scan_alerts) / 20.0),
                description=f"Port scan pattern detected with {len(port_scan_alerts)} alerts",
                timestamp=datetime.utcnow(),
                metadata={'alert_count': len(port_scan_alerts), 'pattern_type': 'port_scan'}
            )
        
        return None
    
    def _correlate_brute_force_pattern(self, rule: CorrelationRule, alert_group: List[Dict[str, Any]]) -> Optional[CorrelationResult]:
        """Correlate brute force attack patterns."""
        brute_force_alerts = [
            alert for alert in alert_group 
            if alert.get('event_type') == 'failed_login'
        ]
        
        if len(brute_force_alerts) >= 5:
            return CorrelationResult(
                correlation_id=f"brute_force_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}",
                rule_id=rule.rule_id,
                alert_ids=[alert.get('id', '') for alert in brute_force_alerts],
                confidence=min(1.0, len(brute_force_alerts) / 10.0),
                description=f"Brute force pattern detected with {len(brute_force_alerts)} failed login attempts",
                timestamp=datetime.utcnow(),
                metadata={'alert_count': len(brute_force_alerts), 'pattern_type': 'brute_force'}
            )
        
        return None
    
    def _evaluate_generic_rule(self, rule: CorrelationRule, alert_group: List[Dict[str, Any]]) -> Optional[CorrelationResult]:
        """Evaluate generic correlation rules."""
        # Placeholder implementation for generic rule evaluation
        # This would evaluate the rule conditions against the alert group
        return None
