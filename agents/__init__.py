"""
Multi-Agent SOC Alert Enrichment System

This package contains various agents for processing and enriching SOC alerts.
"""

# Import functions directly (not all agents are classes)
from .threat_intelligence_agent import enrich_alert
from .risk_assessment_agent import score_alert

# Import classes where they exist
try:
    from .context_analysis_agent import ContextAnalysisAgent
except ImportError:
    ContextAnalysisAgent = None

try:
    from .correlation_agent import CorrelationAgent
except ImportError:
    CorrelationAgent = None

try:
    from .notification_agent import NotificationAgent
except ImportError:
    NotificationAgent = None

__all__ = [
    'enrich_alert',
    'score_alert',
    'ContextAnalysisAgent', 
    'CorrelationAgent',
    'NotificationAgent'
]

# Example usage:
