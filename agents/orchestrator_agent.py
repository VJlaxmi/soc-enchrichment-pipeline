"""
Orchestrator Agent

This agent coordinates all other agents in the SOC alert enrichment pipeline.
It manages the workflow, handles agent communication, and ensures proper data flow.
"""

import json
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
import pandas as pd

from .threat_intelligence_agent import enrich_alert
from .risk_assessment_agent import score_alert
from .context_analysis_agent import ContextAnalysisAgent

logger = logging.getLogger(__name__)

class OrchestratorAgent:
    """
    Main orchestrator that coordinates all enrichment agents.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialize the orchestrator with configuration.
        
        Args:
            config: Configuration dictionary for the orchestrator
        """
        self.config = config or {}
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        
        # Initialize context analysis agent
        self.context_agent = ContextAnalysisAgent(self.config)
        
        # Processing statistics
        self.stats = {
            "total_processed": 0,
            "successful_enrichments": 0,
            "failed_enrichments": 0,
            "high_risk_alerts": 0,
            "low_risk_alerts": 0
        }
    
    def process_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a single alert through the complete enrichment pipeline.
        
        Args:
            alert_data: Raw alert data to process
            
        Returns:
            Enriched alert data with all agent contributions
        """
        self.logger.info(f"Processing alert: {alert_data.get('src_ip', 'unknown')}")
        
        try:
            # Step 1: Threat Intelligence Enrichment
            self.logger.debug("Step 1: Threat Intelligence Enrichment")
            enriched_alert = enrich_alert(alert_data)
            
            # Step 2: Risk Assessment
            self.logger.debug("Step 2: Risk Assessment")
            enriched_alert = score_alert(enriched_alert)
            
            # Step 3: Context Analysis (if enabled)
            if self.config.get("enable_context_analysis", True):
                self.logger.debug("Step 3: Context Analysis")
                enriched_alert = self.context_agent.analyze_context(enriched_alert)
            
            # Step 4: Add orchestration metadata
            enriched_alert["orchestration_timestamp"] = datetime.utcnow().isoformat()
            enriched_alert["pipeline_version"] = "1.0.0"
            enriched_alert["agents_used"] = ["threat_intelligence", "risk_assessment", "context_analysis"]
            
            # Update statistics
            self.stats["total_processed"] += 1
            self.stats["successful_enrichments"] += 1
            
            if enriched_alert.get("risk_score", 0) > 50:
                self.stats["high_risk_alerts"] += 1
            else:
                self.stats["low_risk_alerts"] += 1
            
            return enriched_alert
            
        except Exception as e:
            self.logger.error(f"Failed to process alert: {str(e)}")
            self.stats["failed_enrichments"] += 1
            
            # Return error alert
            error_alert = alert_data.copy()
            error_alert["processing_error"] = str(e)
            error_alert["orchestration_timestamp"] = datetime.utcnow().isoformat()
            return error_alert
    
    def process_batch(self, alerts: List[Dict[str, Any]], batch_size: int = 100) -> List[Dict[str, Any]]:
        """
        Process a batch of alerts.
        
        Args:
            alerts: List of alert data to process
            batch_size: Number of alerts to process in each batch
            
        Returns:
            List of enriched alerts
        """
        self.logger.info(f"Processing batch of {len(alerts)} alerts")
        
        enriched_alerts = []
        
        for i in range(0, len(alerts), batch_size):
            batch = alerts[i:i + batch_size]
            self.logger.info(f"Processing batch {i//batch_size + 1}/{(len(alerts) + batch_size - 1)//batch_size}")
            
            for alert in batch:
                enriched = self.process_alert(alert)
                enriched_alerts.append(enriched)
        
        return enriched_alerts
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get processing statistics.
        
        Returns:
            Dictionary containing processing statistics
        """
        if self.stats["total_processed"] > 0:
            success_rate = (self.stats["successful_enrichments"] / self.stats["total_processed"]) * 100
            high_risk_rate = (self.stats["high_risk_alerts"] / self.stats["successful_enrichments"]) * 100 if self.stats["successful_enrichments"] > 0 else 0
        else:
            success_rate = 0
            high_risk_rate = 0
        
        return {
            **self.stats,
            "success_rate_percent": round(success_rate, 2),
            "high_risk_rate_percent": round(high_risk_rate, 2)
        }
    
    def reset_statistics(self):
        """Reset processing statistics."""
        self.stats = {
            "total_processed": 0,
            "successful_enrichments": 0,
            "failed_enrichments": 0,
            "high_risk_alerts": 0,
            "low_risk_alerts": 0
        }
