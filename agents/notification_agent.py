"""
Notification Agent

This agent handles the distribution of enriched SOC alerts and correlation results
to various stakeholders through different notification channels.
"""

import logging
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import json

logger = logging.getLogger(__name__)


class NotificationChannel(Enum):
    """Enumeration of notification channels."""
    EMAIL = "email"
    SLACK = "slack"
    WEBHOOK = "webhook"
    DATABASE = "database"
    FILE = "file"


class NotificationPriority(Enum):
    """Enumeration of notification priorities."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class NotificationTemplate:
    """Data structure for notification templates."""
    template_id: str
    name: str
    channel: NotificationChannel
    priority: NotificationPriority
    subject_template: str
    body_template: str
    enabled: bool


@dataclass
class Notification:
    """Data structure for notifications."""
    notification_id: str
    channel: NotificationChannel
    priority: NotificationPriority
    recipient: str
    subject: str
    body: str
    timestamp: datetime
    status: str
    metadata: Dict[str, Any]


class NotificationAgent:
    """
    Agent responsible for sending notifications about enriched SOC alerts.
    
    This agent formats and distributes alerts and correlation results to
    various stakeholders through different communication channels.
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize the Notification Agent.
        
        Args:
            config: Configuration dictionary containing notification settings
        """
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        
        # Load notification templates
        self.templates = self._load_notification_templates()
        
        # Notification settings
        self.default_recipients = config.get('default_recipients', {})
        self.retry_attempts = config.get('retry_attempts', 3)
        self.retry_delay = config.get('retry_delay_seconds', 60)
        
    def send_alert_notification(self, alert_data: Dict[str, Any]) -> List[Notification]:
        """
        Send notifications for an enriched alert.
        
        Args:
            alert_data: The enriched alert data
            
        Returns:
            List of sent notifications
        """
        self.logger.info(f"Sending notifications for alert {alert_data.get('id', 'unknown')}")
        
        notifications = []
        
        # Determine notification priority based on risk assessment
        priority = self._determine_notification_priority(alert_data)
        
        # Get appropriate templates for this priority
        templates = self._get_templates_for_priority(priority)
        
        # Send notifications through each channel
        for template in templates:
            try:
                notification = self._create_notification(template, alert_data)
                if notification:
                    self._send_notification(notification)
                    notifications.append(notification)
            except Exception as e:
                self.logger.error(f"Error sending notification via {template.channel.value}: {str(e)}")
        
        return notifications
    
    def send_correlation_notification(self, correlation_result: Dict[str, Any]) -> List[Notification]:
        """
        Send notifications for correlation results.
        
        Args:
            correlation_result: The correlation result data
            
        Returns:
            List of sent notifications
        """
        self.logger.info(f"Sending correlation notification for {correlation_result.get('correlation_id', 'unknown')}")
        
        notifications = []
        
        # Determine notification priority based on correlation confidence
        priority = self._determine_correlation_priority(correlation_result)
        
        # Get appropriate templates for correlation notifications
        templates = self._get_correlation_templates(priority)
        
        # Send notifications through each channel
        for template in templates:
            try:
                notification = self._create_correlation_notification(template, correlation_result)
                if notification:
                    self._send_notification(notification)
                    notifications.append(notification)
            except Exception as e:
                self.logger.error(f"Error sending correlation notification via {template.channel.value}: {str(e)}")
        
        return notifications
    
    def _load_notification_templates(self) -> List[NotificationTemplate]:
        """Load notification templates from configuration."""
        templates_config = self.config.get('notification_templates', [])
        
        templates = []
        for template_config in templates_config:
            template = NotificationTemplate(
                template_id=template_config.get('id', ''),
                name=template_config.get('name', ''),
                channel=NotificationChannel(template_config.get('channel', 'email')),
                priority=NotificationPriority(template_config.get('priority', 'medium')),
                subject_template=template_config.get('subject_template', ''),
                body_template=template_config.get('body_template', ''),
                enabled=template_config.get('enabled', True)
            )
            templates.append(template)
        
        # Add default templates if none configured
        if not templates:
            templates = self._get_default_templates()
        
        return templates
    
    def _get_default_templates(self) -> List[NotificationTemplate]:
        """Get default notification templates."""
        return [
            NotificationTemplate(
                template_id='critical_email',
                name='Critical Alert Email',
                channel=NotificationChannel.EMAIL,
                priority=NotificationPriority.CRITICAL,
                subject_template='CRITICAL SOC Alert: {alert_id}',
                body_template='Critical security alert detected:\n\nAlert ID: {alert_id}\nSeverity: {severity}\nRisk Level: {risk_level}\nDescription: {description}',
                enabled=True
            ),
            NotificationTemplate(
                template_id='high_slack',
                name='High Priority Slack',
                channel=NotificationChannel.SLACK,
                priority=NotificationPriority.HIGH,
                subject_template='High Priority SOC Alert',
                body_template='🚨 High priority security alert: {alert_id}\nRisk: {risk_level}\nSource: {source_ip}',
                enabled=True
            ),
            NotificationTemplate(
                template_id='correlation_webhook',
                name='Correlation Webhook',
                channel=NotificationChannel.WEBHOOK,
                priority=NotificationPriority.MEDIUM,
                subject_template='SOC Alert Correlation',
                body_template='Alert correlation detected: {correlation_id}\nConfidence: {confidence}\nAlerts: {alert_count}',
                enabled=True
            )
        ]
    
    def _determine_notification_priority(self, alert_data: Dict[str, Any]) -> NotificationPriority:
        """Determine notification priority based on alert data."""
        risk_assessment = alert_data.get('risk_assessment', {})
        risk_level = risk_assessment.get('overall_risk', 'medium')
        
        priority_mapping = {
            'critical': NotificationPriority.CRITICAL,
            'high': NotificationPriority.HIGH,
            'medium': NotificationPriority.MEDIUM,
            'low': NotificationPriority.LOW,
            'info': NotificationPriority.INFO
        }
        
        return priority_mapping.get(risk_level, NotificationPriority.MEDIUM)
    
    def _determine_correlation_priority(self, correlation_result: Dict[str, Any]) -> NotificationPriority:
        """Determine notification priority based on correlation confidence."""
        confidence = correlation_result.get('confidence', 0.0)
        
        if confidence >= 0.9:
            return NotificationPriority.CRITICAL
        elif confidence >= 0.7:
            return NotificationPriority.HIGH
        elif confidence >= 0.5:
            return NotificationPriority.MEDIUM
        else:
            return NotificationPriority.LOW
    
    def _get_templates_for_priority(self, priority: NotificationPriority) -> List[NotificationTemplate]:
        """Get notification templates for a specific priority."""
        return [
            template for template in self.templates
            if template.priority == priority and template.enabled
        ]
    
    def _get_correlation_templates(self, priority: NotificationPriority) -> List[NotificationTemplate]:
        """Get templates specifically for correlation notifications."""
        return [
            template for template in self.templates
            if template.template_id.startswith('correlation') and template.enabled
        ]
    
    def _create_notification(self, template: NotificationTemplate, alert_data: Dict[str, Any]) -> Optional[Notification]:
        """Create a notification from a template and alert data."""
        try:
            # Format subject and body using template
            subject = self._format_template(template.subject_template, alert_data)
            body = self._format_template(template.body_template, alert_data)
            
            # Get recipient for this channel
            recipient = self._get_recipient(template.channel, alert_data)
            
            notification = Notification(
                notification_id=f"notif_{datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')}",
                channel=template.channel,
                priority=template.priority,
                recipient=recipient,
                subject=subject,
                body=body,
                timestamp=datetime.utcnow(),
                status='pending',
                metadata={'template_id': template.template_id, 'alert_id': alert_data.get('id')}
            )
            
            return notification
            
        except Exception as e:
            self.logger.error(f"Error creating notification from template {template.template_id}: {str(e)}")
            return None
    
    def _create_correlation_notification(self, template: NotificationTemplate, correlation_result: Dict[str, Any]) -> Optional[Notification]:
        """Create a notification for correlation results."""
        try:
            # Format subject and body using template
            subject = self._format_template(template.subject_template, correlation_result)
            body = self._format_template(template.body_template, correlation_result)
            
            # Get recipient for this channel
            recipient = self._get_recipient(template.channel, correlation_result)
            
            notification = Notification(
                notification_id=f"corr_notif_{datetime.utcnow().strftime('%Y%m%d_%H%M%S_%f')}",
                channel=template.channel,
                priority=template.priority,
                recipient=recipient,
                subject=subject,
                body=body,
                timestamp=datetime.utcnow(),
                status='pending',
                metadata={'template_id': template.template_id, 'correlation_id': correlation_result.get('correlation_id')}
            )
            
            return notification
            
        except Exception as e:
            self.logger.error(f"Error creating correlation notification from template {template.template_id}: {str(e)}")
            return None
    
    def _format_template(self, template: str, data: Dict[str, Any]) -> str:
        """Format a template string with data."""
        try:
            return template.format(**data)
        except KeyError as e:
            self.logger.warning(f"Missing key in template: {e}")
            return template
        except Exception as e:
            self.logger.error(f"Error formatting template: {e}")
            return template
    
    def _get_recipient(self, channel: NotificationChannel, data: Dict[str, Any]) -> str:
        """Get recipient for a notification channel."""
        channel_recipients = self.default_recipients.get(channel.value, {})
        
        # Try to get recipient based on priority or use default
        priority = data.get('risk_level', 'medium')
        recipient = channel_recipients.get(priority, channel_recipients.get('default', 'admin@company.com'))
        
        return recipient
    
    def _send_notification(self, notification: Notification) -> bool:
        """
        Send a notification through the specified channel.
        
        Args:
            notification: The notification to send
            
        Returns:
            True if sent successfully, False otherwise
        """
        try:
            if notification.channel == NotificationChannel.EMAIL:
                return self._send_email(notification)
            elif notification.channel == NotificationChannel.SLACK:
                return self._send_slack(notification)
            elif notification.channel == NotificationChannel.WEBHOOK:
                return self._send_webhook(notification)
            elif notification.channel == NotificationChannel.DATABASE:
                return self._save_to_database(notification)
            elif notification.channel == NotificationChannel.FILE:
                return self._save_to_file(notification)
            else:
                self.logger.error(f"Unknown notification channel: {notification.channel}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error sending notification {notification.notification_id}: {str(e)}")
            return False
    
    def _send_email(self, notification: Notification) -> bool:
        """Send email notification."""
        # Placeholder implementation
        self.logger.info(f"Sending email to {notification.recipient}: {notification.subject}")
        return True
    
    def _send_slack(self, notification: Notification) -> bool:
        """Send Slack notification."""
        # Placeholder implementation
        self.logger.info(f"Sending Slack message: {notification.subject}")
        return True
    
    def _send_webhook(self, notification: Notification) -> bool:
        """Send webhook notification."""
        # Placeholder implementation
        self.logger.info(f"Sending webhook notification: {notification.subject}")
        return True
    
    def _save_to_database(self, notification: Notification) -> bool:
        """Save notification to database."""
        # Placeholder implementation
        self.logger.info(f"Saving notification to database: {notification.notification_id}")
        return True
    
    def _save_to_file(self, notification: Notification) -> bool:
        """Save notification to file."""
        # Placeholder implementation
        self.logger.info(f"Saving notification to file: {notification.notification_id}")
        return True
