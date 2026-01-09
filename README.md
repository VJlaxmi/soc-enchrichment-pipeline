# SOC Alert Enrichment System

A multi-agent project for enriching Security Operations Center (SOC) alerts with threat intelligence, context analysis, and risk assessment capabilities.

## 🎯 Project Overview

This system implements a sophisticated multi-agent architecture to automatically enrich SOC alerts with comprehensive threat intelligence, contextual analysis, and risk assessment. The system is designed to help security analysts make faster and more informed decisions by providing rich, contextual information about security alerts.

## 🏗️ Architecture

The system consists of six specialized agents working together to provide comprehensive alert enrichment:

### Core Agents

1. **Threat Intelligence Agent** (`threat_intelligence_agent.py`)
   - Gathers threat intelligence data from various feeds
   - Analyzes indicators of compromise (IOCs)
   - Provides contextual threat information

2. **Context Analysis Agent** (`context_analysis_agent.py`)
   - Analyzes historical patterns and network context
   - Examines user behavior and temporal patterns
   - Provides situational awareness

3. **Risk Assessment Agent** (`risk_assessment_agent.py`)
   - Evaluates risk levels based on multiple factors
   - Combines threat intelligence and context analysis
   - Provides risk-based recommendations

4. **Enrichment Agent** (`enrichment_agent.py`)
   - Orchestrates the enrichment process
   - Coordinates with other agents
   - Manages parallel and sequential processing

5. **Correlation Agent** (`correlation_agent.py`)
   - Identifies relationships between alerts
   - Detects attack patterns and campaigns
   - Provides correlation analysis

6. **Notification Agent** (`notification_agent.py`)
   - Distributes enriched alerts to stakeholders
   - Manages multiple notification channels
   - Handles priority-based routing

## 📁 Project Structure

```
soc-alert-enrichment/
├── agents/                     # Agent implementations
│   ├── __init__.py
│   ├── threat_intelligence_agent.py
│   ├── context_analysis_agent.py
│   ├── risk_assessment_agent.py
│   ├── enrichment_agent.py
│   ├── correlation_agent.py
│   └── notification_agent.py
├── data/                       # Data storage
│   ├── raw/                   # Raw alert data
│   └── processed/             # Processed/enriched data
├── models/                     # Machine learning models
├── configs/                    # Configuration files
├── experiments/                # Test scripts and experiments
├── notebooks/                  # Jupyter notebooks for analysis
├── requirements.txt            # Python dependencies
├── .env.example               # Environment variables template
├── .gitignore                 # Git ignore rules
└── README.md                  # This file
```

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip (Python package installer)
- Git

### Installation

1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd soc-alert-enrichment
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set up environment variables:**
   ```bash
   cp .env.example .env
   # Edit .env with your actual API keys and configuration
   ```

5. **Run a simple test:**
   ```bash
   python experiments/test_enrichment.py
   ```

## ⚙️ Configuration

### Environment Variables

Copy `.env.example` to `.env` and configure the following key variables:

- **API Keys**: Threat intelligence APIs, security tools
- **Database**: PostgreSQL, MongoDB, Redis configuration
- **Notifications**: Email, Slack, webhook settings
- **Security**: JWT secrets, encryption keys
- **Processing**: Worker counts, timeouts, thresholds

### Agent Configuration

Each agent can be configured through the main configuration system:

```python
config = {
    'threat_intelligence': {
        'api_keys': {...},
        'timeout': 30,
        'retry_attempts': 3
    },
    'risk_assessment': {
        'risk_thresholds': {
            'critical': 0.9,
            'high': 0.7,
            'medium': 0.5,
            'low': 0.3
        }
    }
}
```

## 🔧 Usage

### Basic Alert Enrichment

```python
from agents import EnrichmentAgent

# Initialize the enrichment agent
config = {...}  # Your configuration
enrichment_agent = EnrichmentAgent(config)

# Enrich a single alert
alert_data = {
    'id': 'alert_001',
    'source_ip': '192.168.1.100',
    'dest_ip': '10.0.0.50',
    'severity': 'high',
    'timestamp': '2024-01-15T10:30:00Z'
}

enriched_alert = enrichment_agent.enrich_alert(alert_data)
print(enriched_alert)
```

### Batch Processing

```python
# Enrich multiple alerts
alerts = [alert1, alert2, alert3, ...]
enriched_alerts = enrichment_agent.enrich_batch(alerts)
```

### Correlation Analysis

```python
from agents import CorrelationAgent

correlation_agent = CorrelationAgent(config)
correlations = correlation_agent.correlate_alerts(enriched_alerts)
```

## 🧪 Experiments and Testing

The `experiments/` directory contains various test scripts and experimental code:

- `test_enrichment.py` - Basic enrichment testing
- `test_correlation.py` - Correlation analysis testing
- `performance_test.py` - Performance benchmarking
- `integration_test.py` - End-to-end testing

## 📊 Analysis and Visualization

The `notebooks/` directory contains Jupyter notebooks for:

- Data analysis and visualization
- Model training and evaluation
- Performance analysis
- Threat intelligence research

## 🔒 Security Considerations

- All API keys and sensitive data should be stored in environment variables
- Use encryption for sensitive data at rest
- Implement proper access controls and authentication
- Regular security audits and updates
- Follow secure coding practices

## 📈 Performance

The system is designed for high-performance processing:

- Parallel processing capabilities
- Configurable worker pools
- Efficient data structures
- Caching mechanisms
- Asynchronous processing support

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For questions and support:

- Create an issue in the repository
- Check the documentation in the `notebooks/` directory
- Review the example configurations in `configs/`

## 🔮 Future Enhancements

- Machine learning-based threat detection
- Real-time streaming processing
- Advanced correlation algorithms
- Integration with more threat intelligence feeds
- Enhanced visualization capabilities
- Automated response actions

## 📚 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [STIX/TAXII Standards](https://oasis-open.github.io/cti-documentation/)
- [MISP Threat Sharing](https://www.misp-project.org/)

---

**Note**: This is a research project designed for educational and research purposes. For production use, additional security measures, testing, and validation are required.
