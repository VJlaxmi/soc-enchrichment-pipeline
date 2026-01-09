"""
Run enrichment pipeline on alerts.

Usage:
  python scripts/run_enrichment.py [input_file] [limit]
  
Examples:
  python scripts/run_enrichment.py data/raw/alerts_200.jsonl 200
  python scripts/run_enrichment.py data/raw/alerts.jsonl 1000
"""

import os
import sys
import argparse

# Ensure project root is on PYTHONPATH when running as a script
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.append(PROJECT_ROOT)

from agents.enrichment_agent import run_enrichment_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description='Run enrichment pipeline on alerts')
    parser.add_argument('input_file', nargs='?', default='data/raw/alerts_200.jsonl',
                       help='Input JSONL file path (default: data/raw/alerts_200.jsonl)')
    parser.add_argument('limit', nargs='?', type=int, default=200,
                       help='Number of alerts to process (default: 200)')
    
    args = parser.parse_args()
    run_enrichment_pipeline(args.input_file, limit=args.limit)


if __name__ == "__main__":
    main()

