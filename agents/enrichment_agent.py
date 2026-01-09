# agents/enrichment_agent.py
import json, os
import pandas as pd
from dotenv import load_dotenv
from agents.threat_intelligence_agent import enrich_alert
from agents.risk_assessment_agent import score_alert

load_dotenv()

def run_enrichment_pipeline(input_path="data/raw/alerts.jsonl", limit=1000):
    """
    Run the complete enrichment pipeline on alerts.
    """
    os.makedirs("data/processed", exist_ok=True)
    output_path = "data/processed/enriched_alerts.jsonl"
    
    processed_count = 0
    error_count = 0

    print(f"[INFO] Starting enrichment pipeline on {limit} alerts...")
    
    with open(input_path, "r") as f_in, open(output_path, "w") as f_out:
        for i, line in enumerate(f_in):
            if i >= limit:
                break
                
            try:
                alert = json.loads(line.strip())
                
                # Step 1: Threat Intelligence Enrichment
                enriched = enrich_alert(alert)
                
                # Step 2: Risk Assessment
                enriched = score_alert(enriched)
                
                # Add processing metadata
                enriched["processed_timestamp"] = pd.Timestamp.now().isoformat()
                enriched["enrichment_version"] = "1.0"
                
                f_out.write(json.dumps(enriched) + "\n")
                processed_count += 1
                
                if processed_count % 10 == 0:
                    print(f"[{processed_count}] Processed {enriched.get('src_ip', 'unknown')} - Risk: {enriched.get('risk_score', 'N/A')}")
                    
            except Exception as e:
                error_count += 1
                print(f"[ERROR {error_count}] Failed to process alert {i}: {str(e)}")
                # Write error record
                error_alert = {"error": str(e), "original_alert": json.loads(line.strip())}
                f_out.write(json.dumps(error_alert) + "\n")

    print(f"[SUCCESS] Pipeline completed!")
    print(f"  - Processed: {processed_count} alerts")
    print(f"  - Errors: {error_count} alerts")
    print(f"  - Output: {output_path}")

if __name__ == "__main__":
    import pandas as pd
    print("[INFO] Starting enrichment pipeline...")
    run_enrichment_pipeline(limit=100)  # start small

