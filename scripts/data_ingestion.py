# scripts/data_ingestion.py
import os
import io
import json
import pandas as pd
from azure.storage.blob import BlobServiceClient
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Azure storage connection
AZURE_STORAGE_CONNECTION_STRING = os.getenv("AZURE_STORAGE_CONNECTION_STRING")
CONTAINER_NAME = "cicids2017"
DATA_DIR = "data/raw"

def download_from_azure():
    """
    Download all CSV files from Azure Blob container and save them locally in data/raw/.
    """
    from azure.storage.blob import BlobServiceClient
    import pandas as pd
    import io
    import os

    AZURE_STORAGE_CONNECTION_STRING = os.getenv("AZURE_STORAGE_CONNECTION_STRING")
    CONTAINER_NAME = "cicids2017"  # change if your container name is different

    blob_service_client = BlobServiceClient.from_connection_string(AZURE_STORAGE_CONNECTION_STRING)
    container_client = blob_service_client.get_container_client(CONTAINER_NAME)

    os.makedirs("data/raw", exist_ok=True)
    all_dfs = []

    for blob in container_client.list_blobs():
        if not blob.name.endswith(".csv"):
            continue
        print(f"[DOWNLOAD] {blob.name}")
        blob_client = container_client.get_blob_client(blob.name)
        data = blob_client.download_blob().readall()
        df = pd.read_csv(io.BytesIO(data))
        all_dfs.append(df)

        # ✅ Save each CSV locally
        local_path = os.path.join("data/raw", os.path.basename(blob.name))
        df.to_csv(local_path, index=False)

    combined_df = pd.concat(all_dfs, ignore_index=True)
    print(f"[INFO] Combined {len(all_dfs)} files, total {combined_df.shape[0]} records")
    return combined_df

def transform_to_alerts(df):
    """
    Transform CICIDS flow data into simplified SOC-style alert records.
    """
    print("[INFO] Transforming flow-level data into alert-like format...")

    # Clean up column names (remove leading spaces)
    df.columns = df.columns.str.strip()

    # Select only relevant fields
    alert_cols = [
        "Destination Port",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Label"
    ]

    # Keep only the available columns
    available_cols = [c for c in alert_cols if c in df.columns]
    df = df[available_cols].dropna()

    # Rename columns to SOC-style field names
    df = df.rename(columns={
        "Destination Port": "dst_port",
        "Flow Duration": "flow_duration",
        "Total Fwd Packets": "fwd_pkts",
        "Total Backward Packets": "bwd_pkts",
        "Flow Bytes/s": "bytes_per_sec",
        "Flow Packets/s": "packets_per_sec",
        "Label": "label"
    })

    # Add dummy source/destination IPs (since dataset lacks them)
    import random
    df["src_ip"] = [f"10.0.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(len(df))]
    df["dst_ip"] = [f"192.168.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(len(df))]
    df["protocol"] = "TCP"

    # Add synthetic timestamps (for timeline correlation)
    import pandas as pd
    df["Timestamp"] = pd.date_range(start="2025-01-01", periods=len(df), freq="S")

    # Rearrange columns for better readability
    df = df[["Timestamp", "src_ip", "dst_ip", "dst_port", "protocol", "flow_duration",
             "fwd_pkts", "bwd_pkts", "bytes_per_sec", "packets_per_sec", "label"]]

    # Save alerts
    os.makedirs("data/raw", exist_ok=True)
    output_path = "data/raw/alerts.jsonl"
    df.to_json(output_path, orient="records", lines=True)
    print(f"[SUCCESS] Saved {len(df)} enriched alerts → {output_path}")
    return df



def main():
    df = download_from_azure()
    transform_to_alerts(df)

if __name__ == "__main__":
    main()
