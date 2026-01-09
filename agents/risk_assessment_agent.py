import xgboost as xgb, numpy as np

def score_alert(alert):
    """
    Calculate risk score for an alert using threat intelligence and traffic features.
    
    Strategy:
    1. If TI data available: Use TI-based scoring (primary)
    2. If TI data unavailable: Use traffic feature-based scoring (fallback)
    3. Combine both if available
    """
    # Part 1: Threat Intelligence-based scoring
    rep = alert.get("vt_reputation")
    abuse = alert.get("abuse_confidence")
    
    ti_score = 0.0
    if rep is not None and abuse is not None:
        # Both TI sources available
        ti_score = (rep + abuse * 0.8) / 2
    elif rep is not None:
        # Only VirusTotal available
        ti_score = rep
    elif abuse is not None:
        # Only AbuseIPDB available
        ti_score = abuse * 0.8
    
    # Part 2: Traffic feature-based scoring (fallback when TI unavailable)
    feature_score = 0.0
    
    # Extract traffic features (handle None values)
    flow_duration = alert.get("flow_duration") or 0
    fwd_pkts = alert.get("fwd_pkts") or 0
    bwd_pkts = alert.get("bwd_pkts") or 0
    bytes_per_sec = alert.get("bytes_per_sec") or 0
    packets_per_sec = alert.get("packets_per_sec") or 0
    dst_port = alert.get("dst_port") or 0
    
    # Convert to numeric types
    flow_duration = float(flow_duration) if flow_duration is not None else 0
    fwd_pkts = float(fwd_pkts) if fwd_pkts is not None else 0
    bwd_pkts = float(bwd_pkts) if bwd_pkts is not None else 0
    bytes_per_sec = float(bytes_per_sec) if bytes_per_sec is not None else 0
    packets_per_sec = float(packets_per_sec) if packets_per_sec is not None else 0
    dst_port = int(dst_port) if dst_port is not None else 0
    
    # Heuristic-based risk indicators (tuned based on false positive analysis)
    risk_indicators = []
    
    # 1. Very long flow duration (potential persistence/stealth) - HIGH PRIORITY
    # False negatives have very long durations (10M+ ms = 2.7+ hours)
    if flow_duration > 10000000:  # > 2.7 hours
        risk_indicators.append(35)  # High risk for very long connections
    elif flow_duration > 5000000:  # > 1.4 hours
        risk_indicators.append(25)
    
    # 2. Very low packet rate with zero bytes (stealth scan pattern)
    # True positives show: low packets_per_sec + zero bytes_per_sec
    if packets_per_sec > 0 and packets_per_sec < 50 and bytes_per_sec == 0:
        risk_indicators.append(30)  # Stealth scan indicator
    
    # 3. One-way traffic with very low packet count (port scan pattern)
    # Only flag if: one-way AND low packet count (not high-traffic benign flows)
    if fwd_pkts > 0 and bwd_pkts == 0 and fwd_pkts < 5:
        risk_indicators.append(25)  # Port scan pattern
    
    # 4. Extremely high packet rate (DDoS pattern) - but only if combined with other indicators
    # False positives have 814K packets/sec, but we need to be more selective
    if packets_per_sec > 500000:  # Very high threshold
        # Only flag if also has suspicious characteristics
        if bytes_per_sec == 0 or (fwd_pkts > 0 and bwd_pkts == 0):
            risk_indicators.append(30)  # DDoS/scanning pattern
    
    # 5. Moderate packet rate with zero bytes (suspicious)
    # True positives: ~28K packets/sec with zero bytes
    if 1000 < packets_per_sec < 100000 and bytes_per_sec == 0:
        risk_indicators.append(20)
    
    # 6. Asymmetric traffic ratio (only if extreme)
    if fwd_pkts > 0 and bwd_pkts > 0:
        ratio = fwd_pkts / bwd_pkts
        # Only flag extreme asymmetry (not just slight imbalance)
        if ratio > 50 or ratio < 0.02:  # Much more strict
            risk_indicators.append(15)
    
    # 7. Very short flow with one-way traffic (quick scan)
    if flow_duration < 1000 and fwd_pkts > 0 and bwd_pkts == 0:
        risk_indicators.append(20)
    
    # REMOVED: Common ports (443, 80, etc.) - these are too common to be suspicious alone
    # REMOVED: Low packet rate alone - too many false positives
    # REMOVED: High packet rate alone - benign high-traffic flows trigger this
    
    # Calculate feature-based score (sum of indicators, capped)
    if risk_indicators:
        feature_score = min(sum(risk_indicators), 100)
    
    # Part 3: Combine TI and feature scores
    if ti_score > 0:
        # TI data available: Weight TI more heavily (70% TI, 30% features)
        final_risk = (ti_score * 0.7) + (feature_score * 0.3)
    else:
        # No TI data: Use feature-based scoring only
        final_risk = feature_score
    
    # Clip to 0-100 range
    alert["risk_score"] = float(np.clip(final_risk, 0, 100))
    alert["is_malicious"] = alert["risk_score"] > 50
    
    # Add debug info (optional, can be removed)
    alert["_risk_components"] = {
        "ti_score": float(ti_score),
        "feature_score": float(feature_score),
        "risk_indicators_count": len(risk_indicators)
    }
    
    return alert
