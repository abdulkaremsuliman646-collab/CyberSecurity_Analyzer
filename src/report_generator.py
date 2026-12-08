import os
import json
import csv
from risk_analyzer import analyze_url_full
from logger_config import get_logger

logger = get_logger("report_generator")


def scan_urls_from_file(filepath):
    logger.info(f"Starting batch URL scan from file: {filepath}")
    results = []
    with open(filepath, "r", encoding="utf-8") as file:
        for line in file:
            url = line.strip()
            if url:
                print(f"Scanning: {url} ...")
                try:
                    report = analyze_url_full(url)
                    results.append(report)
                except Exception as exc:
                    logger.error(f"Failed to scan URL '{url}': {exc}")
    logger.info(f"Completed batch scan. Total URLs scanned: {len(results)}")
    return results


def save_json_report(results, filepath="reports/security_report.json"):
    dir_name = os.path.dirname(filepath)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)
    logger.info(f"Saved JSON report to: {filepath}")
    return filepath


def save_csv_report(results, filepath="reports/security_report.csv"):
    dir_name = os.path.dirname(filepath)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "URL",
            "Hostname",
            "SSL Valid",
            "Risk Score",
            "Verdict",
            "Threats",
            "AI Phishing Prob (%)",
            "Valid DNS",
            "Domain Age (Days)",
            "Redirects"
        ])
        for item in results:
            risk = item["risk_assessment"]
            ssl_info = item["ssl_report"]
            net_info = item.get("network_intel") or {}
            ml_prob = item.get("ml_probability")
            ml_prob_str = ml_prob if ml_prob is not None else "N/A"
            domain_age = net_info.get("domain_age_days")
            domain_age_str = domain_age if domain_age is not None else "N/A"
            threats = "; ".join(risk["reasons"]) if risk["reasons"] else "None"

            writer.writerow([
                item["url"],
                item["url_features"]["hostname"],
                ssl_info["valid_ssl"],
                risk["score"],
                risk["risk_level"],
                threats,
                ml_prob_str,
                net_info.get("has_valid_dns", "N/A"),
                domain_age_str,
                net_info.get("redirect_count", "N/A")
            ])
    logger.info(f"Saved CSV report to: {filepath}")
    return filepath