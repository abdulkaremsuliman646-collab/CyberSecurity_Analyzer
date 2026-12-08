from ssl_analyzer import analyze_ssl
from url_feature_extractor import extract_url_features
from network_intel import analyze_network_intel
from live_ml import predict_url_ml
from logger_config import get_logger

logger = get_logger("risk_analyzer")


def calculate_risk_score(url_features, ssl_report, network_intel=None, ml_prob=None):
    score = 0
    reasons = []

    if not ssl_report['valid_ssl']:
        score += 35
        reasons.append("Invalid or missing SSL certificate")
    elif ssl_report['days_left'] is not None and ssl_report['days_left'] < 15:
        score += 15
        reasons.append("SSL certificate expires very soon")

    if not url_features['uses_https']:
        score += 15
        reasons.append("Does not use HTTPS")

    if url_features['has_ip']:
        score += 30
        reasons.append("Uses raw IP address instead of domain name")

    if url_features['has_at_symbol']:
        score += 25
        reasons.append("Contains '@' symbol (URL redirection trick)")

    if url_features['url_length'] > 75:
        score += 10
        reasons.append("Unusually long URL")

    if url_features['digit_ratio'] > 0.15:
        score += 10
        reasons.append("High ratio of digits in URL")

    if url_features['subdomain_count'] >= 3:
        score += 15
        reasons.append("Too many subdomains")

    if url_features['suspicious_keywords_count'] >= 2:
        score += 20
        words_text = ", ".join(url_features['suspicious_keywords'])
        reasons.append("Multiple suspicious keywords: " + words_text)
    elif url_features['suspicious_keywords_count'] == 1:
        score += 10
        words_text = ", ".join(url_features['suspicious_keywords'])
        reasons.append("Suspicious keyword found: " + words_text)

    if network_intel:
        if not network_intel['has_valid_dns'] and not url_features['has_ip']:
            score += 20
            reasons.append("No valid DNS records found")

        if network_intel['domain_age_days'] is not None and network_intel['domain_age_days'] < 30:
            score += 25
            reasons.append("Newly registered domain (less than 30 days old)")

        if network_intel['redirect_count'] >= 2:
            score += 15
            reasons.append("Excessive redirects detected")

    if ml_prob is not None:
        ai_percent = round(ml_prob * 100, 1)
        if ml_prob >= 0.75:
            score += 25
            reasons.append(f"AI Model detected high phishing probability ({ai_percent}%)")
        elif ml_prob >= 0.50:
            score += 15
            reasons.append(f"AI Model flagged URL as suspicious ({ai_percent}%)")

    score = min(score, 100)

    if score >= 60:
        risk_level = "HIGH RISK (PHISHING)"
    elif score >= 30:
        risk_level = "SUSPICIOUS"
    else:
        risk_level = "SAFE"

    return {
        'score': score,
        'risk_level': risk_level,
        'reasons': reasons
    }


def analyze_url_full(url):
    logger.info(f"Analyzing URL: {url}")
    url_features = extract_url_features(url)
    ssl_report = analyze_ssl(url)
    network_intel = analyze_network_intel(url)
    ml_prob = predict_url_ml(url)
    risk_assessment = calculate_risk_score(
        url_features, ssl_report, network_intel, ml_prob=ml_prob
    )
    ml_prob_pct = round(ml_prob * 100, 2) if ml_prob is not None else None

    logger.info(
        f"Completed URL: {url} | Score: {risk_assessment['score']}/100 | "
        f"Verdict: {risk_assessment['risk_level']} | AI Prob: {ml_prob_pct}%"
    )

    return {
        'url': url,
        'url_features': url_features,
        'ssl_report': ssl_report,
        'network_intel': network_intel,
        'ml_probability': ml_prob_pct,
        'risk_assessment': risk_assessment
    }


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "https://wrong.host.badssl.com",
        "http://192.168.1.10/login-bank-verify-account-2026"
    ]

    for link in test_urls:
        result = analyze_url_full(link)
        risk = result['risk_assessment']

        print("URL:", result['url'])
        print("  AI Phishing Prob:", result['ml_probability'], "%")
        print("  Risk Score:", risk['score'], "/ 100")
        print("  Verdict:", risk['risk_level'])
        if risk['reasons']:
            print("  Reasons:")
            for r in risk['reasons']:
                print("   -", r)
        else:
            print("  Reasons: No threats detected.")
        print("=" * 60)