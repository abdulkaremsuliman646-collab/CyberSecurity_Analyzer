import ipaddress
from datetime import datetime
from urllib.parse import urlparse

import dns.resolver
import requests
import whois


def is_ip_address(hostname):
    """التحقق هل العنوان عبارة عن IP مباشر وليس اسم دومين"""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def check_dns(hostname, timeout=3):
    """فحص هل الدومين له سجل DNS حقيقي (A Record) على الإنترنت"""
    if not hostname or is_ip_address(hostname):
        return False
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(hostname, "A")
        return len(answers) > 0
    except Exception:
        return False


def get_domain_age_days(hostname):
    """حساب عمر الدومين بالأيام عبر استعلام WHOIS"""
    if not hostname or is_ip_address(hostname):
        return None
    try:
        clean_host = hostname.replace("www.", "")
        domain_info = whois.whois(clean_host)
        creation_date = domain_info.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if not isinstance(creation_date, datetime):
            return None

        creation_date = creation_date.replace(tzinfo=None)
        age_days = (datetime.now() - creation_date).days
        return max(age_days, 0)
    except Exception:
        return None


def check_redirects(url, timeout=3):
    """تتبع سلسلة التحويلات (Redirects) ومعرفة الرابط النهائي"""
    try:
        response = requests.get(
            url,
            allow_redirects=True,
            timeout=timeout,
            headers={"User-Agent": "CyberSecurityAnalyzer/1.0"}
        )
        return {
            "redirect_count": len(response.history),
            "final_url": response.url,
            "status_code": response.status_code
        }
    except requests.RequestException:
        return {
            "redirect_count": 0,
            "final_url": url,
            "status_code": None
        }


def analyze_network_intel(url):
    """تجميع كل فحوصات الشبكة (DNS + WHOIS + Redirects) في قاموس واحد"""
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    dns_valid = check_dns(hostname)
    domain_age = get_domain_age_days(hostname)
    redirect_info = check_redirects(url)

    return {
        "hostname": hostname,
        "has_valid_dns": dns_valid,
        "domain_age_days": domain_age,
        "redirect_count": redirect_info["redirect_count"],
        "final_url": redirect_info["final_url"],
        "status_code": redirect_info["status_code"]
    }


if __name__ == "__main__":
    sample_url = "https://www.google.com"
    print(f"Scanning Network Intel for: {sample_url}")
    print(analyze_network_intel(sample_url))