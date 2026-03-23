from django.shortcuts import render
from .models import ScanHistory, ScamAwarenessVideo
import urllib.parse
import re
import requests
import base64
import socket
import whois
from datetime import datetime
import tldextract
import ssl
from bs4 import BeautifulSoup
from django.contrib.admin.views.decorators import staff_member_required

# YAHAN APNI VIRUSTOTAL API KEY PASTE KAREIN
VT_API_KEY = '618849b0d337e66473cf5852d485029bf5e1926c9e68918731e68c3bcc4bb6b4' 

def home(request):
    # 1. Pehle database se common data nikal lein (Videos & History)
    recent_scans = ScanHistory.objects.all().order_by('-scanned_at')[:20]
    active_videos = ScamAwarenessVideo.objects.filter(is_active=True).order_by('-added_on')[:4]
    
    # 2. Context mein add karein
    context = {
        'recent_scans': recent_scans,
        'active_videos': active_videos,
    }
    
    # 3. Agar user ne koi link scan kiya hai (POST)
    if request.method == 'POST':
        original_url = request.POST.get('url_to_scan')
        url = original_url
        risk_score = 0
        reasons = []
        redirect_chain = []

        # --- FEATURE 1: URL Unshortener & Redirect Tracer ---
        try:
            tracer_response = requests.get(original_url, allow_redirects=True, timeout=5)
            if tracer_response.history:
                for resp in tracer_response.history:
                    redirect_chain.append(resp.url)
                url = tracer_response.url
                if len(redirect_chain) > 2:
                    risk_score += 20
                    reasons.append(f"⚠️ Redirect Alert: URL bounced {len(redirect_chain)} times to hide its final destination.")
        except Exception:
            pass 

        # --- STATIC ANALYSIS & IP RESOLUTION ---
        if url.startswith('http://'):
            risk_score += 20
            reasons.append("Static Check: Insecure connection (HTTP used instead of HTTPS).")
        
        domain = urllib.parse.urlparse(url).netloc
        server_ip = "Unknown"
        clean_domain = domain.split(':')[0] if ':' in domain else domain
        
        if clean_domain:
            try:
                server_ip = socket.gethostbyname(clean_domain)
            except Exception:
                server_ip = "Could not resolve IP"

        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$", domain):
            risk_score += 40
            reasons.append("Static Check: URL uses an IP address instead of a domain name.")

        # --- FEATURE 2: SSL/TLS Certificate Analyzer ---
        ssl_info = {"status": "None", "issuer": "N/A"}
        if url.startswith('https://'):
            try:
                context_ssl = ssl.create_default_context()
                with socket.create_connection((clean_domain, 443), timeout=5) as sock:
                    with context_ssl.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                        cert = ssock.getpeercert()
                        issuer = dict(x[0] for x in cert['issuer']).get('organizationName', 'Unknown')
                        not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                        cert_age = (datetime.now() - not_before).days
                        ssl_info = {"status": "Secure", "issuer": issuer, "age": f"{cert_age} Days"}
                        
                        if "Let's Encrypt" in issuer and cert_age < 7:
                            risk_score += 25
                            reasons.append(f"⚠️ SSL Alert: Free Certificate issued very recently ({cert_age} days ago). High Phishing Risk!")
            except Exception:
                ssl_info = {"status": "Insecure/Invalid", "issuer": "Error"}
                risk_score += 30
                reasons.append("⚠️ SSL Error: The SSL Certificate is invalid, expired, or self-signed.")

        # --- WHOIS Domain Age Checker ---
        domain_age = "Unknown"
        try:
            extracted = tldextract.extract(clean_domain)
            root_domain = f"{extracted.domain}.{extracted.suffix}"
            
            if root_domain and extracted.suffix:
                w = whois.whois(root_domain)
                creation_date = w.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                    
                if creation_date:
                    age_in_days = (datetime.now() - creation_date).days
                    domain_age = f"{age_in_days} Days"
                    
                    if age_in_days < 30:
                        risk_score += 30
                        reasons.append(f"⚠️ WHOIS Alert: Domain is VERY NEW (Only {age_in_days} days old).")
        except Exception:
            domain_age = "Hidden/Error"

        # --- FEATURE 3: Safe HTML Content Scanner ---
        found_keywords = []
        try:
            headers_html = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
            html_response = requests.get(url, headers=headers_html, timeout=5)
            if html_response.status_code == 200:
                soup = BeautifulSoup(html_response.text, 'html.parser')
                text_content = soup.get_text().lower()
                
                phishing_words = ["verify your account", "login to continue", "urgent action required", "social security number", "confirm your password"]
                for word in phishing_words:
                    if word in text_content:
                        found_keywords.append(word)
                        
                if len(found_keywords) > 0:
                    risk_score += (len(found_keywords) * 15)
                    reasons.append(f"🔴 Content Alert: Suspicious phishing keywords found on the page: '{', '.join(found_keywords)}'.")
        except Exception:
            pass

        # --- VIRUSTOTAL API INTEGRATION ---
        if VT_API_KEY != 'YOUR_VIRUSTOTAL_API_KEY':
            try:
                url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
                api_endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
                headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
                response = requests.get(api_endpoint, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    stats = data['data']['attributes']['last_analysis_stats']
                    malicious_votes = stats.get('malicious', 0)
                    suspicious_votes = stats.get('suspicious', 0)
                    
                    if malicious_votes > 0:
                        risk_score += (malicious_votes * 15)
                        reasons.append(f"🔴 VirusTotal: {malicious_votes} security vendors flagged this as MALICIOUS!")
                    if suspicious_votes > 0:
                        risk_score += (suspicious_votes * 5)
                        reasons.append(f"🟠 VirusTotal: {suspicious_votes} vendors flagged this as Suspicious.")
                    if malicious_votes == 0 and suspicious_votes == 0:
                        reasons.append("🟢 VirusTotal: All security vendors consider this URL safe.")
            except Exception:
                reasons.append("⚠️ System Error: Network issue while connecting to VirusTotal API.")

        risk_score = min(risk_score, 100)

        # --- FINAL RESULT STATUS ---
        if risk_score >= 50:
            status = "Highly Suspicious / Malicious"
            color = "danger"
        elif risk_score > 0:
            status = "Warning"
            color = "warning"
        else:
            status = "Looks Safe"
            color = "success"

        ScanHistory.objects.create(url=original_url, risk_score=risk_score, status=status, color=color)

        # YAHAN UPDATE KIYA HAI: context ko overwrite karne ki jagah update kar rahe hain
        context.update({
            'scanned_url': original_url,
            'final_url': url if original_url != url else None,
            'redirect_chain': redirect_chain,
            'server_ip': server_ip,
            'domain_age': domain_age,
            'ssl_info': ssl_info,
            'risk_score': risk_score,
            'reasons': reasons,
            'status': status,
            'color': color
        })

    return render(request, 'index.html', context)


def awareness(request):
    # YAHAN UPDATE KIYA HAI: Awareness page par bhi videos bheji ja rahi hain
    active_videos = ScamAwarenessVideo.objects.filter(is_active=True).order_by('-added_on')
    return render(request, 'awareness.html', {'active_videos': active_videos})


def api_docs(request):
    return render(request, 'api.html')


# --- Admin Command Center ---
@staff_member_required 
def command_center(request):
    total_scans = ScanHistory.objects.count()
    safe_scans = ScanHistory.objects.filter(color='success').count()
    warning_scans = ScanHistory.objects.filter(color='warning').count()
    danger_scans = ScanHistory.objects.filter(color='danger').count()

    recent_logs = ScanHistory.objects.all().order_by('-scanned_at')[:100]
    context = {
        'total_scans': total_scans,
        'safe_scans': safe_scans,
        'warning_scans': warning_scans,
        'danger_scans': danger_scans,
        'recent_logs': recent_logs,
    }
    return render(request, 'command_center.html', context)