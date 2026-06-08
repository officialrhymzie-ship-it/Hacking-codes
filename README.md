import requests
import re
from urllib.parse import urljoin, urlparse

# Target URL configurations (Always use a url you have permission to test!)
TARGET_URL = "https://example-target-vdp.com"
# A test session token to access authenticated pages
HEADERS = {"Authorization": "Bearer YOUR_TEST_TOKEN_HERE"} 

def extract_links(url):
    """Crawls the page to find backend API endpoints and parameters."""
    try:
        response = requests.get(url, headers=HEADERS, timeout=5)
        # Regex to find paths like /api/v1/user?id=123 or /dashboard/settings.php?user_id=99
        links = re.findall(r'href=["\'](.[^"\']+)["\']|src=["\'](.[^"\']+)["\']', response.text)
        
        valid_urls = set()
        for link in links:
            path = link[0] if link[0] else link[1]
            full_url = urljoin(url, path)
            # Ensure we only scan the target domain, not external links like Google/Twitter
            if urlparse(full_url).netloc == urlparse(TARGET_URL).netloc:
                valid_urls.add(full_url)
        return valid_urls
    except Exception as e:
        print(f"[-] Error crawling {url}: {e}")
        return set()

def test_idor(url):
    """Looks for numeric parameters and tests if changing them leaks data."""
    # Find parameters like ?id=101 or ?user=50
    match = re.search(r'([\?&]\w+=)(\d+)', url)
    if match:
        base_param = match.group(1) # e.g., "?id="
        current_id = int(match.group(2)) # e.g., 101
        
        print(f"\n[!] Found parameter endpoint: {url}")
        print(f"[*] Testing IDOR by manipulating ID...")
        
        # Test IDs slightly above and below the current user ID
        for test_id in [current_id - 1, current_id + 1, current_id + 2]:
            test_url = url.replace(f"{base_param}{current_id}", f"{base_param}{test_id}")
            
            try:
                res = requests.get(test_url, headers=HEADERS, timeout=5)
                # If a different ID returns HTTP 200 and leaks sensitive keywords, flag it
                if res.status_code == 200 and any(kw in res.text.lower() for kw in ["email", "username", "password", "invoice"]):
                    print(f"[+++] POTENTIAL IDOR VULNERABILITY FOUND at: {test_url}")
                    print(f"    Leaked Data Snippet: {res.text[:100]}...")
            except Exception:
                pass

if __name__ == "__main__":
    print(f"[*] Starting scan on {TARGET_URL}...")
    discovered_endpoints = extract_links(TARGET_URL)
    
    for endpoint in discovered_endpoints:
        test_idor(endpoint)
    print("\n[*] Scan complete.")
