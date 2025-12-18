# URL-Scanner-Pro/scanner_engine.py
import asyncio
from concurrent.futures import ThreadPoolExecutor
import traceback
from utils.common_utils import extract_domain
from collectors import network_info, content_info, security_info, screenshot_utils

# --- Import API Key from config.py ---
try:
    from config import VT_API_KEY

    if VT_API_KEY == "YOUR_ACTUAL_KEY_HERE" or not VT_API_KEY:  # Check if it's the placeholder or empty
        print(
            "WARNING: VT_API_KEY in config.py is still the placeholder or empty. VirusTotal scans will likely fail or be limited.")
        print("Please update config.py with your actual VirusTotal API key.")
        CONFIG_VT_API_KEY = None  # Use a different variable name to avoid confusion if VT_API_KEY from config is None
    else:
        CONFIG_VT_API_KEY = VT_API_KEY
except ImportError:
    print("WARNING: config.py not found in the project root.")
    print("Please create a config.py file with your VirusTotal API key, like this:")
    print("VT_API_KEY = \"YOUR_ACTUAL_KEY_HERE\"")
    CONFIG_VT_API_KEY = None
except AttributeError:  # If VT_API_KEY variable is not defined in config.py
    print("WARNING: VT_API_KEY not found within config.py.")
    print("Ensure config.py contains the line: VT_API_KEY = \"YOUR_ACTUAL_KEY_HERE\"")
    CONFIG_VT_API_KEY = None


async def perform_scan(url_input, scan_options, delay_seconds, screenshot_type, screenshot_viewport):
    domain = extract_domain(url_input)

    results = {
        "input_url": url_input,
        "domain": domain,
        "scan_options_used": scan_options
    }
    if not domain:
        results["error"] = "Invalid domain extracted."
        # Initialize all potential keys to avoid KeyErrors in UI if scan fails early
        # (This initialization logic can be more robust based on AVAILABLE_SCAN_MODULES from app_ui.py if needed)
        results["resolved_ip_info"] = {"error": "Scan aborted due to invalid domain."}
        results["whois_info"] = {"error": "Scan aborted due to invalid domain."}
        results["ssl_certificate_info"] = {"error": "Scan aborted due to invalid domain."}
        results["html_snippet_info"] = {"error": "Scan aborted due to invalid domain."}
        results["http_headers_info"] = {"error": "Scan aborted due to invalid domain."}
        results["robots_txt_info"] = {"error": "Scan aborted due to invalid domain."}
        results["sitemap_xml_info"] = {"error": "Scan aborted due to invalid domain."}
        results["favicon_info"] = {"error": "Scan aborted due to invalid domain."}
        results["dns_records_info"] = {"error": "Scan aborted due to invalid domain."}
        results["jarm_hash_info"] = {"error": "Scan aborted due to invalid domain."}
        results["virustotal_scan_info"] = {"error": "Scan aborted due to invalid domain."}
        results["screenshot_info"] = {"error": "Scan aborted...", "perceptual_hash_info": {"error": "Scan aborted..."}}
        return results

    # ... (IP resolution and HTML fetching logic as before) ...
    resolved_ip_for_jarm = None
    if scan_options.get("Basic Network Info") or scan_options.get("JARM"):
        ip_data = network_info.get_ip_resolution(domain)
        if isinstance(ip_data, dict) and "error" in ip_data:
            results["resolved_ip_info"] = ip_data
        else:
            results["resolved_ip_info"] = {"ip": ip_data}
            resolved_ip_for_jarm = ip_data
    elif "Basic Network Info" in scan_options:
        results["resolved_ip_info"] = {"status": "Scan not selected"}

    html_content_data = None
    base_page_url_for_favicon = None
    if scan_options.get("HTML Snippet") or scan_options.get("Favicon"):
        html_content_data = content_info.get_html_snippet(domain)
        results["html_snippet_info"] = html_content_data
        base_page_url_for_favicon = html_content_data.get("fetched_url") if html_content_data else None
    elif "HTML Snippet" in scan_options:
        results["html_snippet_info"] = {"status": "Scan not selected"}

    # ... (Other scan calls as before) ...
    if scan_options.get("WHOIS"):
        results["whois_info"] = network_info.get_whois_info(domain)
    elif "WHOIS" in scan_options:
        results["whois_info"] = {"status": "Scan not selected"}

    if scan_options.get("SSL Certificate (Basic)"):
        results["ssl_certificate_info"] = network_info.get_ssl_cert_info(domain)
    elif "SSL Certificate (Basic)" in scan_options:
        results["ssl_certificate_info"] = {"status": "Scan not selected"}

    if scan_options.get("HTTP Headers"):
        url_for_headers = url_input if "://" in url_input else f"https://{domain}"
        results["http_headers_info"] = content_info.get_http_headers(url_for_headers)
    elif "HTTP Headers" in scan_options:
        results["http_headers_info"] = {"status": "Scan not selected"}

    if scan_options.get("Robots.txt"):
        results["robots_txt_info"] = content_info.get_robots_txt(domain)
    elif "Robots.txt" in scan_options:
        results["robots_txt_info"] = {"status": "Scan not selected"}

    if scan_options.get("Sitemap.xml"):
        results["sitemap_xml_info"] = content_info.get_sitemap_xml(domain)
    elif "Sitemap.xml" in scan_options:
        results["sitemap_xml_info"] = {"status": "Scan not selected"}

    if scan_options.get("Favicon"):
        html_text_for_favicon = html_content_data.get("html") if html_content_data else None
        results["favicon_info"] = content_info.get_favicon_info(domain, base_page_url_for_favicon,
                                                                html_text_for_favicon)
    elif "Favicon" in scan_options:
        results["favicon_info"] = {"status": "Scan not selected"}

    if scan_options.get("DNS Records"):
        results["dns_records_info"] = network_info.get_dns_records(domain)
    elif "DNS Records" in scan_options:
        results["dns_records_info"] = {"status": "Scan not selected"}

    if scan_options.get("JARM"):
        results["jarm_hash_info"] = network_info.get_jarm_hash(domain, resolved_ip_for_jarm)
    elif "JARM" in scan_options:
        results["jarm_hash_info"] = {"status": "Scan not selected"}

    if scan_options.get("VirusTotal Scan"):
        if CONFIG_VT_API_KEY:  # Check if the key was successfully loaded from config
            results["virustotal_scan_info"] = security_info.get_virustotal_scan(domain, CONFIG_VT_API_KEY)
        else:
            results["virustotal_scan_info"] = {
                "error": "VirusTotal API Key not configured properly in config.py or config.py is missing."}
    elif "VirusTotal Scan" in scan_options:
        results["virustotal_scan_info"] = {"status": "Scan not selected"}

    if scan_options.get("Screenshot"):
        screenshot_data = await screenshot_utils.get_screenshot_playwright(
            domain,
            delay_seconds=delay_seconds,
            screenshot_type=screenshot_type,
            viewport_preset_name=screenshot_viewport
        )
        current_screenshot_info = {
            "base64": screenshot_data.get("screenshot_base64"),
            "mode": screenshot_data.get("screenshot_mode", screenshot_type),
            "viewport_preset": screenshot_data.get("viewport_preset", screenshot_viewport),
            "error": screenshot_data.get("error"),
            "perceptual_hash_info": {"status": "Not calculated yet"}
        }

        if current_screenshot_info["base64"] and scan_options.get("Perceptual Hash"):
            p_hash_data = screenshot_utils.calculate_perceptual_hash(current_screenshot_info["base64"])
            current_screenshot_info["perceptual_hash_info"] = p_hash_data
        elif not scan_options.get("Perceptual Hash"):
            current_screenshot_info["perceptual_hash_info"] = {"status": "Scan not selected"}
        elif current_screenshot_info["error"]:
            current_screenshot_info["perceptual_hash_info"] = {"error": f"Not calculated due to screenshot error"}
        else:
            current_screenshot_info["perceptual_hash_info"] = {"error": "Not calculated, screenshot data was empty."}
        results["screenshot_info"] = current_screenshot_info
    elif "Screenshot" in scan_options:
        results["screenshot_info"] = {"status": "Scan not selected",
                                      "perceptual_hash_info": {"status": "Scan not selected"}}

    return results


async def scan_async(urls, scan_options, delay_seconds, screenshot_type, screenshot_viewport):
    # ... (scan_async function remains the same as the previous full version) ...
    # ... (It calls perform_scan, which now uses the imported CONFIG_VT_API_KEY) ...
    semaphore = asyncio.Semaphore(3)

    async def scan_with_semaphore(url, scan_opts, delay, ss_type, ss_viewport):
        async with semaphore:
            print(f"Starting scan for {url} with options: {scan_opts}")
            return await perform_scan(url, scan_opts, delay, ss_type, ss_viewport)

    tasks_with_semaphore = [
        scan_with_semaphore(url, scan_options, delay_seconds, screenshot_type, screenshot_viewport)
        for url in urls
    ]

    results_or_exceptions = await asyncio.gather(*tasks_with_semaphore, return_exceptions=True)

    processed_results = []
    for i, res_or_exc in enumerate(results_or_exceptions):
        input_url_for_error = urls[i] if i < len(urls) else "Unknown URL"
        domain_for_error = extract_domain(input_url_for_error)  # utils.common_utils.extract_domain

        if isinstance(res_or_exc, Exception):
            print(f"Critical error during scan for {input_url_for_error}: {res_or_exc}")
            traceback.print_exc()
            error_result = {
                "input_url": input_url_for_error,
                "domain": domain_for_error,
                "error": f"Critical error during scan: {type(res_or_exc).__name__}",
                "scan_options_used": scan_options,
                # Initialize all sections with an error message
                "resolved_ip_info": {"error": "Scan failed due to critical error"},
                "whois_info": {"error": "Scan failed due to critical error"},
                "ssl_certificate_info": {"error": "Scan failed due to critical error"},
                "html_snippet_info": {"error": "Scan failed due to critical error"},
                "http_headers_info": {"error": "Scan failed due to critical error"},
                "robots_txt_info": {"error": "Scan failed due to critical error"},
                "sitemap_xml_info": {"error": "Scan failed due to critical error"},
                "favicon_info": {"error": "Scan failed due to critical error"},
                "dns_records_info": {"error": "Scan failed due to critical error"},
                "jarm_hash_info": {"error": "Scan failed due to critical error"},
                "virustotal_scan_info": {"error": "Scan failed due to critical error"},
                "screenshot_info": {
                    "error": "Scan failed due to critical error",
                    "screenshot_mode": screenshot_type,  # Keep config options
                    "viewport_preset": screenshot_viewport,
                    "base64": None,
                    "perceptual_hash_info": {"error": "Scan failed due to critical error"}
                }
            }
            processed_results.append(error_result)
        elif isinstance(res_or_exc, dict) and res_or_exc.get("error") == "Invalid domain extracted.":
            processed_results.append(res_or_exc)
        else:
            processed_results.append(res_or_exc)
    return processed_results