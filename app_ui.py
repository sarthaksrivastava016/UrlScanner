import streamlit as st
import json
import asyncio
from scanner_engine import scan_async
from utils.common_utils import format_ssl_distinguished_name
from collectors.screenshot_utils import VIEWPORT_PRESETS

# Define available scan modules and their default states for the sidebar
AVAILABLE_SCAN_MODULES = {
    "Basic Network Info": True,
    "WHOIS": True,
    "SSL Certificate (Basic)": True,
    "JARM": True,
    "HTTP Headers": True,
    "HTML Snippet": True,
    "Favicon": True,
    "Robots.txt": True,
    "Sitemap.xml": True,
    "DNS Records": True,
    "Screenshot": True,
    "Perceptual Hash": True,
    "VirusTotal Scan": True,
}


# --- Helper function to display key-value information neatly (refined) ---
def display_simple_key_info(data_dict, keys_to_display_map, title="Key Information:"):
    if not isinstance(data_dict, dict):
        st.caption("Data not available in expected format.")
        return

    st.markdown(f"**{title}**")
    found_any = False
    for data_key, display_name in keys_to_display_map.items():
        value = data_dict.get(data_key)
        if value is not None:
            if isinstance(value, list):
                value_str = ", ".join(map(str, value)) if value else "N/A"
            else:
                value_str = str(value)
            st.text(f"{display_name}: {value_str}")
            found_any = True
    if not found_any:
        st.caption("No key information available or relevant fields are empty.")


# --- Custom display function for VirusTotal results (MODIFIED) ---
def display_virustotal_summary(info):
    """Displays VirusTotal summary and vendor details directly (no inner expander)."""
    if not isinstance(info, dict) or info.get("status") == "Scan not selected":
        # This case should ideally be handled before calling this function
        # by checking scan_options, but as a safeguard:
        if info.get("status") == "Scan not selected":
            st.caption("⏩ VirusTotal scan was not selected.")
        return

    # If the main info dict itself has an error, it's usually displayed before this func is called.
    # But if the error is specific to VT data within a successful scan, handle here.
    if info.get("error") and not (info.get("summary") or info.get("vendors")):  # Only show error if no data at all
        st.warning(f"⚠️ VirusTotal: {info.get('error')}")
        return

    summary = info.get("summary")
    vendors = info.get("vendors")

    if summary:
        st.markdown("**Scan Summary:**")
        s_col1, s_col2, s_col3 = st.columns(3)
        with s_col1:
            st.metric("🔴 Malicious", summary.get("malicious", 0))
        with s_col2:
            st.metric("🟡 Suspicious", summary.get("suspicious", 0))
        with s_col3:
            st.metric("🟢 Harmless", summary.get("harmless", 0))

        if summary.get("reputation") is not None:
            st.markdown(f"**Overall Reputation Score:** {summary.get('reputation')}")
        if summary.get("last_analysis_date"):
            from datetime import datetime
            try:
                last_scan_dt = datetime.fromtimestamp(summary["last_analysis_date"])
                st.caption(f"Last analysis: {last_scan_dt.strftime('%Y-%m-%d %H:%M:%S UTC')}")
            except Exception:
                st.caption(f"Last analysis timestamp: {summary['last_analysis_date']}")
    else:
        st.caption("No VirusTotal summary statistics available.")  # Changed from warning if no data

    if vendors:
        st.markdown("**Vendor Details:**")  # Changed from expander
        st.json(vendors)  # Display vendors JSON directly
    elif not summary:  # If no summary and no vendors
        st.info("ℹ️ No detailed VirusTotal analysis results found.")


# --- Main UI Function ---
def main_ui():
    st.set_page_config(page_title="URL Scanner Pro 🕵️", layout="wide", page_icon="🕵️")

    st.markdown("<h1 style='text-align: center; color: #4A4A4A;'>🕵️ URL Scanner Pro v2.2 ✨</h1>",
                unsafe_allow_html=True)
    st.markdown("""
    <p align="center">
    An advanced tool to dissect URLs and domains. Gather comprehensive intelligence from various sources.
    Configure your scan preferences in the sidebar.
    </p>
    """, unsafe_allow_html=True)
    st.markdown("---")

    # --- Sidebar for Configuration (Same as before) ---
    with st.sidebar:
        st.title("⚙️ Scan Configuration")
        st.markdown("---")

        default_urls = "https://www.google.com/\nhttps://streamlit.io"
        input_urls = st.text_area(
            "🔗 **Enter URLs (one per line):**", value=default_urls, height=120,
            help="Provide full URLs (e.g., https://example.com) or domains (e.g., example.com)."
        ).strip()
        st.markdown("---")

        st.subheader("📄 Content & Analysis")
        scan_options = {}
        content_modules = ["HTML Snippet", "Favicon", "HTTP Headers", "Robots.txt", "Sitemap.xml"]
        for module in content_modules:
            scan_options[module] = st.checkbox(module, value=AVAILABLE_SCAN_MODULES.get(module, True))

        st.markdown("---")
        st.subheader("🌐 Network & DNS")
        network_modules = ["Basic Network Info", "WHOIS", "SSL Certificate (Basic)", "DNS Records", "JARM"]
        for module in network_modules:
            scan_options[module] = st.checkbox(module, value=AVAILABLE_SCAN_MODULES.get(module, True))

        st.markdown("---")
        st.subheader("🖼️ Screenshot & Visuals")
        scan_options["Screenshot"] = st.checkbox("Screenshot", value=AVAILABLE_SCAN_MODULES.get("Screenshot", True))

        delay_seconds_input = 3
        screenshot_type_input = "Visible Window"
        screenshot_viewport_input = "Desktop HD (1920x1080)"

        if scan_options["Screenshot"]:
            scan_options["Perceptual Hash"] = st.checkbox("Perceptual Hash",
                                                          value=AVAILABLE_SCAN_MODULES.get("Perceptual Hash", True),
                                                          help="Calculates a hash based on screenshot content.")

            delay_seconds_input = st.number_input(
                "⏱️ Delay (s):", min_value=0, max_value=60, value=3, step=1,
                help="Wait after page load before taking screenshot."
            )
            screenshot_type_input = st.radio(
                "📸 Type:", ("Full Page", "Visible Window"), index=1, horizontal=True,
                help="Full page or just visible viewport."
            )
            default_viewport_index = 0
            viewport_keys = list(VIEWPORT_PRESETS.keys())
            try:
                default_viewport_index = viewport_keys.index(screenshot_viewport_input)
            except ValueError:
                default_viewport_index = viewport_keys.index(
                    "Default Viewport") if "Default Viewport" in viewport_keys else 0

            screenshot_viewport_input = st.selectbox(
                "🖥️ Viewport:", options=viewport_keys, index=default_viewport_index,
                help="Emulate device viewport for screenshot."
            )
        else:
            scan_options["Perceptual Hash"] = False

        st.markdown("---")
        st.subheader("🛡️ Security")
        scan_options["VirusTotal Scan"] = st.checkbox("VirusTotal Scan",
                                                      value=AVAILABLE_SCAN_MODULES.get("VirusTotal Scan", True))

        st.markdown("---")
        scan_button = st.button("🚀 Initiate Scan", type="primary", use_container_width=True)

    # --- Main Area for Results (Scan button logic and result loop) ---
    if scan_button:
        if not input_urls:
            st.warning("⚠️ Please enter at least one URL to scan.")
            return  # Changed from st.stop()

        urls_list = [line.strip() for line in input_urls.splitlines() if line.strip()]
        if not urls_list:
            st.warning("⚠️ No valid URLs found. Please check your input.")
            return

        unique_urls_list = sorted(list(set(urls_list)))
        if len(unique_urls_list) != len(urls_list):
            st.info(
                f"ℹ️ Removed {len(urls_list) - len(unique_urls_list)} duplicate URL(s). Scanning {len(unique_urls_list)} unique URL(s).")

        num_to_scan = len(unique_urls_list)
        progress_text = f"Initializing scan for {num_to_scan} URL(s)... Please wait."
        scan_progress_bar = st.progress(0, text=progress_text)

        results_data = []
        try:
            results_data = asyncio.run(scan_async(
                unique_urls_list,
                scan_options,
                delay_seconds_input,
                screenshot_type_input,
                screenshot_viewport_input
            ))
        except Exception as e:
            st.error(f"🚨 An unexpected critical error occurred during scan orchestration: {e}")
            import traceback
            with st.expander("Error Details"):
                st.code(traceback.format_exc())
            scan_progress_bar.empty()
            return
        finally:
            scan_progress_bar.empty()

        if not results_data:
            st.info(
                "ℹ️ No results were returned from the scan operation. This might be due to errors or no data found for selected modules.")
            return

        st.success(f"✅ Scan batch completed! Displaying results for {len(results_data)} URL(s).")
        st.markdown("---")

        for i, res_data in enumerate(results_data):
            with st.container(border=True):
                st.header(f"🔎 Analysis for: `{res_data.get('input_url', 'N/A')}`", anchor=False)

                # Handle critical errors for this specific URL scan
                if res_data.get("error") and "Critical error during scan" in res_data.get("error", ""):
                    st.error(f"🚨 Critical Scan Error for `{res_data.get('input_url', '')}`: {res_data.get('error')}")
                    st.divider()
                    continue
                if res_data.get("error") == "Invalid domain extracted.":
                    st.error(f"🚨 Could not process `{res_data.get('input_url', '')}`: Invalid domain or URL format.")
                    st.divider()
                    continue

                # --- Favicon and Basic Info (Displayed more prominently) ---
                col_fav_basic1, col_fav_basic2 = st.columns([1, 3])  # Adjusted column ratio
                with col_fav_basic1:
                    if scan_options.get("Favicon"):
                        st.markdown("##### ✨ Favicon")
                        favicon_info = res_data.get("favicon_info", {})
                        if favicon_info.get("error"):
                            st.caption(f"⚠️ {favicon_info.get('error')}")
                        elif favicon_info.get("data_base64"):
                            st.image(
                                f"data:{favicon_info.get('mime_type', 'image/x-icon')};base64,{favicon_info['data_base64']}",
                                width=64)
                        else:
                            st.caption("Not found.")

                with col_fav_basic2:
                    if scan_options.get("Favicon"):
                        favicon_info_data = res_data.get("favicon_info", {})
                        if favicon_info_data and not favicon_info_data.get("error") and favicon_info_data.get(
                                "hash_sha256"):
                            st.markdown(f"**Favicon URL:**")
                            st.code(favicon_info_data.get('url', 'N/A'), language=None)
                            st.markdown(f"**Favicon SHA256:**")
                            st.code(favicon_info_data.get('hash_sha256', 'N/A'), language=None)
                        elif scan_options.get("Favicon") and not (favicon_info_data and not favicon_info_data.get(
                                "error")):  # If selected but no valid data
                            st.caption("Favicon details not available.")

                    if scan_options.get("Basic Network Info"):
                        st.markdown("##### 🌐 Basic Network")
                        st.text(f"Processed Domain: {res_data.get('domain', 'N/A')}")
                        ip_info_val = res_data.get("resolved_ip_info", {})
                        if ip_info_val.get("error"):
                            st.text(f"IP Address: Error - {ip_info_val['error']}")
                        elif ip_info_val.get("ip"):
                            st.text(f"IP Address: {ip_info_val['ip']}")
                        else:
                            st.text("IP Address: Not resolved or scan not selected.")
                st.markdown("---")

                # --- JARM and Perceptual Hash side-by-side ---
                col_hash1, col_hash2 = st.columns(2)
                with col_hash1:
                    if scan_options.get("JARM"):
                        st.markdown("##### 🛡️ JARM Hash")
                        jarm_info = res_data.get("jarm_hash_info", {})
                        if jarm_info.get("error"):
                            st.warning(f"⚠️ {jarm_info.get('error')}")
                        elif jarm_info.get("hash"):
                            st.code(jarm_info.get("hash"), language=None)
                        else:
                            st.caption("Not found or JARM scan not selected.")

                with col_hash2:
                    if scan_options.get("Perceptual Hash") and scan_options.get("Screenshot"):
                        st.markdown("##### 👁️ Perceptual Hash")
                        p_hash_info = res_data.get("screenshot_info", {}).get("perceptual_hash_info", {})
                        if p_hash_info.get("error"):
                            st.warning(f"⚠️ {p_hash_info.get('error')}")
                        elif p_hash_info.get("hash"):
                            st.code(f"{p_hash_info.get('hash')} ({p_hash_info.get('method', 'pHash')})", language=None)
                        else:
                            st.caption("Not calculated (e.g., no screenshot or pHash scan not selected).")
                if scan_options.get("JARM") or (scan_options.get("Perceptual Hash") and scan_options.get("Screenshot")):
                    st.markdown("---")

                # --- Screenshot ---
                if scan_options.get("Screenshot"):
                    ss_info = res_data.get("screenshot_info", {})
                    with st.expander(
                            f"🖼️ Webpage Screenshot ({ss_info.get('mode', 'N/A')} - {ss_info.get('viewport_preset', 'N/A')})",
                            expanded=False):
                        if ss_info.get("error"):
                            st.warning(f"⚠️ {ss_info.get('error')}")
                        elif ss_info.get("base64"):
                            st.image(f"data:image/png;base64,{ss_info['base64']}", use_container_width=True)
                        else:
                            st.info("ℹ️ Screenshot not available.")
                    st.markdown("---")

                    # --- Tabs for Detailed Information ---
                tab_config = {
                    "WHOIS": ("📜 WHOIS", "whois_info",
                              {"registrar": "Registrar", "creation_date": "Creation Date",
                               "expiration_date": "Expiration Date", "updated_date": "Updated Date",
                               "name_servers": "Name Servers"},
                              lambda info_dict: st.json(info_dict)),
                    "SSL Certificate (Basic)": ("🔒 SSL Cert", "ssl_certificate_info",
                                                {"subject_str": "Subject", "issuer_str": "Issuer",
                                                 "notBefore": "Valid From", "notAfter": "Valid Until",
                                                 "serialNumber": "Serial Number"},
                                                lambda info_dict: st.json(info_dict)),
                    "HTTP Headers": ("📋 HTTP Headers", "http_headers_info",
                                     # Key info for headers will be from the nested 'headers' dict
                                     {"Content-Type": "Content-Type", "Server": "Server", "Date": "Date",
                                      "Strict-Transport-Security": "HSTS", "X-Frame-Options": "XFO"},
                                     lambda info_dict: st.json(
                                         info_dict.get("headers") if isinstance(info_dict, dict) else info_dict)),
                    "DNS Records": ("🌐 DNS Records", "dns_records_info", None,
                                    lambda info_dict: st.json(
                                        info_dict.get("records") if isinstance(info_dict, dict) else info_dict)),
                    "HTML Snippet": ("📄 HTML", "html_snippet_info", None,
                                     lambda info_dict: st.code(info_dict.get("html", "Not available"),
                                                               language="html") if isinstance(info_dict,
                                                                                              dict) and info_dict.get(
                                         "html") else st.caption(info_dict.get("error", "Not available"))),
                    "Robots.txt": ("🚫 Robots.txt", "robots_txt_info", None,
                                   lambda info_dict: st.code(info_dict.get("content", "Not available"),
                                                             language="text") if isinstance(info_dict,
                                                                                            dict) and info_dict.get(
                                       "content") else st.caption(
                                       info_dict.get("error", "Not available or not found"))),
                    "Sitemap.xml": ("🗺️ Sitemap.xml", "sitemap_xml_info", None,
                                    lambda info_dict: st.code(info_dict.get("content", "Not available"),
                                                              language="xml") if isinstance(info_dict,
                                                                                            dict) and info_dict.get(
                                        "content") else st.caption(
                                        info_dict.get("error", "Not available or not found"))),
                    "VirusTotal Scan": ("🔬 VirusTotal", "virustotal_scan_info", None,
                                        display_virustotal_summary)  # Uses the dedicated display function
                }

                active_tab_titles_disp = [tab_config[module_name][0] for module_name in tab_config if
                                          scan_options.get(module_name)]

                if active_tab_titles_disp:
                    created_tabs = st.tabs(active_tab_titles_disp)
                    current_tab_idx = 0
                    for module_name, (tab_display_name, data_key, key_info_map, full_data_fn) in tab_config.items():
                        if scan_options.get(module_name):  # Check if this module was selected for scan
                            with created_tabs[current_tab_idx]:
                                st.markdown(f"##### {tab_display_name}")  # Title inside tab
                                info_data = res_data.get(data_key, {})

                                if isinstance(info_data, dict) and info_data.get("status") == "Scan not selected":
                                    st.caption("⏩ Scan not selected for this item.")
                                elif isinstance(info_data, dict) and info_data.get("error"):
                                    st.warning(f"⚠️ {info_data.get('error')}")
                                elif info_data:
                                    data_for_keys = info_data  # Default to using the main info_data for keys

                                    # Specific handling for nested data structures for key info
                                    if data_key == "ssl_certificate_info" and isinstance(info_data, dict):
                                        formatted_ssl_info = info_data.copy()
                                        formatted_ssl_info["subject_str"] = format_ssl_distinguished_name(
                                            info_data.get("subject"))
                                        formatted_ssl_info["issuer_str"] = format_ssl_distinguished_name(
                                            info_data.get("issuer"))
                                        data_for_keys = formatted_ssl_info
                                    elif data_key == "http_headers_info" and isinstance(info_data, dict):
                                        st.caption(
                                            f"Status: {info_data.get('status_code', 'N/A')} | Final URL: {info_data.get('final_url', 'N/A')}")
                                        data_for_keys = info_data.get("headers", {})  # Key info from nested dict

                                    if key_info_map:  # Display key info if map is provided
                                        display_simple_key_info(data_dict=data_for_keys,
                                                                keys_to_display_map=key_info_map, title="Key Details:")

                                    # Full data display using expander and the specific function
                                    if full_data_fn:
                                        with st.expander("View Full Data / Details"):
                                            full_data_fn(info_data)  # Pass original info_data for full context
                                    # If no specific full_data_fn but we have key_info, and data is dict, offer raw JSON
                                    elif key_info_map and isinstance(info_data, dict) and not full_data_fn:
                                        with st.expander("View Raw JSON"):
                                            st.json(info_data)
                                    # If no key_info_map and no full_data_fn, but it's a non-string/list, show JSON
                                    elif not key_info_map and not full_data_fn and isinstance(info_data, dict):
                                        st.json(info_data)
                                    # If it's just a string and no key_info_map/full_data_fn, it's likely already displayed by basic display logic or handled by specific lambda in tab_config.
                                else:
                                    st.info("ℹ️ No data available or fetch failed for this section.")
                            current_tab_idx += 1

                # Download button
                try:
                    json_download_data = json.dumps(res_data, indent=2, default=str)
                    # Create a more robust filename, avoiding issues with bad characters from URL/domain
                    input_url_part = res_data.get('input_url', 'unknown_url').split('/')[-1] if res_data.get(
                        'input_url') else f"url_{i}"
                    domain_fn_part = res_data.get('domain', 'scanned_domain').replace("/", "_").replace(":", "_")
                    safe_filename_part = "".join(
                        c if c.isalnum() or c in ('_', '-') else '_' for c in f"{domain_fn_part}_{input_url_part}")[:50]

                    st.download_button(
                        label=f"📥 Download Full JSON Report for {res_data.get('domain', 'N/A')}",
                        data=json_download_data,
                        file_name=f"scan_result_{safe_filename_part}.json",
                        mime="application/json",
                        key=f"download_json_{i}_{safe_filename_part}"
                    )
                except Exception as e_json:
                    st.error(f"🚨 JSON Download Prep Error: {e_json}")
                st.write("")  # Spacer at the end of each URL's result container

        else:
            st.info(
                "✨ Configure your scan preferences using the sidebar and click 'Initiate Scan' to begin your investigation!")


if __name__ == '__main__':
    main_ui()