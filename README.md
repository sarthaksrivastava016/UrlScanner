# URL Scanner Pro

A Streamlit web application to scan URLs and gather comprehensive information including WHOIS, SSL Certificates, VirusTotal reputation, JARM fingerprint, and webpage screenshots.

## Features

* WHOIS Lookup
* SSL Certificate Information
* IP Resolution
* Raw HTML Snippet
* VirusTotal Scan (requires API key)
* JARM Hash Calculation (requires `jarm.py`)
* Webpage Screenshot (Full Page or Visible Window, configurable delay)
* User-friendly web interface with Streamlit.

## Prerequisites

* Python 3.8+
* Pip
* Git
* The `jarm.py` script (must be placed in the project root) - *Note: You'll need to source this script separately.*

## Setup

1.  **Clone the repository (or download the files):**
    ```bash
    git clone [https://github.com/NamasteSecure/YOUR-REPO-NAME.git](https://github.com/NamasteSecure/YOUR-REPO-NAME.git)
    cd YOUR-REPO-NAME
    ```

2.  **Create a `requirements.txt` file with the following content (or use the one provided):**
    ```text
    streamlit
    whois
    python-whois
    requests
    validators
    playwright
    asyncio
    nest-asyncio
    ```

3.  **(Recommended) Use the setup script:**
    * **For macOS/Linux:**
        ```bash
        chmod +x setup_and_run.sh
        ./setup_and_run.sh
        ```
    * **For Windows:**
        ```bash
        setup_and_run.bat
        ```
    These scripts will create a virtual environment, install dependencies, and install Playwright browsers.

4.  **Manual Setup (if not using setup scripts):**
    * Create a virtual environment:
        ```bash
        python -m venv venv
        ```
    * Activate it:
        * Windows: `.\venv\Scripts\activate`
        * macOS/Linux: `source venv/bin/activate`
    * Install dependencies:
        ```bash
        pip install -r requirements.txt
        ```
    * Install Playwright browsers:
        ```bash
        playwright install
        ```

5.  **Configure API Key:**
    Open `scanner_functions.py` and replace `"YOUR_VIRUSTOTAL_API_KEY"` with your actual VirusTotal API key.

## Running the Application

1.  Activate the virtual environment (if not already active):
    * Windows: `.\venv\Scripts\activate`
    * macOS/Linux: `source venv/bin/activate`
2.  Run the Streamlit app:
    ```bash
    streamlit run run_app.py
    ```
3.  Open your web browser and go to the local URL provided by Streamlit (usually `http://localhost:8501`).

## Usage

* Enter URLs (one per line) in the text area.
* Set the desired screenshot delay.
* Choose the screenshot type (Full Page or Visible Window).
* Click "Scan URLs".