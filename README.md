# AI-Driven Multi-Agent Cyber Threat Intelligence System

A Streamlit dashboard for IP-based cyber threat intelligence and adaptive defense decision support.

## Features
- Validates public, private, loopback, and link-local IPv4/IPv6 addresses.
- Retrieves public-IP reputation information from AbuseIPDB and AlienVault OTX.
- Retrieves approximate public-IP geolocation and displays it on a map.
- Uses an autoencoder anomaly detector and three independently trained PPO demonstration agents.
- Calculates a threat score and displays a simulated defense recommendation.
- Stores investigation history in SQLite and supports CSV/TXT downloads.

## Project files
- `app.py` — Streamlit frontend and analysis application.
- `requirements.txt` — Python dependencies.
- `.streamlit/config.toml` — Streamlit appearance and server settings.
- `.streamlit/secrets.toml.example` — template for API credentials (not actual keys).
- `.gitignore` — prevents secrets, databases, and local files from being committed.

## Run locally in VS Code (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks activation, run this for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Configure API keys locally
Create `.streamlit/secrets.toml` (the real file is ignored by Git) with:

```toml
ABUSEIPDB_KEY = "your_abuseipdb_api_key"
OTX_KEY = "your_alienvault_otx_api_key"
```

You can still test IP validation and local/private IP handling without API keys. Public-IP threat-intelligence results require valid API keys.

## Deploy on Streamlit Community Cloud
1. Push this project folder to a GitHub repository.
2. In Streamlit Community Cloud, create an app and select that repository, branch, and `app.py` as the main file.
3. Open the app's settings and add the following under **Secrets** (TOML format):

```toml
ABUSEIPDB_KEY = "your_abuseipdb_api_key"
OTX_KEY = "your_alienvault_otx_api_key"
```

4. Save and wait for the app to build.

## Push to GitHub from VS Code
Open this folder in VS Code, then choose **Terminal → New Terminal**. Create an empty GitHub repository first, then run:

```powershell
git init
git add .
git status
git commit -m "Add Streamlit cyber threat intelligence app"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
git push -u origin main
```

Replace the remote URL with your actual GitHub repository URL. If `origin` already exists, use `git remote set-url origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git` instead of `git remote add origin ...`.

For later updates:

```powershell
git add .
git commit -m "Update Streamlit dashboard"
git push
```

## Important prototype limitations
- Private/local addresses are accepted but are not scanned; external reputation and geolocation APIs are skipped for them.
- IP geolocation is approximate and does not identify a person's exact location.
- The autoencoder and PPO agents are trained on synthetic demonstration data, not a production cybersecurity dataset.
- The PPO agents are independently trained. The final coordinator uses predefined thresholds.
- `ISOLATE (SIMULATED)` is a recommendation only; the application does not block IP addresses or change firewall rules.
- Streamlit Community Cloud's local SQLite file may not be durable across app restarts/redeployments. Use a managed database if persistent shared history is required.
