# 1. Imports
import streamlit as st
import warnings
import os
import ipaddress
import sqlite3
from datetime import datetime, timezone
import requests
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import tensorflow as tf
print("DEBUG: TensorFlow imported")
import plotly.graph_objects as go
import gymnasium as gym

from gymnasium import spaces
from stable_baselines3 import PPO
print("DEBUG: Stable Baselines imported")
from tensorflow.keras import Model
from tensorflow.keras.layers import Input, Dense

st.set_page_config(
    page_title="AI Cyber Threat Intelligence System",
    page_icon="🛡️",
    layout="wide"
)


warnings.filterwarnings("ignore")
np.random.seed(42)
tf.random.set_seed(42)

print("Libraries imported successfully.")

# 3. API keys (set these in Streamlit secrets or environment variables)
def read_secret(name):
    try:
        return str(st.secrets.get(name, os.getenv(name, ""))).strip()
    except Exception:
        return str(os.getenv(name, "")).strip()

ABUSEIPDB_KEY = read_secret("ABUSEIPDB_KEY")
OTX_KEY = read_secret("OTX_KEY")

# 4. Database
DB_PATH = "cyber_threat_history.db"
conn = sqlite3.connect(DB_PATH, check_same_thread=False)

conn.execute("""
CREATE TABLE IF NOT EXISTS threat_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    timestamp TEXT,
    country TEXT,
    threat_score REAL,
    risk_level TEXT,
    anomaly_score REAL,
    detection_agent TEXT,
    response_agent TEXT,
    monitoring_agent TEXT,
    final_decision TEXT
)
""")
conn.commit()

# 5. IP validation
def validate_ip(raw_ip):
    """Validate IPv4/IPv6 and identify public versus local addresses."""
    ip = str(raw_ip).strip().strip('"').strip("'")

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return None, False, "Invalid IP address"

    if ip_obj.is_global:
        return ip_obj, True, "Public Global IP"

    if ip_obj.is_loopback:
        return ip_obj, False, "Loopback IP"

    if ip_obj.is_private:
        return ip_obj, False, "Private / Local IP"

    if ip_obj.is_link_local:
        return ip_obj, False, "Link-Local IP"

    return ip_obj, False, "Reserved or unsupported IP address"


# 6. External threat-intelligence APIs
def get_abuseipdb_data(ip):
    if not ABUSEIPDB_KEY:
        raise RuntimeError("AbuseIPDB API key not provided.")

    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={
            "Key": ABUSEIPDB_KEY,
            "Accept": "application/json"
        },
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=20
    )
    response.raise_for_status()
    data = response.json().get("data", {})

    return {
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "abuse_country": data.get("countryCode", "Unknown"),
        "isp": data.get("isp", "Unknown"),
        "last_reported": data.get("lastReportedAt", "Unknown")
    }

def get_otx_data(ip):
    if not OTX_KEY:
        raise RuntimeError("AlienVault OTX API key not provided.")

    ip_obj = ipaddress.ip_address(ip)
    indicator_type = "IPv6" if ip_obj.version == 6 else "IPv4"

    response = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/"
        f"{indicator_type}/{ip}/general",
        headers={"X-OTX-API-KEY": OTX_KEY},
        timeout=20
    )
    response.raise_for_status()
    data = response.json()

    return {
        "otx_pulses": data.get("pulse_info", {}).get("count", 0)
    }


# 7. IP geolocation API
# Geolocation is approximate and applies to public IP addresses only.
def get_ip_location(ip):

    # First API: ipwho.is
    try:
        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=20
        )
        response.raise_for_status()

        data = response.json()

        if data.get("success") is True:
            latitude = data.get("latitude")
            longitude = data.get("longitude")

            if latitude is not None and longitude is not None:
                connection = data.get("connection", {})
                timezone_data = data.get("timezone", {})

                return {
                    "city": data.get("city") or "Unknown",
                    "region": data.get("region") or "Unknown",
                    "country": data.get("country") or "Unknown",
                    "country_code": data.get("country_code") or "",
                    "latitude": float(latitude),
                    "longitude": float(longitude),
                    "postal_code": data.get("postal") or "Unknown",
                    "timezone": timezone_data.get("id", "Unknown"),
                    "organization": connection.get("org", "Unknown"),
                    "isp": connection.get("isp", "Unknown")
                }

    except Exception as error:
        print("Primary location API failed:", error)

    # Backup API: ipapi.co
    try:
        response = requests.get(
            f"https://ipapi.co/{ip}/json/",
            timeout=20
        )
        response.raise_for_status()

        data = response.json()

        latitude = data.get("latitude")
        longitude = data.get("longitude")

        if (
            not data.get("error")
            and latitude is not None
            and longitude is not None
        ):
            return {
                "city": data.get("city") or "Unknown",
                "region": data.get("region") or "Unknown",
                "country": data.get("country_name") or "Unknown",
                "country_code": data.get("country_code") or "",
                "latitude": float(latitude),
                "longitude": float(longitude),
                "postal_code": data.get("postal") or "Unknown",
                "timezone": data.get("timezone") or "Unknown",
                "organization": data.get("org") or "Unknown",
                "isp": data.get("org") or "Unknown"
            }

    except Exception as error:
        print("Backup location API failed:", error)

    raise RuntimeError("Both geolocation APIs failed to return coordinates.")

def empty_ip_result(ip):
    """Return a consistent result structure for every IP analysis."""
    return {
        "ip": ip,
        "ip_type": "Unknown",
        "abuseipdb_status": "Skipped",
        "otx_status": "Skipped",
        "location_status": "Skipped",
        "abuse_score": None,
        "total_reports": None,
        "abuse_country": "Unknown",
        "isp": "Unknown",
        "last_reported": "Unknown",
        "otx_pulses": None,
        "city": "Unknown",
        "region": "Unknown",
        "country": "Unknown",
        "country_code": "",
        "latitude": None,
        "longitude": None,
        "postal_code": "Unknown",
        "timezone": "Unknown",
        "organization": "Unknown",
        "api_errors": "None"
    }


def collect_threat_data(ip):
    """Collect external intelligence for a public IP address."""
    result = empty_ip_result(ip)
    result["ip_type"] = "Public Global IP"
    errors = []

    try:
        result.update(get_abuseipdb_data(ip))
        result["abuseipdb_status"] = "Success"
    except Exception as error:
        result["abuseipdb_status"] = "Failed"
        errors.append("AbuseIPDB: " + str(error))

    try:
        result.update(get_otx_data(ip))
        result["otx_status"] = "Success"
    except Exception as error:
        result["otx_status"] = "Failed"
        errors.append("AlienVault OTX: " + str(error))

    try:
        result.update(get_ip_location(ip))
        result["location_status"] = "Success"
    except Exception as error:
        result["location_status"] = "Failed"
        errors.append("Geolocation: " + str(error))

    result["api_errors"] = " | ".join(errors) if errors else "None"
    return result

def process_ip(ip):
    """
    Public IP: query external APIs.
    Local/private IP: accept the address but skip public-IP APIs.
    This does not scan the user's device or local network.
    """
    ip_obj, is_public, ip_type = validate_ip(ip)

    if ip_obj is None:
        return None

    if is_public:
        result = collect_threat_data(str(ip_obj))
        result["ip_type"] = ip_type
        result["is_local"] = False
        return result

    if ip_type in ("Loopback IP", "Private / Local IP", "Link-Local IP"):
        result = empty_ip_result(str(ip_obj))
        result["ip_type"] = ip_type
        result["is_local"] = True
        result["abuseipdb_status"] = "Skipped - Local IP"
        result["otx_status"] = "Skipped - Local IP"
        result["location_status"] = "Skipped - Local IP"
        result["api_errors"] = (
            "External threat-intelligence and geolocation APIs are skipped "
            "for local/private addresses."
        )
        return result

    return None


# 8. Autoencoder anomaly detector
@st.cache_resource(show_spinner="Training anomaly detection model...")
def load_autoencoder():
    # 8. Autoencoder anomaly detector
    # IMPORTANT: synthetic benign training data is used for this prototype.
    benign_data = np.clip(
        np.random.normal(0.15, 0.08, size=(4000, 6)),
        0,
        1
    ).astype(np.float32)

    input_layer = Input(shape=(6,))
    encoded = Dense(4, activation="relu")(input_layer)
    encoded = Dense(2, activation="relu")(encoded)
    decoded = Dense(4, activation="relu")(encoded)
    decoded = Dense(6, activation="sigmoid")(decoded)

    autoencoder = Model(input_layer, decoded)
    autoencoder.compile(optimizer="adam", loss="mse")
    autoencoder.fit(
        benign_data,
        benign_data,
        epochs=8,
        batch_size=64,
        validation_split=0.1,
        verbose=0
    )

    calibration_reconstruction = autoencoder.predict(
        benign_data[:800], verbose=0
    )
    calibration_errors = np.mean(
        (benign_data[:800] - calibration_reconstruction) ** 2,
        axis=1
    )
    anomaly_threshold = max(
        float(np.percentile(calibration_errors, 95)),
        1e-8

    )
    def calculate_anomaly_score(features):
        """Return normalized reconstruction error between 0 and 1."""
        features = np.asarray(
            features, dtype=np.float32
        ).reshape(1, -1)

        reconstructed = autoencoder.predict(features, verbose=0)
        error = float(np.mean((features - reconstructed) ** 2))

        return float(np.clip(error / anomaly_threshold, 0, 1))


    return autoencoder, anomaly_threshold


 
autoencoder, anomaly_threshold = load_autoencoder()
print("DEBUG: Autoencoder loaded")
def calculate_anomaly_score(features):
    """Return normalized reconstruction error between 0 and 1."""
    features = np.asarray(features, dtype=np.float32).reshape(1, -1)
    reconstructed = autoencoder.predict(features, verbose=0)
    error = float(np.mean((features - reconstructed) ** 2))
    return float(np.clip(error / anomaly_threshold, 0, 1))


# 9. Feature preparation and threat scoring
def safe_number(value, default=0.0):
    try:
        if value is None:
            return default
        number = float(value)
        if not np.isfinite(number):
            return default
        return number
    except (TypeError, ValueError):
        return default

def prepare_features(data, anomaly_score=0.0):
    abuse = safe_number(data.get("abuse_score")) / 100.0
    reports = safe_number(data.get("total_reports"))
    pulses = safe_number(data.get("otx_pulses"))

    reports = (
        np.log1p(max(reports, 0)) / np.log1p(1000)
    )
    pulses = (
        np.log1p(max(pulses, 0)) / np.log1p(100)
    )

    row = conn.execute(
        """
        SELECT COUNT(*), AVG(threat_score)
        FROM threat_history
        WHERE ip=?
        """,
        (data["ip"],)
    ).fetchone()

    count, average_score = row
    historical_risk = (
        safe_number(average_score) / 100.0
        if average_score is not None else 0.0
    )
    repeat_count = min(count / 10.0, 1.0)

    return np.array([
        np.clip(abuse, 0, 1),
        np.clip(reports, 0, 1),
        np.clip(pulses, 0, 1),
        np.clip(anomaly_score, 0, 1),
        np.clip(historical_risk, 0, 1),
        np.clip(repeat_count, 0, 1)
    ], dtype=np.float32)


def calculate_threat_score(data, anomaly_score):
    # A local IP has no external threat-intelligence evidence.
    # Do not present a synthetic anomaly score as a real local threat score.
    if data.get("is_local"):
        return 0.0

    components = []

    if data.get("abuse_score") is not None:
        components.append((
            0.45,
            np.clip(safe_number(data["abuse_score"]) / 100.0, 0, 1)
        ))

    if data.get("total_reports") is not None:
        value = (
            np.log1p(max(safe_number(data["total_reports"]), 0))
            / np.log1p(1000)
        )
        components.append((0.20, min(value, 1)))

    if data.get("otx_pulses") is not None:
        value = (
            np.log1p(max(safe_number(data["otx_pulses"]), 0))
            / np.log1p(100)
        )
        components.append((0.20, min(value, 1)))

    components.append((
        0.15,
        float(np.clip(anomaly_score, 0, 1))
    ))

    weight_sum = sum(weight for weight, _ in components)
    if weight_sum == 0:
        return 0.0

    weighted_score = sum(
        weight * value for weight, value in components
    )

    return round(100 * weighted_score / weight_sum, 2)


def classify_risk(score):
    if score < 20:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 75:
        return "High"
    return "Critical"


# 10. Reinforcement-learning environment and three PPO agents
# These agents are independently trained on synthetic demonstration data.
class CyberSecurityEnv(gym.Env):

    def __init__(self, task):
        super().__init__()

        self.task = task

        self.observation_space = spaces.Box(
            low=0,
            high=1,
            shape=(6,),
            dtype=np.float32
        )

        self.action_space = spaces.Discrete(3)

        self.state = np.zeros(6, dtype=np.float32)
        self.true_risk = 0

    def reset(self, seed=None, options=None):
        super().reset(seed=seed)

        self.true_risk = int(
            self.np_random.choice(
                [0, 1, 2],
                p=[0.5, 0.3, 0.2]
            )
        )

        mean = [0.10, 0.45, 0.85][self.true_risk]

        self.state = np.clip(
            self.np_random.normal(mean, 0.12, size=6),
            0,
            1
        ).astype(np.float32)

        return self.state, {}

    def step(self, action):
        reward = (
            2.0 if int(action) == self.true_risk else -2.0
        )

        if self.task == "response" and int(action) == 2 and self.true_risk == 0:
            reward -= 1.0

        return self.state, reward, True, False, {}



@st.cache_resource(show_spinner="Training the three PPO agents...")
def load_agents():
    print("Training three PPO agents (this may take a few minutes)...")

    env1 = CyberSecurityEnv("detection")
    env2 = CyberSecurityEnv("response")
    env3 = CyberSecurityEnv("monitoring")

    agent1 = PPO(
        "MlpPolicy", env1, verbose=0,
        n_steps=128, batch_size=64,
        learning_rate=3e-4, seed=11
    )
    agent2 = PPO(
        "MlpPolicy", env2, verbose=0,
        n_steps=128, batch_size=64,
        learning_rate=3e-4, seed=22
    )
    agent3 = PPO(
        "MlpPolicy", env3, verbose=0,
        n_steps=128, batch_size=64,
        learning_rate=3e-4, seed=33
    )

    agent1.learn(total_timesteps=3000)
    agent2.learn(total_timesteps=3000)
    agent3.learn(total_timesteps=3000)

    print("All three PPO agents trained.")
    return agent1, agent2, agent3

agent1, agent2, agent3 = load_agents()
print("DEBUG: PPO agents loaded")

def multi_agent_decision(features, threat_score):
    action1, _ = agent1.predict(
        features, deterministic=True
    )
    action2, _ = agent2.predict(
        features, deterministic=True
    )
    action3, _ = agent3.predict(
        features, deterministic=True
    )

    detection_labels = {
        0: "Low",
        1: "Medium",
        2: "High"
    }
    response_labels = {
        0: "ALLOW",
        1: "MONITOR",
        2: "ISOLATE (SIMULATED)"
    }
    monitoring_labels = {
        0: "Normal Monitoring",
        1: "Enhanced Monitoring",
        2: "Critical Monitoring"
    }

    # Transparent threshold-based coordinator.
    # This final coordinator is not a jointly trained RL policy.
    if threat_score >= 75:
        final_decision, risk_level = (
            "ISOLATE (SIMULATED)", "Critical"
        )
    elif threat_score >= 50:
        final_decision, risk_level = (
            "ISOLATE (SIMULATED)", "High"
        )
    elif threat_score >= 20:
        final_decision, risk_level = "MONITOR", "Medium"
    else:
        final_decision, risk_level = "ALLOW", "Low"

    return {
        "detection_agent": detection_labels[int(action1)],
        "response_agent": response_labels[int(action2)],
        "monitoring_agent": monitoring_labels[int(action3)],
        "final_decision": final_decision,
        "risk_level": risk_level

    }


# 11. Database history
def save_to_database(data, threat_score, anomaly_score, agents):
    conn.execute(
        """
        INSERT INTO threat_history
        (
            ip, timestamp, country, threat_score, risk_level,
            anomaly_score, detection_agent, response_agent,
            monitoring_agent, final_decision
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data["ip"],
            datetime.now(timezone.utc).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            data.get("country", "Unknown"),
            threat_score,
            agents["risk_level"],
            anomaly_score,
            agents["detection_agent"],
            agents["response_agent"],
            agents["monitoring_agent"],
            agents["final_decision"]
        )
    )
    conn.commit()


def get_history():
    return pd.read_sql_query(
        """
        SELECT *
        FROM threat_history
        ORDER BY id DESC
        """,
        conn
    )

# 12. Main IP analysis
def analyze_ip(raw_ip):
    ip_obj, is_public, ip_type = validate_ip(raw_ip)

    if ip_obj is None:
        return {
            "error": "Invalid IP address. Example: 8.8.8.8 or 192.168.1.1."
        }

    if not is_public and ip_type not in (
        "Loopback IP",
        "Private / Local IP",
        "Link-Local IP"
    ):
        return {
            "error": "This is a reserved or unsupported IP address."
        }

    ip = str(ip_obj)
    data = process_ip(ip)

    if data is None:
        return {"error": "Unable to process this IP address."}

    # Local IPs are accepted and recorded, but not queried externally.
    if data.get("is_local"):
        anomaly_score = 0.0
        features = np.zeros(6, dtype=np.float32)
        threat_score = 0.0
        data["warning"] = (
            "Local/private IP accepted. External APIs were skipped. "
            "This application does not scan the device or local network."
        )
    else:
        initial_features = prepare_features(data, 0.0)
        anomaly_score = calculate_anomaly_score(initial_features)
        features = prepare_features(data, anomaly_score)
        threat_score = calculate_threat_score(
            data, anomaly_score
        )

        if (
            data["abuseipdb_status"] != "Success"
            and data["otx_status"] != "Success"
        ):
            data["warning"] = (
                "Both threat-intelligence APIs were unavailable. "
                "Results are incomplete; check API keys, quota and internet."
            )

    agents = multi_agent_decision(features, threat_score)

    save_to_database(
        data, threat_score, anomaly_score, agents
    )

    return {
        **data,
        "threat_score": threat_score,
        "anomaly_score": round(float(anomaly_score), 4),
        **agents
    }
# 13. Approximate location map
def make_map(data):

    latitude = data.get("latitude")
    longitude = data.get("longitude")

    if latitude is None or longitude is None:
        fig = go.Figure()

        fig.add_annotation(
            text="Location coordinates unavailable.",
            x=0.5,
            y=0.5,
            xref="paper",
            yref="paper",
            showarrow=False
        )

        fig.update_layout(
            title="Approximate IP Location",
            height=400
        )

        return fig

    latitude = float(latitude)
    longitude = float(longitude)

    fig = go.Figure(
        go.Scattergeo(
            lat=[latitude],
            lon=[longitude],
            mode="markers+text",
            text=[
                f"{data.get('city', 'Unknown')}, "
                f"{data.get('country', 'Unknown')}"
            ],
            textposition="top center",
            marker=dict(
                size=14,
                color="red"
            )
        )
    )

    fig.update_geos(
        showland=True,
        landcolor="lightgreen",
        showocean=True,
        oceancolor="lightblue",
        showcountries=True,
        showcoastlines=True,
        projection_type="natural earth",
        fitbounds="locations"
    )

    fig.update_layout(
        title="Approximate IP Location",
        height=450,
        geo=dict(
            showframe=False
        )
    )

    return fig


# 14. Dashboard report and chart preparation
def build_dashboard_outputs(raw_ip):
    if not raw_ip or not str(raw_ip).strip():
        return "Enter an IP address first.", None, None, get_history()

    result = analyze_ip(raw_ip)

    if "error" in result:
        return result["error"], None, None, get_history()

    report = f"""
CYBER THREAT INTELLIGENCE REPORT
================================

IP ADDRESS
IP: {result['ip']}
IP type: {result['ip_type']}

THREAT INTELLIGENCE
AbuseIPDB status: {result['abuseipdb_status']}
Abuse confidence score: {result.get('abuse_score')}
Total abuse reports: {result.get('total_reports')}
Last reported: {result.get('last_reported')}

AlienVault OTX status: {result['otx_status']}
OTX pulse count: {result.get('otx_pulses')}

APPROXIMATE LOCATION
Location API status: {result['location_status']}
City: {result.get('city')}
Region: {result.get('region')}
Country: {result.get('country')}
Country code: {result.get('country_code')}
Latitude: {result.get('latitude')}
Longitude: {result.get('longitude')}
Postal code: {result.get('postal_code')}
Timezone: {result.get('timezone')}
Organization: {result.get('organization')}
ISP: {result.get('isp')}

MODEL RESULTS
Anomaly score (0 to 1): {result['anomaly_score']}
Overall threat score: {result['threat_score']}/100
Risk level: {result['risk_level']}

MULTI-AGENT RECOMMENDATIONS
Threat Detection Agent: {result['detection_agent']}
Response Intelligence Agent: {result['response_agent']}
Security Monitoring Agent: {result['monitoring_agent']}

FINAL COORDINATOR RECOMMENDATION
{result['final_decision']}

API messages:
{result.get('api_errors')}

{result.get('warning', '')}

IMPORTANT NOTES
- IP geolocation is approximate, not a person's exact location.
- Autoencoder and PPO agents use synthetic demonstration training data.
- The three PPO agents are independently trained.
- The final coordinator uses predefined thresholds.
- Isolation is simulated; this project does not block IP addresses.
- A local IP is accepted as input, but this application does not scan
  the local device, router, or network.
"""

    figure, axis = plt.subplots(figsize=(7, 4))
    abuse_score = result.get("abuse_score")
    abuse_value = safe_number(abuse_score) if abuse_score is not None else 0
    labels = ["Abuse score", "Anomaly score", "Threat score"]
    values = [
        abuse_value,
        result["anomaly_score"] * 100,
        result["threat_score"]
    ]
    axis.bar(labels, values)
    axis.set_ylim(0, 100)
    axis.set_ylabel("Score")
    axis.set_title("Cyber Threat Analysis")
    figure.tight_layout()

    map_figure = make_map(result)
    return report, figure, map_figure, get_history()

# 15. CSV export
def export_report():
    filename = "cyber_threat_intelligence_history.csv"
    get_history().to_csv(filename, index=False)
    return filename


# 16. Streamlit frontend
st.markdown("""
<style>
    .main-title {font-size: 2rem; font-weight: 750; margin-bottom: 0.15rem;}
    .sub-title {color: #8b949e; margin-bottom: 1.2rem;}
    div[data-testid="stMetric"] {border: 1px solid rgba(128,128,128,.25); padding: 12px; border-radius: 12px;}
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="main-title">🛡️ AI Cyber Threat Intelligence</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-title">IP-based threat intelligence · anomaly detection · '
    'multi-agent defense decision support</div>',
    unsafe_allow_html=True
)
st.info(
    "Enter a public IP to retrieve external threat intelligence, or a private/local IP "
    "to validate and record it. Private/local IPs are not scanned and external APIs are skipped."
)

with st.sidebar:
    st.header("⚙️ Configuration")
    st.write("**AbuseIPDB:**", "Configured" if ABUSEIPDB_KEY else "Not configured")
    st.write("**AlienVault OTX:**", "Configured" if OTX_KEY else "Not configured")
    st.caption(
        "Add ABUSEIPDB_KEY and OTX_KEY in Streamlit Cloud → App settings → Secrets. "
        "Never place API keys directly in app.py or GitHub."
    )
    st.divider()
    st.caption("The anomaly detector and three PPO agents are trained from synthetic demonstration data.")

with st.form("ip_analysis_form"):
    ip_input = st.text_input(
        "IP address",
        placeholder="Example: 8.8.8.8 or 192.168.1.1",
        help="Supports public IPv4/IPv6 and private, loopback, or link-local IP addresses."
    )
    submitted = st.form_submit_button("🔍 Analyze IP", type="primary", use_container_width=True)

if submitted:
    if not ip_input.strip():
        st.error("Please enter an IP address.")
    else:
        try:
            with st.spinner("Analyzing IP, retrieving intelligence, and preparing agent recommendations..."):
                report, chart, map_figure, history = build_dashboard_outputs(ip_input)
            if chart is None:
                st.error(report)
                st.session_state.pop("latest_analysis", None)
            else:
                st.session_state["latest_analysis"] = {
                    "report": report,
                    "chart": chart,
                    "map": map_figure,
                    "history": history,
                }
                st.success("Analysis completed.")
        except Exception as error:
            st.error("The analysis could not be completed. Check the app logs for technical details.")
            st.exception(error)

if "latest_analysis" in st.session_state:
    latest = st.session_state["latest_analysis"]
    report_text = latest["report"]

    # Extract key values from the generated report for dashboard metric cards.
    import re
    score_match = re.search(r"Overall threat score: ([0-9.]+)", report_text)
    risk_match = re.search(r"Risk level: ([A-Za-z]+)", report_text)
    ip_match = re.search(r"IP: ([^\n]+)", report_text)
    decision_match = re.search(r"\n(ISOLATE \(SIMULATED\)|MONITOR|ALLOW)\n", report_text)

    metric_cols = st.columns(4)
    metric_cols[0].metric("IP address", ip_match.group(1) if ip_match else "—")
    metric_cols[1].metric("Threat score", f"{score_match.group(1)}/100" if score_match else "—")
    metric_cols[2].metric("Risk level", risk_match.group(1) if risk_match else "—")
    metric_cols[3].metric("Recommended action", decision_match.group(1) if decision_match else "See report")

    report_tab, charts_tab, history_tab = st.tabs(
        ["📄 Analysis report", "📊 Visual analysis", "🗂️ Investigation history"]
    )
    with report_tab:
        st.text_area("Cyber threat intelligence report", report_text, height=520)
        st.download_button(
            "⬇️ Download report as TXT",
            data=report_text,
            file_name="cyber_threat_intelligence_report.txt",
            mime="text/plain"
        )
    with charts_tab:
        chart_col, map_col = st.columns(2)
        with chart_col:
            st.pyplot(latest["chart"], use_container_width=True)
        with map_col:
            st.plotly_chart(latest["map"], use_container_width=True)
        st.caption("IP geolocation is approximate and is not a person's exact location.")
    with history_tab:
        st.dataframe(get_history(), use_container_width=True, hide_index=True)
else:
    st.caption("Your latest analysis will appear here after you select Analyze IP.")

st.divider()
st.subheader("📚 Investigation history")
history_df = get_history()
if history_df.empty:
    st.write("No investigations have been recorded yet.")
else:
    st.dataframe(history_df, use_container_width=True, hide_index=True)
    csv_data = history_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "⬇️ Download investigation history (CSV)",
        data=csv_data,
        file_name="cyber_threat_intelligence_history.csv",
        mime="text/csv"
    )

st.caption(
    "Prototype note: model training uses synthetic demonstration data; the final coordinator "
    "uses predefined thresholds; isolation is simulated and does not block network traffic."
)
