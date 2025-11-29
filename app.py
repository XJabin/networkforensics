import streamlit as st
import pandas as pd
import pickle
import os
from datetime import datetime
import time
from scapy.all import AsyncSniffer, conf

# Import project utilities
from utils.pcap_processor import PCAPProcessor
from utils.model_trainer import ModelTrainer
from utils.report_generator import generate_forensic_report

# --- Page Configuration ---
st.set_page_config(
    page_title="Network Forensic Analyzer",
    page_icon="🛡️",
    layout="wide",
)

# --- Initialize Session State ---
if 'pcap_data' not in st.session_state:
    st.session_state.pcap_data = None
if 'detection_results' not in st.session_state:
    st.session_state.detection_results = None
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = None
if 'live_packets' not in st.session_state:
    st.session_state.live_packets = []

# --- Load Models ---
@st.cache_resource
def load_model(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, 'rb') as f:
        return pickle.load(f)

# Define paths and create directories if they don't exist
MODELS_DIR = "models"
if not os.path.exists(MODELS_DIR):
    os.makedirs(MODELS_DIR)
RF_MODEL_PATH = os.path.join(MODELS_DIR, "random_forest.pkl")

rf_model = load_model(RF_MODEL_PATH)
processor = PCAPProcessor()

# --- UI Components ---
st.title("🛡️ Automated Network Forensic Analyzer")
st.sidebar.title("Navigation")
app_mode = st.sidebar.radio("Choose a mode", ["Home", "PCAP Analyzer", "Real-Time Monitor", "Model Training"])

# --- Home Page ---
if app_mode == "Home":
    st.header("Welcome to the Network Forensic Analyzer")
    st.write("A comprehensive tool for detecting network intrusions using AI/ML.")
    st.info("Use the sidebar on the left to navigate between pages.")

# --- PCAP Analyzer Page ---
elif app_mode == "PCAP Analyzer":
    st.header("PCAP File Analysis")

    if rf_model is None:
        st.error("Model not found! Please go to the 'Model Training' page to train a model first.")
    else:
        uploaded_file = st.file_uploader("Upload a PCAP file", type=['pcap', 'pcapng'])
        if uploaded_file is not None:
            pcap_path = f"temp_{uploaded_file.name}"
            with open(pcap_path, "wb") as f:
                f.write(uploaded_file.getbuffer())

            with st.spinner("Processing PCAP file..."):
                df = processor.process_pcap(pcap_path)
                st.session_state.pcap_data = df

            st.success(f"PCAP file processed successfully! Found {len(df)} packets.")
            
            if not df.empty:
                if st.button("Run Intrusion Detection"):
                    with st.spinner("Running detection models..."):
                        features = processor.prepare_features(df)
                        predictions = rf_model.predict(features)
                        df['prediction'] = predictions
                        st.session_state.detection_results = df

                        st.subheader("Detection Results")
                        suspicious_traffic = df[df['prediction'] != 0]
                        
                        if suspicious_traffic.empty:
                            st.success("✅ No suspicious activity detected.")
                        else:
                            st.warning(f"🚨 Found {len(suspicious_traffic)} suspicious packets!")
                            st.dataframe(suspicious_traffic.head(20))
                            
                            st.subheader("🔥 Generated Firewall Block Commands")
                            st.info("Run these commands in a terminal with administrator/root privileges to block the suspicious source IPs.")
                            suspicious_ips = suspicious_traffic['src_ip'].unique()
                            tab1, tab2 = st.tabs(["Windows (netsh)", "Linux (ufw)"])
                            with tab1:
                                st.code('\n'.join([f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}' for ip in suspicious_ips]), language="powershell")
                            with tab2:
                                st.code('\n'.join([f'sudo ufw deny from {ip} to any' for ip in suspicious_ips]), language="bash")
            os.remove(pcap_path)

# --- Real-Time Monitor Page ---
elif app_mode == "Real-Time Monitor":
    st.header("🚨 Real-Time Network Monitor")
    st.warning("This feature requires administrator/root privileges to run and might be blocked by antivirus software.")

    if rf_model is None:
        st.error("Model not found! Please train a model on the 'Model Training' page first.")
    else:
        col1, col2 = st.columns(2)
        start_button = col1.button("Start Monitoring", key="start_monitor")
        stop_button = col2.button("Stop Monitoring", key="stop_monitor")

        # Placeholders for live updates
        live_alerts_placeholder = st.empty()
        live_packets_placeholder = st.empty()

        def process_packet(packet):
            """Callback function for the sniffer."""
            df = processor.process_live_packet(packet)
            if not df.empty:
                features = processor.prepare_features(df)
                prediction = rf_model.predict(features)[0]
                df['prediction'] = prediction
                st.session_state.live_packets.append(df.iloc[0].to_dict())

        if start_button and not st.session_state.get('sniffer'):
            st.session_state.live_packets = [] # Reset packet list
            # Initialize the sniffer
            st.session_state.sniffer = AsyncSniffer(prn=process_packet, store=False)
            st.session_state.sniffer.start()
            st.success("Live monitoring started...")

        if stop_button and st.session_state.get('sniffer'):
            st.session_state.sniffer.stop()
            st.session_state.sniffer = None
            st.info("Live monitoring stopped.")

        if st.session_state.get('sniffer'):
            # Continuously update the display while monitoring
            live_df = pd.DataFrame(st.session_state.live_packets)
            
            if not live_df.empty:
                # Display alerts for suspicious packets
                suspicious_live = live_df[live_df['prediction'] != 0]
                if not suspicious_live.empty:
                    attack_types = {1: 'DDoS', 2: 'Port Scan', 3: 'Brute Force'}
                    suspicious_live['attack_type'] = suspicious_live['prediction'].map(attack_types)
                    live_alerts_placeholder.warning("Suspicious Activity Detected!")
                    live_alerts_placeholder.dataframe(suspicious_live[['timestamp', 'src_ip', 'dst_ip', 'dst_port', 'attack_type']].tail(10))

                # Display the latest captured packets
                live_packets_placeholder.subheader("Latest Packets")
                live_packets_placeholder.dataframe(live_df[['timestamp', 'src_ip', 'dst_ip', 'protocol', 'packet_size']].tail(10))
            
            # Rerun the script to create a refresh loop
            time.sleep(1)
            st.rerun()

# --- Model Training Page ---
elif app_mode == "Model Training":
    st.header("Train Detection Models")
    st.info("Upload your training dataset (CSV format) to train the detection models.")
    
    uploaded_data = st.file_uploader("Upload training data (CSV)", type=['csv'])
    
    if uploaded_data is not None:
        df = pd.read_csv(uploaded_data)
        st.dataframe(df.head())

        if 'label' not in df.columns:
            st.error("The uploaded CSV must contain a 'label' column for training.")
        else:
            if st.button("Train Random Forest Model"):
                trainer = ModelTrainer()
                with st.spinner("Training Random Forest model..."):
                    model, accuracy = trainer.train_random_forest(df)
                    st.success(f"Model trained with accuracy: {accuracy:.2%}")
                    
                    with open(RF_MODEL_PATH, 'wb') as f:
                        pickle.dump(model, f)
                    st.info(f"Model saved to {RF_MODEL_PATH}. You can now use it in the other pages.")
                    st.cache_resource.clear()
