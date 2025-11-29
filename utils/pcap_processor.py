import pandas as pd
import numpy as np
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
import datetime

class PCAPProcessor:
    def __init__(self):
        # Define the final feature set the model expects
        self.model_features = [
            'src_ip', 'dst_ip', 'src_port', 'dst_port',
            'packet_size', 'flow_duration', 'flag',
            'proto_1', 'proto_6', 'proto_17'  # ICMP, TCP, UDP
        ]

    def process_pcap(self, pcap_file):
        packets = rdpcap(pcap_file)
        data = []
        
        for pkt in packets:
            if IP in pkt:
                row = {
                    'timestamp': datetime.datetime.fromtimestamp(pkt.time),
                    'src_ip': pkt[IP].src,
                    'dst_ip': pkt[IP].dst,
                    'src_port': pkt.sport if pkt.haslayer(TCP) or pkt.haslayer(UDP) else 0,
                    'dst_port': pkt.dport if pkt.haslayer(TCP) or pkt.haslayer(UDP) else 0,
                    'protocol': pkt[IP].proto,
                    'packet_size': len(pkt),
                    'flag': self._get_flags(pkt)
                }
                data.append(row)
        
        if not data:
            return pd.DataFrame()
            
        df = pd.DataFrame(data)
        df = self._calculate_flow_durations(df)
        return df

    def process_live_packet(self, pkt):
        # NOTE: Live packet processing is stateless here. It cannot calculate `flow_duration`
        # which is critical for detecting many attacks like DDoS. A stateful flow manager
        # would be needed for a production-grade real-time system.
        if IP in pkt:
            row = {
                'timestamp': datetime.datetime.now(),
                'src_ip': pkt[IP].src,
                'dst_ip': pkt[IP].dst,
                'src_port': pkt.sport if pkt.haslayer(TCP) or pkt.haslayer(UDP) else 0,
                'dst_port': pkt.dport if pkt.haslayer(TCP) or pkt.haslayer(UDP) else 0,
                'protocol': pkt[IP].proto,
                'packet_size': len(pkt),
                'flow_duration': 0.0, # Limitation: Cannot be calculated in real-time without state
                'flag': self._get_flags(pkt)
            }
            return pd.DataFrame([row])
        return pd.DataFrame()

    def prepare_features(self, df):
        X = df.copy()
        
        # IP encoding (simple integer conversion for demonstration)
        # A more sophisticated method might be needed for production systems.
        X['src_ip'] = X['src_ip'].apply(lambda x: int(''.join(x.split('.'))))
        X['dst_ip'] = X['dst_ip'].apply(lambda x: int(''.join(x.split('.'))))
        
        # Flag encoding
        flag_mapping = {'SYN': 1, 'ACK': 2, 'FIN': 3, 'RST': 4, 'PSH': 5, 'URG': 6, 'SYN+ACK': 7}
        X['flag'] = X['flag'].map(flag_mapping).fillna(0)
        
        # Protocol one-hot encoding
        X = pd.get_dummies(X, columns=['protocol'], prefix='proto', dtype=int)
        
        # Ensure all expected model features are present
        for col in self.model_features:
            if col not in X.columns:
                X[col] = 0
                
        return X[self.model_features]

    def _get_flags(self, pkt):
        if TCP in pkt:
            flags = pkt[TCP].flags
            flag_str = ""
            if flags & 0x01: flag_str += "FIN"
            if flags & 0x02: flag_str += "SYN"
            if flags & 0x04: flag_str += "RST"
            if flags & 0x10: flag_str += "ACK"
            return flag_str if flag_str else "NONE"
        return "NONE"

    def _calculate_flow_durations(self, df):
        df['flow_key'] = df.apply(
            lambda row: "-".join(sorted([row['src_ip'], row['dst_ip']])) + f"-{row['src_port']}-{row['dst_port']}-{row['protocol']}",
            axis=1
        )
        
        flow_times = df.groupby('flow_key')['timestamp'].agg(['min', 'max'])
        flow_durations = (flow_times['max'] - flow_times['min']).dt.total_seconds()
        
        df = df.merge(flow_durations.rename('flow_duration'), left_on='flow_key', right_index=True, how='left')
        df['flow_duration'].fillna(0, inplace=True)
        df.drop('flow_key', axis=1, inplace=True)
        return df