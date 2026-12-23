"""The compact set of interpretable features (normalized column names) used as an ablation of the full set.

Names missing from the cleaned Cloud-DDoS-2024 matrix are skipped: the runs in results/raw used 41 of these 42.
"""

# Size, rate, TCP flags, timing, handshake.
COMPACT_FEATURES = [
    "duration", "packets_count", "fwd_packets_count", "bwd_packets_count",
    "total_payload_bytes", "fwd_total_payload_bytes", "bwd_total_payload_bytes", "payload_bytes_mean",
    "max_header_bytes", "mean_header_bytes", "fwd_max_header_bytes",
    "fwd_init_win_bytes", "bwd_init_win_bytes", "bytes_rate", "packets_rate", "down_up_rate",
    "fin_flag_counts", "syn_flag_counts", "rst_flag_counts", "psh_flag_counts", "ack_flag_counts",
    "urg_flag_counts", "ece_flag_counts", "cwr_flag_counts",
    "fwd_syn_flag_counts", "bwd_syn_flag_counts", "fwd_ack_flag_counts", "bwd_ack_flag_counts",
    "fwd_rst_flag_counts", "bwd_rst_flag_counts",
    "packets_iat_mean", "packet_iat_std", "fwd_packets_iat_mean", "bwd_packets_iat_mean",
    "min_bwd_packets_delta_time", "mode_bwd_packets_delta_time", "median_packets_delta_time",
    "median_packets_delta_len", "handshake_state", "handshake_duration",
    "active_mean", "idle_mean",
]
