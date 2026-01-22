# =========================
# pcap_to_csv.py
# =========================
#
# This script:
# 1. Reads a PCAP file
# 2. Extracts TCP packet information
# 3. Writes the data to a CSV file
#
# This file does NOT implement Tahoe or Reno.
# It only converts raw network traffic into analyzable data.
#

import pyshark
import csv

# -------- CONFIGURATION --------

PCAP_FILE = "input.pcap"      # your provided pcap file
OUTPUT_CSV = "original.csv"   # base CSV used by both Tahoe & Reno

# -------- PCAP PROCESSING --------

def pcap_to_csv(pcap_file, output_csv):
    """
    Reads a pcap file and writes TCP-related fields to a CSV.
    """

    # Open the pcap file using PyShark
    capture = pyshark.FileCapture("Project 1 Trace.pcapng", keep_packets=False)

    # Open CSV file for writing
    with open(output_csv, mode="w", newline="") as file:
        writer = csv.writer(file)

        # Write CSV header
        writer.writerow([
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "seq_num",
            "ack_num",
            "window_size",
            "tcp_flags"
        ])

        # Iterate through each packet in the pcap
        for packet in capture:

            # Only care about TCP packets
            if "TCP" not in packet:
                continue

            try:
                # Extract timestamp
                timestamp = float(packet.sniff_timestamp)

                # Extract IP information
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst

                # Extract TCP information
                src_port = packet.tcp.srcport
                dst_port = packet.tcp.dstport
                seq_num = int(packet.tcp.seq)
                ack_num = int(packet.tcp.ack)
                window_size = int(packet.tcp.window_size_value)
                tcp_flags = packet.tcp.flags

                # Write row to CSV
                writer.writerow([
                    timestamp,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    seq_num,
                    ack_num,
                    window_size,
                    tcp_flags
                ])

            except AttributeError:
                # Skip malformed packets
                continue

    print("PCAP successfully converted to CSV.")

# -------- MAIN --------

if __name__ == "__main__":
    pcap_to_csv(PCAP_FILE, OUTPUT_CSV)
