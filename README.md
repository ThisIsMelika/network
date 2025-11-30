Network Traffic Flow Analyzer

A Python-based tool for capturing and analyzing TCP/UDP network flows.
This script uses Scapy to sniff traffic for 300 seconds, extract
flow statistics,
export them to a structured CSV file, and generate optional
visualizations.

__________________________

Feature
•	Live Packet Capture (300 Seconds)
•	Identifies Unique TCP/UDP Flows (Forward + Reverse)
•	Extracts (9) key flow fields
•	Generates CSV (flows.csv) output
•	Optional chart generation:
•	Protocol Distribution Chart (pie chart)
•	Top Destination IPs Chart (bar chart)
•	Duration Histogram

__________________________

Requirement
•	Python 3.7+
•	Dependencies - Install via pip:
pip install scapy pandas matplotlib

NOTE: On Windows, run as Administrator to allow for packet sniffing!

__________________________

How-To-Use
1.	Save this Script as follows:
network_analyzer.py
2.	Run the Program via Python by typing:
python network_analyzer.py
3.	After a Successful Capture of Packets has been Completed, the Output Files produced will be as follows:
File	Description
flows.csv	Main dataset (9 column format)
protocol_pie.png	Protocol Pie Chart
top_ips_bar.png	Top Destination IPs Chart
duration_hist.png	Duration Histogram of Flows

__________________________

CSV File Structure (9 Columns)
Column	Definition
SourceIP	The source IP address
DestinationIP	The destination IP address
SourcePort	The source port of the packet
DestinationPort	The destination port of the packet
Protocol	TCP or UDP
Duration	The amount of time each flow lasted (in seconds)
BytesSent	The total amount of bytes sent by a flow (in the forward direction only)
BytesReceived	The total amount of bytes received by a flow (in the reverse direction only)
HeaderBytesForward	The header bytes sent by the IP Packet and the Transport Layer of a Flow

Code Organization
•	packet_process() - Responsible for processing packets and updating flow statistics
•	len_header_packet() - Calculates the total length of all header packets (IP Layer + L4)
•	export_to_csv() - Writes all data according to flow statistics into a properly structured CSV file
•	analyze_csv() - Reads the created CSV file and produces the required charts.

Limitations
•	The script can only analyze TCP or UDP flows. All other types of traffic, such as ICMP and ARP, will not be analyzed.
•	In situations where there is little to no activity on the network, some flows may not have any bytes received (in the reverse direction).
•	The script requires that there be current Internet Activity on the network at the time.

Author: Melika  
Date: 2025-11-25
