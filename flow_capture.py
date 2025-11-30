from scapy.all import sniff, IP, TCP, UDP
import time 
import csv
import pandas as pd  
import matplotlib.pyplot as plt  


def len_header_packet(pkt):
    """cal the IP + Return TCP/UDP in bytes"""
    header_len = 0

    if IP in pkt:
        ip_layer = pkt[IP]
        # IP header length in bytes
        if hasattr(ip_layer, "ihl") and ip_layer.ihl is not None:
            header_len += ip_layer.ihl * 4
        else:
            # default value
            header_len += 20    

        # check if TCP/UDP in packet
        if TCP in pkt:
            tcp_layer = pkt[TCP]
            if hasattr(tcp_layer, "dataofs") and tcp_layer.dataofs is not None:
                header_len += tcp_layer.dataofs * 4
            else:
                header_len += 20  # TCP base header
        elif UDP in pkt:
            header_len += 8  
    return header_len


flows = {}

def packet_process(pkt):
    '''call on each packet and update the flow table'''
    # having IP in packet?
    if IP not in pkt:
        return
    # UDP/TCP got have ports
    ip_layer = pkt[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    protocol = None
    src_port = None
    dst_port = None

    if TCP in pkt:
        l4 = pkt[TCP]
        protocol = "TCP"
        src_port = l4.sport
        dst_port = l4.dport
    elif UDP in pkt:
        l4 = pkt[UDP]
        protocol = "UDP"
        src_port = l4.sport
        dst_port = l4.dport
    else:
        return
   # double check exist ports-
    if src_port is None or dst_port is None:
        print("for weird packet without ports")   #alert 
        return
    if protocol is None: 
        return

    now = time.time()
    packet_len = len(pkt)
    header_len = len_header_packet(pkt)

    #we have 2 possible directions for this flow(forward src -> dst/reverse dst -> src)
     
    key_forward = (src_ip, dst_ip, src_port, dst_port, protocol)
    key_reverse = (dst_ip, src_ip, dst_port, src_port, protocol)

    # check if flow exists in flows table
    if key_forward in flows:
        key = key_forward
        direction = "forward"
    elif key_reverse in flows:
        key = key_reverse
        direction = "reverse"
    else:
        # new flow = direct forward
        key = key_forward
        direction = "forward"
        flows[key] = {
            "start_time": now,
            "end_time": now,
            "bytes_sent": 0,
            # "packet_count": 0,
            "bytes_received": 0,
            "header_bytes_forward": 0
        }
        print(f"[NEW FLOW] {key}- it's a new flow")

    # print(f"[NEW FLOW] {flow_key}")


    flow = flows[key]
    flow["end_time"] = now

    
    if direction == "forward":
        flow["bytes_sent"] += packet_len
        flow["header_bytes_forward"] += header_len
    else:
        flow["bytes_received"] += packet_len

    print(f"[{direction.upper()}] {key}  pkt_len={packet_len}, hdr_len={header_len}, time={now:.2f}")
    # print("Flow updated successfully")

def export_to_csv(filename="flows.csv"):
    '''export flows table -> csv file'''

    if not flows:
        print("No flows to export, skipped")  # alert
        return

    total_bytes = 0
    
    try:
        with open(filename, mode="w", newline="") as f:
            writer = csv.writer(f)
            
            #headers
            writer.writerow([
                "SourceIP",
                "DestinationIP",
                "SourcePort",
                "DestinationPort",
                "Protocol",
                "Duration",
                "BytesSent",
                "BytesReceived",
                "HeaderBytesForward"
            ])

            for (src_ip, dst_ip, src_port, dst_port, protocol), stats in flows.items():
                duration = stats["end_time"] - stats["start_time"]
                # total_bytes += stats["bytes_sent"] + stats["bytes_received"]

                writer.writerow([
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    duration,
                    stats["bytes_sent"],
                    stats["bytes_received"],
                    stats["header_bytes_forward"]
                ])
        print(f"CSV successfully written to {filename}")
        return True
    except PermissionError:
        print(f"ERROR: Permission denied. Cannot write to '{filename}'.")
        print("Please close the file if it's open in another program (Excel, text editor, etc.)")
        print("or check file permissions and try again.")
        return False
    except Exception as e:
        print(f"ERROR: Failed to write CSV file: {e}")
        return False

def analyze_csv(filename="flows.csv"):
    '''export csv file -> analyze and plot'''
    try:
        df = pd.read_csv(filename)
        
        # summary 
        print("total flows:", len(df))
        print("protocols:\n", df['Protocol'].value_counts())
            
        # 1. protocol distribution (Pie Chart)
        plt.figure(figsize=(8, 5))
        df['Protocol'].value_counts().plot(kind='pie', autopct='%1.1f%%')
        plt.title('protocol distribution')
        plt.savefig('protocol_pie.png')
        plt.close()  
        print("add protocol to the chart : protocol_pie.png")
            
        # 2. Top 5 IP dist (Bar Chart)
        top_ips = df['DestinationIP'].value_counts().head(5)
        plt.figure(figsize=(10, 6))
        top_ips.plot(kind='bar')
        plt.title('Top 5 IP dist')
        plt.xlabel('IP distonition')
        plt.ylabel('flow count')
        plt.xticks(rotation=45)
        plt.savefig('top_ips_bar.png')
        plt.close()
        print("Top IPs saved: top_ips_bar.png")
            
        # 3.Histogram
        plt.figure(figsize=(10, 6))
        df['Duration'].hist(bins=50)
        plt.title('Histogram Duration (s)')
        plt.xlabel('Duration')
        plt.ylabel('num flow')
        plt.savefig('duration_hist.png')
        plt.close()
            
            
        # Highlight 
        high_bytes = df[df['BytesReceived'] > 1000000].head(3)
        print("\nhighlight 3 high recive flowes\n")
        print(high_bytes[['SourceIP', 'DestinationIP', 'BytesReceived']].to_string(index=False))
            
    except FileNotFoundError:
        print(f"File {filename} not found-Skipp")
        return


if __name__ == "__main__":
    # test import
    print("trying to import Scapy")        
    # Test-sniff for 5 min
    print("Sniffing for 5 minutes (300 seconds)...")
    try:
        sniff(timeout=300, prn=packet_process, store=False)  
    except Exception as e:  
        print(f"sniff failed: {e}")
        
    
    print(f"Done sniffing at {time.strftime('%Y-%m-%d %H:%M:%S')}.")

    print(f"Total flows captured: {len(flows)}")

    if export_to_csv("flows.csv"):
        analyze_csv("flows.csv")
    else:
        print("Skipping CSV analysis due to export failure.")
