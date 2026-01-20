""" 
PYTHON SCRIPT FOR DoS DETECTION TOOL 
Computer Security 
Tutor: Kevin Johnson
Assignment 2 

Alanzo Harris
Iyana Taylor
Lamar Eastman
Kaydeen Walker
"""

"""
This script is a short DoS detection tool that watches live network traffic on the Ubuntu machine (the target in the scenario) 
it's being run on. Its written to listen to incoming packets on the [enp0s3] network interface and counts how many packets each IP 
address sends every second (packets per second, pps); in this case it would be packets coming from the Kali machine (the attacker 
in the scenario). If an IP start sending too many packets per second (above the rate limit which we set to 100 pps), the script assumes 
this is a bad thing, that it may be part of a DoS attack. 

But instead of automatically blocking the IP, it gives the user a choice and asks whether they want to permanently block it. If the user 
says yes, the script adds an iptables firewall rule to drop/ block all future traffic from that IP.

The program resets its counters every second, ignores safe IPs in the whitelist, and runs thee user prompt in a 
separate thread so packet sniffing never pauses. In simple terms: 
1) the script watches traffic,
2) it detects suspicious packet floods,
3) it warns the user,
4) and (with permission) blocks attackers using a firewall rule:
    you'll see it in the code but here it is: cmd = f"iptables -I INPUT -s {ip_address} -j DROP"
    where,  iptables is the Linux firewall
            -I INPUT add a new rule to incoming traffic
            -s {ip_address} chooses which IP to block
            -j DROP drops/ ignores all packets from that IP

***

The [whitelist] is a list of IP addresses that the script should never block, no matter what.
Usually its your router/ own computer. The script skips them to avoid accidentally locking you out.
So, its not monitored and not blocked because its trusted.

"Running the user prompt in a second thread" just means the script uses a thread, which is like ruuning the, "Do you want to block this IP?" question
in a separate mini-program because normally, input() pauses the whole program while waiting for the user to answer. But the script in sniffing/ 
monitoring packets live, and if it pauses it would miss new traffic.

DISCLAIMER: A portion of this script was written with AI assistance, specifically the [block_ip_action] module. Also, some self-written code was kept 
in the script but commented out for reflection.

"""
# Imports for the graph bonus feature.
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation

import os # This module has functions for interacting with the operating system (eg. running system commands).
import sys # This module allows interaction with the python runtime environment (like exiting, using arguments etc.).
import subprocess # This is used to execute sustem-level commands (eg. iptables rules for blocking IPs).

# imports from Scapy: network packet sniffing and protocol classes.
# What even is Scapy? A packet analysis library used to capture and inspect network traffic.
from scapy.all import sniff, IP, TCP, UDP, ICMP

# The "defultdict" module, inside the "collections" library, helps track packet counts per IP without needing to manually set dictionary keys.
from collections import defaultdict

# Applying "threading" allows sections of the program to simultaneously.
# Here we're using it so packet sniffing doesn't freeze or block the rest of the program.
from threading import Thread, Lock # <-- New! Used to prevent blocking the sniffer.

import time #This module is used to meansure time intervals and implement rate-based detection.

""" 
from scapy.all import sniff, IP, TCP, UDP,ICMP
from collections import defaultdict, deque
from threading import Thread, Lock
import time
import statistics
import requests
import os


packets_count = 0
packet_rate = defaultdict(int)
last_reset = time.time()

interface = "enp0s3"
rate_limit = 150
port = 80

def tracking_packets(packet):
    global packets_count,last_reset

    packet_count =1


   # Reset counter
    current_time = time.time()
    if current_time - last_reset >= 1:
        print(f"[Alert]The packets at this seconds {packet_count}")
        packets_count = 0
        packet_rate.clear()
        last_reset = current_time


    #ignore packets that have no packet layer
    if IP not in packet:
        return

    src = packet[IP].src

    #count packets per IP
    packet_rate[src]+= 1

    if packet.haslayer(ICMP):
        print(f"[WARNING]ICMP packet from {src}")

        if packet_rate[src] > rate_limit:
            print(f"[ALert]pOSSIBLE icmp FLOOD FROM {src}")

    #PER IP HIGH TRAFFICE DETECTION
    if packet_rate[src] > rate_limit:
        print(f"!!ALERT!! {src} is sending too many packets!Possible DDOS attack being executed")

    #SYN Flood setection
    if packet.haslayer(TCP):
        if packet[TCP].flags == "S":
            print(f"[Warning SYN packet detected from {src}")

print("Starting DDOS detection")
print(f"Monitoring interface:{interface} ,port:{port}")

#start sniffing
sniff(iface=interface,
      filter=f"icmp or tcp port {port}",
      prn=tracking_packets,
      store=False
      )
"""

# --- CONFIGURATION ---
interface = "enp0s3" # This is the network interface to listen on.
rate_limit = 100  # Threshold: Packets per second (pps) before triggering an alert.
port = 80  # Port 80 is to be monitored for TCP traffic (80 = HTTP).
# IPs that should NEVER be blocked
whitelist = ["192.168.1.1", "127.0.0.1"] # These are the IPs that must never be blocked

# --- GLOBAL STATE ---

# Global lists to store the graph data.
traffic_history = []
time_history = []
start_time = time.time()

packets_count = 0 # The total number of packets seen.
packet_rate = defaultdict(int) # This tracks the packets per second per IP
# Tracks IPs we've added to the firewall OR IPs already blocked by our DoS detection tool
blocked_ips = set()
# Tracks IPs we've already prompted/ alerted the user about (to avoid spam)
prompted_ips = set()
last_reset = time.time() # This is used to reset packet counters every second
state_lock = Lock()


def block_ip_action(ip_address):
    """Executes the actual system command to block the  given IP using a firewall rule."""

    # Use lock when modifying global state
    # Check if already blocked (shouldn't happen, but safety first). If it is already blocked, do nothing.
    with state_lock:
        if ip_address in blocked_ips:
            return

        # Add to internal tracking, this IP is now blocked
        blocked_ips.add(ip_address)

    # Construct the Linux firewall command: Insert a DROP rule, this is the command to block the IP using iptables
    cmd = f"iptables -I INPUT -s {ip_address} -j DROP"

    # Execute the command
    try:
        subprocess.run(cmd.split(), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print(f"✅ [BLOCKED] Firewall rule successfully added for {ip_address}.")
    except subprocess.CalledProcessError as e:
        print(f"❌ [ERROR] Failed to block {ip_address}: {e.stderr.decode().strip()}")


def prompt_and_block(ip_address, pps):
    """Function to run in a separate thread to handle blocking I/O (user input)."""
    """Here we ask the user if the suspicious IP should be blocked."""

    # --- Pre-Prompt Check and Marking ---
    # Check internal status again before prompting, if we've already blocked or prompted about this IP, skip it.
    with state_lock:
        if ip_address in blocked_ips or ip_address in prompted_ips:
            return

        # Add to prompted list to prevent redundant prompts. Mark this IP as prompted *immediately* to stop new threads
        prompted_ips.add(ip_address)

    # --- Blocking I/O (User Input) ---
    print("\n" + "=" * 70)
    print(f"🚨 [ACTION REQUIRED] Suspected flood from **{ip_address}** ({pps} pps).")
    
    # Use input() to get user confirmation about whether to block the IP (this run in a separate thread).
    # This function is now safely isolated in its own thread.
    user_input = input("Do you want to **BLOCK** this IP permanently? (y/n): ").lower()
    
    print("=" * 70 + "\n")

    # If the user agrees to the prompt, block the IP.
    if user_input == 'y':
        # This will add the IP to blocked_ips and print success.
        block_ip_action(ip_address)
        # We don't need to remove it from prompted_ips because it's now in blocked_ips.
    else:
        print(f"⏩ [SKIPPED] Ignoring block request for {ip_address}.")
        # If skipped, remove the IP from prompted_ips so it can be prompted next second.
        with state_lock:
             prompted_ips.discard(ip_address)


def tracking_packets(packet):
    # Here we're using the global avaribales we defined earlier
    global packets_count, last_reset, packet_rate

    current_time = time.time()

    # Modify the 1-second reset block.
    # Record packets per second for the graph.
    elapsed = int(current_time - start_time)
    time_history.append(elapsed)
    traffic_history.append(packets_count)
    #This should log the total traffic every second.

    # --- RESET COUNTERS EVERY 1 SECOND ---
    if current_time - last_reset >= 1:
        # Clear the list of IPs we've prompted for, allowing re-prompting in the next second if traffic continues
        prompted_ips.clear()
        packets_count = 0
        packet_rate.clear()
        last_reset = current_time

    # --- FILTERING & COUNTING ---
    # This line helps the tool to ignore non-IP packets.
    if IP not in packet:
        return

    src = packet[IP].src

    # Ignore if IP is whitelisted or already blocked (Use lock).
    # This line helps the tool ignore safe or already-blocked IPs.
    with state_lock:
        if src in whitelist or src in blocked_ips:
            return

    # Here its counting the packets
    packets_count += 1
    packet_rate[src] += 1

    # --- MITIGATION TRIGGER ---
    # Here, if an IP exceeds the rate limit, alert and prompt the user.
    if packet_rate[src] > rate_limit:
        
        # KEY FIX: Before printing or starting the thread, check if we are currently prompting.
        # This prevents the sniffer from triggering another prompt thread immediately.
        with state_lock:
            if src in prompted_ips:
                return 
                
        # Log the suspicious activity (does not block the sniffer).
        print(f"[ALERT] Rate exceeded from {src}: {packet_rate[src]} pps. Prompting user...")

        # Crucial step: Start the slow, blocking input() process in a new thread.
        # Ensure to run the user prompt in a separate thread so sniffing keeps running.
        Thread(target=prompt_and_block, args=(src, packet_rate[src],)).start()
        # The main 'sniff' loop immediately continues processing the next packet.

# Function to draw the graph.
def live_graph(i):
    plt.cla()  # Clear the chart for fresh drawing.
    plt.plot(time_history, traffic_history)
    plt.xlabel("Time (s)")
    plt.ylabel("Packets per Second")
    plt.title("Live Traffic Monitoring")
    plt.tight_layout()

# Start the graph in a separate thread.
def start_dashboard():
    ani = FuncAnimation(plt.gcf(), live_graph, interval=1000)
    plt.show()

print("--- Manual Confirmation Blacklisting Tool Active ---")
print(f"Monitoring {interface}. Prompts when traffic exceeds {rate_limit} pps.")
print("Run with sudo!")

# Check if user is root/ ensure the script is running with root privilages.
# This is needed because modifying iptables requires administrator (sudo) access.
if os.geteuid() != 0:
    print("Error: This script needs root privileges (sudo) to manipulate iptables.")
    sys.exit(1)

# Filter: Allows TCP on port 80 OR any ICMP traffic
# Packet filter for sniffing
# It captures: 
# - TCP traffic on port 80 (HTTP), or,
# - any ICMP packets (eg. ping traffic)
filter_rule = f"tcp port {port} or icmp"

try:
    # Start dashboard for the graph in a separate thread so sniffing does not freeze.
    # It should update every second
    # Show spikes when the Dos attack begins
    # Run smoothly without blocking sniffing
    Thread(target=start_dashboard, daemon=True).start()

    # --- START PACKET SNIFFING ---
    # iface = the network interface to monitor
    # filter = determines what types of packets to capture
    # prn = the function to call for each packets
    # store=False = this prevents packets from being saved in memory
    sniff(iface=interface,
          filter=filter_rule,
          prn=tracking_packets,
          store=False)
    
# --- Graceful shutdown by pressing Ctrl+C ---
except KeyboardInterrupt:
    print("\n\nStopping detection tool...")
    print(f"Final Banned IPs: {blocked_ips}")
    print("Reminder: These IPs are permanently banned until you run: **sudo iptables -F**")