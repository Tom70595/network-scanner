from scapy.all import ARP, Ether, srp

def scan_network(ip_range):
    print(f"[*] Scanning network: {ip_range} ...")
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=3, verbose=0)[0]
    devices = []
    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})
    return devices

def main():
    target_ip_range = "192.168.1.1/24" 
    try:
        devices = scan_network(target_ip_range)
        print(f"\n[+] Found {len(devices)} devices on the network:")
        print(f"{'IP Address':<15} {'MAC Address':<20}")
        print("-" * 35)
        for device in devices:
            print(f"{device['ip']:<15} {device['mac']:<20}")
    except PermissionError:
        print("\n[!] Error: You need to run this with root privileges.")
        print("Try running: sudo python scanner.py")

if __name__ == "__main__":
    main()
