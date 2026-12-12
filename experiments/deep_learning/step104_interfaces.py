from scapy.all import get_if_list, get_if_addr, conf

print("=" * 72)
print("STEP 104 - WINDOWS NETWORK INTERFACE DISCOVERY")
print("=" * 72)

interfaces = get_if_list()

for index, iface in enumerate(interfaces, 1):
    try:
        ip = get_if_addr(iface)
    except Exception:
        ip = "Unknown"

    print(f"\n[{index}] {iface}")
    print(f"    IPv4: {ip}")

print("\nDefault Scapy interface:", conf.iface)
print("Total interfaces:", len(interfaces))
print("\nNo packets captured.")
print("STEP 104 COMPLETE")
