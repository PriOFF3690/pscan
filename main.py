import argparse
from concurrent.futures import ThreadPoolExecutor
import sys
import pathlib
import ipaddress
import socket
import time
from datetime import datetime
from collections import defaultdict
import threading

# Global flag to signal workers to halt instantly on Ctrl+C
shutdown_flag = threading.Event()

# Handling Custom Exceptions
class port_parsing_error(Exception):
    """Raise when invalid port configuration is parsed"""
    pass

# Custom parsing function for Target (IP, Domain, or CIDR Network)
def parse_target(value):
    value_str = str(value).strip()
    try:
        return "ip", ipaddress.ip_address(value_str)
    except ValueError:
        pass
    try:
        return "cidr", ipaddress.ip_network(value_str, strict=False)
    except ValueError:
        pass
    try:
        socket.gethostbyname(value_str)
        return "domain", value_str
    except socket.gaierror:
        raise argparse.ArgumentTypeError(
            f"'{value_str}' is not a valid single IP, CIDR block, or resolvable domain."
        )

# Define argparser
Parser = argparse.ArgumentParser(
    prog="pscan",
    usage="pscan <target> [-p <port-range>] [options]",
    description="pscan is an optimized multithreaded network port scanner.",
    epilog="Official doc: https://github.com",
    add_help=True,
    exit_on_error=True
)

# Define arguments
Parser.add_argument("target", type=parse_target, help="Target host or network to scan")
Parser.add_argument("-p", type=str, default="1-1024", help="Port range (Default: 1-1024)", dest="ports")
Parser.add_argument("-th", "--threads", default=50, dest="threads", type=int, help="Thread limit (Default: 50)")
Parser.add_argument("-t", "--timeout", default=1.0, dest="timeout", type=float, help="Socket timeout (Default: 1.0s)")
Parser.add_argument("-o", "--outfile", dest="outfile", help="Save output report to file", type=pathlib.Path)
Parser.add_argument("-v", "--verbose", action="store_true", dest="verbose", help="Enable service lookups")
Parser.add_argument("--silent", action="store_true", dest="silent", help="Suppress all console prints")

# Parse Arguments globally
args = Parser.parse_args()
target_type, target_obj = args.target  
_port = args.ports
_thread = args.threads
_timeout = args.timeout
_outfile = args.outfile.resolve() if args.outfile else None
_verbose = args.verbose
_silent = args.silent

def parse_ports():
    global _port
    try:
        port_str = str(_port).strip()
        if port_str.isdigit():
            port_num = int(port_str)
            if not (1 <= port_num <= 65535):
                raise port_parsing_error(f"Port {port_num} out of bounds.")
            _port = range(port_num, port_num + 1)
            return

        if '-' in port_str:
            parts = port_str.split('-')
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                start_p = int(parts[0])
                end_p = int(parts[1])
                if not (1 <= start_p <= 65535) or not (1 <= end_p <= 65535):
                    raise port_parsing_error("Ports must be between 1 and 65535.")
                if start_p > end_p:
                    raise port_parsing_error("Start port cannot be higher than end port.")
                _port = range(start_p, end_p + 1)
                return
        raise port_parsing_error(f"Invalid Port Format: {_port}")
    except port_parsing_error as e:
        if not _silent:
            print(f"[Error]: {e}", file=sys.stderr)
        sys.exit(1)

# Core Scanning Worker
def scan_single_socket(ip_address, port):
    if shutdown_flag.is_set():
        return None
    try:
        ip_str = str(ip_address)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(_timeout)
            result = s.connect_ex((ip_str, port))
            if result == 0:
                service_info = "Unknown Service"
                diagnostic = "No details uncovered"
                if _verbose:
                    try:
                        service_info = socket.getservbyport(port, "tcp")
                        diagnostic = "System database match"
                    except (OSError, OverflowError):
                        try:
                            s.sendall(b"BANNER\r\n")
                            banner = s.recv(512).decode('utf-8', errors='ignore').strip()
                            if banner:
                                service_info = "Banner Grabbed"
                                diagnostic = f"Banner: {banner[:25]}"
                        except Exception:
                            pass
                else:
                    diagnostic = "Enable -v flag for details"
                return {"ip": ip_str, "port": port, "service": service_info, "diagnostic": diagnostic}
    except Exception:
        pass
    return None

def save_to_outfile_raw(text_line):
    if _outfile:
        with _outfile.open(mode="a", encoding="utf-8") as f:
            f.write(text_line + "\n")

def write_and_print(text_line):
    if not _silent:
        print(text_line)
    save_to_outfile_raw(text_line)

# Main Multi-thread Manager and Executor Logic
def main():
    global _port
    parse_ports()

    hosts_to_scan = []
    if target_type == "ip":
        hosts_to_scan.append(target_obj)
    elif target_type == "cidr":
        hosts_to_scan.extend(list(target_obj.hosts()))
    elif target_type == "domain":
        try:
            hosts_to_scan.append(ipaddress.ip_address(socket.gethostbyname(target_obj)))
        except socket.gaierror:
            if not _silent:
                print(f"[Error]: Could not resolve host domain destination: {target_obj}", file=sys.stderr)
            return

    total_hosts = len(hosts_to_scan)
    total_checks = total_hosts * len(_port)
    start_timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    if not _silent:
        print(f"[*] Scan Started At: {start_timestamp}")
        print(f"[*] Subnet Scope Size: {total_hosts} hosts | Total Network Tasks: {total_checks}")

    if _outfile:
        _outfile.touch(exist_ok=True)
    
    save_to_outfile_raw(f"--- Scan Initialized At {start_timestamp} ---")

    start_time = time.time()
    completed_count = 0
    scan_results = defaultdict(list)

    executor = ThreadPoolExecutor(max_workers=_thread)
    futures_map = {}

    try:
        for ip in hosts_to_scan:
            for port in _port:
                f = executor.submit(scan_single_socket, ip, port)
                futures_map[f] = (ip, port)

        while len(futures_map) > 0:
            done_futures = [f for f in futures_map.keys() if f.done()]
            for future in done_futures:
                completed_count += 1
                entry = future.result()
                if entry:
                    scan_results[entry["ip"]].append(entry)
                del futures_map[future]

            if not _silent and completed_count > 0:
                current_elapsed = time.time() - start_time
                avg_time = current_elapsed / completed_count
                remaining_time = (total_checks - completed_count) * avg_time
                est_min, est_sec = int(remaining_time // 60), int(remaining_time % 60)
                pct = int((completed_count / total_checks) * 100)
                sys.stdout.write(
                    f"\r[*] Progress: {pct}% | Checked: {completed_count}/{total_checks} | Est remaining: {est_min}m {est_sec}s"
                )
                sys.stdout.flush()
            time.sleep(0.001)  # High performance yield tick for windows shell responsiveness

    except KeyboardInterrupt:
        shutdown_flag.set()
        if not _silent:
            sys.stdout.write("\r" + " " * 90 + "\r")
            print("\n[!] Ctrl+C detected. Shutting down active worker pipelines cleanly...")
        executor.shutdown(wait=False)
        sys.exit(0)

    executor.shutdown(wait=True)

    if not _silent:
        sys.stdout.write("\r" + " " * 90 + "\r")
        sys.stdout.flush()

    write_and_print("\n" + "=" * 80)
    
    # FIX: Added [0] index accessor and cast directly to string value representation
    if total_hosts == 1:
        ip_key = str(hosts_to_scan[0])
        display_name = f"{target_obj} [{ip_key}]" if target_type == "domain" else ip_key
        write_and_print(f" TARGET PROFILE: {display_name}")
        write_and_print("=" * 80)
        if ip_key in scan_results:
            for entry in sorted(scan_results[ip_key], key=lambda x: x["port"]):
                write_and_print(f" [+] Port {entry['port']:<5} -> OPEN | Service: {entry['service']:<13} ({entry['diagnostic']})")
        else:
            write_and_print(" [!] No open communication ports discovered on target host.")
    else:
        write_and_print(f"{'SCAN RESULTS TABLE':^80}")
        write_and_print("=" * 80)
        if not scan_results:
            write_and_print(" [!] Scan complete. No active open socket entities found across targets.")
        else:
            for ip_addr in sorted(scan_results.keys(), key=lambda ip: ipaddress.ip_address(ip)):
                write_and_print(f"\n TARGET HOST: {ip_addr}")
                write_and_print(" ┌──────┬────────┬──────────────┬──────────────────────────────────────────────┐")
                write_and_print(" │ PORT │ STATE  │ SERVICE      │ DIAGNOSTIC DETAILS                           │")
                write_and_print(" ├──────┼────────┼──────────────┼──────────────────────────────────────────────┤")
                for entry in sorted(scan_results[ip_addr], key=lambda x: x["port"]):
                    write_and_print(f" │ {entry['port']:<4} │ OPEN   │ {entry['service']:<12} │ {entry['diagnostic']:<44} │")
                write_and_print(" └──────┴────────┴──────────────┴──────────────────────────────────────────────┘")

    write_and_print("=" * 80)
    end_time = time.time()
    elapsed_total = end_time - start_time
    final_minutes, final_seconds = int(elapsed_total // 60), round(elapsed_total % 60, 2)

if __name__ == "__main__":
    main()