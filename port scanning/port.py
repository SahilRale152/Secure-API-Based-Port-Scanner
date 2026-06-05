import socket
import concurrent.futures
import time
import logging
import ipaddress
import struct
import random
import enum
from collections import defaultdict
from typing import Callable, List, Optional, Dict, Any
import os
import subprocess
import platform

# Configure logging
logger = logging.getLogger(__name__)

# Define scan types as enum
class ScanType(enum.Enum):
    TCP_CONNECT = "TCP Connect Scan"
    SYN = "SYN Scan (Half-open)"
    FIN = "FIN Scan (Stealth)"
    UDP = "UDP Scan"
    SERVICE_DETECT = "Service Detection"

# Dictionary of common ports and their services (for better identification)
COMMON_PORTS = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    115: "SFTP",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    194: "IRC",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB"
}

# Service fingerprints (banner responses to identify services)
SERVICE_FINGERPRINTS = {
    'HTTP': [b'HTTP/', b'Server:', b'<html', b'<!DOCTYPE html'],
    'SSH': [b'SSH-'],
    'FTP': [b'220 ', b'FTP'],
    'SMTP': [b'220 ', b'SMTP', b'ESMTP'],
    'POP3': [b'+OK', b'POP3'],
    'IMAP': [b'* OK', b'IMAP'],
    'MySQL': [b'\x4a\x00\x00\x00', b'\x5b\x00\x00\x00'],
    'RDP': [b'\x03\x00\x00'],
    'SMB': [b'\xffSMB'],
    'DNS': [b'\x00\x00\x81\x80', b'\x00\x00\x81\x81'],
    'TELNET': [b'\xff\xfb', b'\xff\xfd']
}

# Service details for more specific information
SERVICE_DETAILS = {
    22: {
        'description': 'Secure Shell (SSH)',
        'risk_level': 'Low',
        'common_uses': 'Remote administration, secure file transfer',
        'recommendation': 'Use strong passwords and key-based authentication'
    },
    25: {
        'description': 'Simple Mail Transfer Protocol (SMTP)',
        'risk_level': 'Medium',
        'common_uses': 'Email delivery',
        'recommendation': 'Restrict access and implement anti-spam measures'
    },
    80: {
        'description': 'Hypertext Transfer Protocol (HTTP)',
        'risk_level': 'Medium',
        'common_uses': 'Web serving',
        'recommendation': 'Use HTTPS instead, implement WAF'
    },
    443: {
        'description': 'HTTP Secure (HTTPS)',
        'risk_level': 'Low',
        'common_uses': 'Secure web serving',
        'recommendation': 'Keep TLS version updated and use secure ciphers'
    },
    3389: {
        'description': 'Remote Desktop Protocol (RDP)',
        'risk_level': 'High',
        'common_uses': 'Remote desktop access to Windows systems',
        'recommendation': 'Restrict access, use Network Level Authentication'
    }
}

def create_raw_socket():
    """Create a raw socket for custom packet crafting"""
    try:
        if os.name == 'nt':  # Windows
            # Raw sockets are more restricted in Windows
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        else:  # Linux/Unix
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        return s
    except (socket.error, PermissionError):
        logger.error("Raw socket creation failed - root/administrator privileges required")
        return None

def create_tcp_packet(src_ip, dst_ip, src_port, dst_port, flags=0x02):  # 0x02 = SYN
    """Create a TCP packet (for SYN/FIN scanning)"""
    # Pseudo header for checksum calculation
    source_ip = socket.inet_aton(src_ip)
    dest_ip = socket.inet_aton(dst_ip)
    
    # TCP header fields
    tcp_source = src_port
    tcp_dest = dst_port
    tcp_seq = random.randint(1000000000, 2000000000)
    tcp_ack_seq = 0
    tcp_doff = 5  # 4 bit field, size of tcp header, 5 * 4 = 20 bytes
    tcp_flags = flags  # SYN
    tcp_window = socket.htons(5840)  # Maximum allowed window size
    tcp_check = 0
    tcp_urg_ptr = 0
    
    tcp_offset_res = (tcp_doff << 4) + 0
    tcp_header = struct.pack('!HHLLBBHHH', 
                             tcp_source, tcp_dest, tcp_seq, tcp_ack_seq, 
                             tcp_offset_res, tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)
    
    # Pseudo header for checksum calculation
    placeholder = 0
    protocol = socket.IPPROTO_TCP
    tcp_length = len(tcp_header)
    
    psh = struct.pack('!4s4sBBH', source_ip, dest_ip, placeholder, protocol, tcp_length)
    psh = psh + tcp_header
    
    # Calculate checksum
    tcp_check = checksum(psh)
    
    # Pack the TCP header again with the calculated checksum
    tcp_header = struct.pack('!HHLLBBH', 
                             tcp_source, tcp_dest, tcp_seq, tcp_ack_seq, 
                             tcp_offset_res, tcp_flags, tcp_window) + \
                 struct.pack('H', tcp_check) + \
                 struct.pack('!H', tcp_urg_ptr)
    
    # IP header fields
    ip_ver_ihl = 69  # Version 4, IHL 5 (20 bytes)
    ip_tos = 0
    ip_tot_len = 20 + len(tcp_header)
    ip_id = random.randint(10000, 65535)
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(src_ip)
    ip_daddr = socket.inet_aton(dst_ip)
    
    ip_header = struct.pack('!BBHHHBBH4s4s', 
                           ip_ver_ihl, ip_tos, ip_tot_len, ip_id, 
                           ip_frag_off, ip_ttl, ip_proto, ip_check, 
                           ip_saddr, ip_daddr)
    
    # Calculate IP header checksum
    ip_check = checksum(ip_header)
    
    # Pack the IP header again with the calculated checksum
    ip_header = struct.pack('!BBHHHBB', 
                           ip_ver_ihl, ip_tos, ip_tot_len, ip_id, 
                           ip_frag_off, ip_ttl, ip_proto) + \
                struct.pack('H', ip_check) + \
                struct.pack('!4s4s', ip_saddr, ip_daddr)
    
    return ip_header + tcp_header

def checksum(msg):
    """Calculate the checksum for IP/TCP headers"""
    # Convert to bytes if not already
    if isinstance(msg, str):
        msg = msg.encode()
    
    s = 0
    
    # Loop through the message in 2-byte words
    for i in range(0, len(msg), 2):
        if i + 1 < len(msg):
            w = (msg[i] << 8) + msg[i+1]
        else:
            w = (msg[i] << 8)  # Odd length, pad with 0
        s = s + w
    
    # Add the carry
    s = (s >> 16) + (s & 0xffff)
    s = s + (s >> 16)
    
    # Take the one's complement
    s = ~s & 0xffff
    
    return s

def port_scan_syn(target, port, timeout=1.0):
    """Perform a SYN scan on a specific port (requires root/admin)"""
    # Check if running with elevated privileges
    if os.name == 'nt':  # Windows
        try:
            # On Windows, we need to check if we're running as admin
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            if not is_admin:
                logger.warning("SYN scan requires administrator privileges - falling back to connect scan")
                return port_scan_connect(target, port, timeout)
        except:
            # If we can't check, assume not admin
            return port_scan_connect(target, port, timeout)
    else:  # Unix/Linux
        if os.geteuid() != 0:  # Not running as root
            logger.warning("SYN scan requires root privileges - falling back to connect scan")
            return port_scan_connect(target, port, timeout)
    
    try:
        # Get local IP address
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        src_ip = s.getsockname()[0]
        s.close()
        
        # Create raw socket
        raw_socket = create_raw_socket()
        if not raw_socket:
            logger.warning("Failed to create raw socket for SYN scan - falling back to connect scan")
            return port_scan_connect(target, port, timeout)
            
        # Create and send SYN packet
        packet = create_tcp_packet(src_ip, target, random.randint(40000, 65000), port)
        raw_socket.sendto(packet, (target, 0))
        
        # Listen for response with timeout
        start_time = time.time()
        raw_socket.settimeout(timeout)
        
        while time.time() - start_time < timeout:
            try:
                response, addr = raw_socket.recvfrom(2048)
                
                # Parse response to check for SYN-ACK
                if response and len(response) >= 34:
                    # Check TCP flags (13th byte of TCP header, 33rd byte of full packet)
                    # SYN-ACK flags are 0x12 (00010010 in binary - SYN + ACK flags set)
                    tcp_flags = response[33] & 0x3F  # Mask to get lower 6 bits (TCP flags)
                    if tcp_flags == 0x12:  # SYN-ACK flags
                        raw_socket.close()
                        return port
                    elif tcp_flags == 0x14:  # RST-ACK - port is closed
                        raw_socket.close()
                        return None
            except socket.timeout:
                break
            except Exception as e:
                logger.debug(f"Error receiving response: {str(e)}")
                break
        
        raw_socket.close()
    except Exception as e:
        logger.debug(f"Error in SYN scan of {target}:{port} - {str(e)}")
    
    return None

def port_scan_fin(target, port, timeout=1.0):
    """Perform a FIN scan on a specific port (requires root/admin)"""
    # Check if running with elevated privileges (same as SYN scan)
    if os.name == 'nt':  # Windows
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            if not is_admin:
                logger.warning("FIN scan requires administrator privileges - falling back to connect scan")
                return port_scan_connect(target, port, timeout)
        except:
            return port_scan_connect(target, port, timeout)
    else:  # Unix/Linux
        if os.geteuid() != 0:  # Not running as root
            logger.warning("FIN scan requires root privileges - falling back to connect scan")
            return port_scan_connect(target, port, timeout)
    
    try:
        # Get local IP address
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        src_ip = s.getsockname()[0]
        s.close()
        
        # Create raw socket
        raw_socket = create_raw_socket()
        if not raw_socket:
            return port_scan_connect(target, port, timeout)
            
        # Create and send FIN packet (FIN flag = 0x01)
        packet = create_tcp_packet(src_ip, target, random.randint(40000, 65000), port, flags=0x01)
        raw_socket.sendto(packet, (target, 0))
        
        # In a FIN scan, lack of response suggests open/filtered port (RFC 793 compliant)
        # Response with RST indicates closed port
        start_time = time.time()
        raw_socket.settimeout(timeout)
        
        closed = False
        while time.time() - start_time < timeout:
            try:
                response, addr = raw_socket.recvfrom(2048)
                
                # Check if this is a RST packet response
                if response and len(response) >= 34:
                    # Check TCP flags for RST (0x04)
                    tcp_flags = response[33] & 0x3F
                    if tcp_flags == 0x04 or tcp_flags == 0x14:  # RST or RST-ACK
                        closed = True
                        break
            except socket.timeout:
                break
            except Exception as e:
                logger.debug(f"Error receiving response: {str(e)}")
                break
        
        raw_socket.close()
        
        # With FIN scan, if we didn't get a RST response, the port might be open
        if not closed:
            return port
    except Exception as e:
        logger.debug(f"Error in FIN scan of {target}:{port} - {str(e)}")
    
    return None

def port_scan_udp(target, port, timeout=1.0):
    """Scan a specific UDP port on the target host"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            
            # Send empty UDP packet
            s.sendto(b"", (target, port))
            
            try:
                # Try to receive data (will timeout if port is open, 
                # as many UDP services don't respond to empty packets)
                s.recvfrom(1024)
                return port  # Got a response, likely open
            except socket.timeout:
                # Timeout could mean open or filtered
                return port
            except socket.error as e:
                # ICMP "port unreachable" means port is closed
                if e.errno == 10054:  # Windows: Connection reset by peer
                    return None
                elif e.errno == 10061:  # Windows: Connection refused
                    return None
                elif e.errno == 111:  # Linux: Connection refused
                    return None
                else:
                    logger.debug(f"UDP scan unexpected error {e.errno}: {str(e)}")
                    return None
    except Exception as e:
        logger.debug(f"UDP scan error for {target}:{port} - {str(e)}")
    
    return None

def port_scan_connect(target, port, timeout=1.0):
    """Perform a TCP connect scan on a specific port"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            if result == 0:
                return port
    except (socket.timeout, socket.error) as e:
        logger.debug(f"Error scanning {target}:{port} - {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error scanning {target}:{port} - {str(e)}")
    
    return None

def port_scan_service_detect(target, port, timeout=2.0):
    """Detect service by attempting connection and analyzing response"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            if result == 0:
                # Try to get service banner
                try:
                    # Send different probes based on port
                    if port == 80 or port == 8080 or port == 443:
                        s.send(b"GET / HTTP/1.0\r\n\r\n")
                    elif port == 25 or port == 587:
                        s.send(b"EHLO portscanner.local\r\n")
                    elif port == 22:
                        pass  # SSH sends banner by itself
                    elif port == 21:
                        pass  # FTP sends banner by itself
                    else:
                        s.send(b"\r\n")
                    
                    # Receive response
                    banner = s.recv(1024)
                    
                    # Check for service fingerprints
                    for service, signatures in SERVICE_FINGERPRINTS.items():
                        for sig in signatures:
                            if sig in banner:
                                logger.info(f"Service detection: {target}:{port} is {service}")
                                return port, service, banner
                    
                    return port, "unknown", banner
                except (socket.timeout, socket.error):
                    # No response, but port is open
                    return port, "unknown", None
    except Exception as e:
        logger.debug(f"Error in service detection {target}:{port} - {str(e)}")
    
    return None

def scan_port(target, port, scan_type=ScanType.TCP_CONNECT, timeout=1.0):
    """Scan a specific port using the specified scan type"""
    if scan_type == ScanType.SYN:
        return port_scan_syn(target, port, timeout)
    elif scan_type == ScanType.FIN:
        return port_scan_fin(target, port, timeout)
    elif scan_type == ScanType.UDP:
        return port_scan_udp(target, port, timeout)
    elif scan_type == ScanType.SERVICE_DETECT:
        result = port_scan_service_detect(target, port, timeout)
        return result[0] if result else None
    else:  # Default to TCP connect scan
        return port_scan_connect(target, port, timeout)

def scan_ports(target, port_range, scan_type=ScanType.TCP_CONNECT, max_threads=100, 
               timeout=1.0, progress_callback=None):
    """Scan a range of ports on the target host using multiple threads"""
    open_ports = []
    scan_results = defaultdict(int)  # For statistics
    
    # Resolve hostname to IP if needed
    try:
        resolved_ip = socket.gethostbyname(target)
        if resolved_ip != target:
            logger.info(f"Resolved {target} to {resolved_ip}")
    except socket.gaierror as e:
        logger.error(f"Hostname resolution failed for {target}: {e}")
        return []
    
    logger.info(f"Starting {scan_type.name} scan on {target} ({len(port_range)} ports)")
    start_time = time.time()
    
    # Adjust thread count based on port range size
    adjusted_threads = min(max_threads, len(port_range))
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=adjusted_threads) as executor:
        futures = {executor.submit(scan_port, target, port, scan_type, timeout): port for port in port_range}
        
        for i, future in enumerate(concurrent.futures.as_completed(futures)):
            port = futures[future]
            try:
                result = future.result()
                if result is not None:
                    open_ports.append(result)
                    scan_results['open'] += 1
                    logger.info(f"Port {result} is open on {target}")
                else:
                    scan_results['closed'] += 1
            except Exception as e:
                scan_results['error'] += 1
                logger.error(f"Error scanning port {port}: {e}")
                
            # Report progress
            if progress_callback:
                progress = (i + 1) / len(port_range) * 100
                progress_callback(progress, port, open_ports)
    
    end_time = time.time()
    duration = end_time - start_time
    
    # Log statistics
    logger.info(f"Scan completed in {duration:.2f} seconds")
    logger.info(f"Results: {len(open_ports)} open, {scan_results['closed']} closed, {scan_results['error']} errors")
    logger.info(f"Scan rate: {len(port_range)/duration:.1f} ports/sec")
    
    return sorted(open_ports)

def get_service_name(port):
    """Try to get the service name for a given port"""
    # First check our custom dictionary for common ports
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    
    # Then try the system's service database
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"

def get_service_details(port):
    """Get detailed information about a service"""
    if port in SERVICE_DETAILS:
        return SERVICE_DETAILS[port]
    else:
        # Return basic information
        return {
            'description': f'Service on port {port}',
            'risk_level': 'Unknown',
            'common_uses': 'Unknown',
            'recommendation': 'Consider closing if not needed'
        }

def get_network_interfaces():
    """Get list of network interfaces"""
    try:
        if platform.system() == "Windows":
            # On Windows, use ipconfig
            result = subprocess.run(['ipconfig'], capture_output=True, text=True)
            return result.stdout
        else:
            # On Linux/Mac, use ifconfig or ip addr
            try:
                result = subprocess.run(['ifconfig'], capture_output=True, text=True)
                return result.stdout
            except FileNotFoundError:
                result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
                return result.stdout
    except Exception as e:
        logger.error(f"Error getting network interfaces: {e}")
        return "Error retrieving network interface information"

def run_port_scan(target="127.0.0.1", start_port=1, end_port=1024, scan_type=ScanType.TCP_CONNECT,
                 threads=100, timeout=1.0, progress_callback=None):
    """Run the port scan with predefined parameters"""
    # Validate input parameters
    if not target:
        raise ValueError("Target cannot be empty")
        
    if not (1 <= start_port <= 65535) or not (1 <= end_port <= 65535):
        raise ValueError("Port values must be between 1 and 65535")
        
    if start_port > end_port:
        raise ValueError("Start port must be less than or equal to end port")
    
    if timeout <= 0:
        raise ValueError("Timeout must be positive")
    
    port_range = range(start_port, end_port + 1)
    
    logger.info(f"Scanning {target} from port {start_port} to {end_port} using {scan_type.name}")
    logger.info(f"Using {threads} threads with {timeout} second timeout")
    
    # Run the scan
    open_ports = scan_ports(target, port_range, scan_type, threads, timeout, progress_callback)
    
    # Log results
    if open_ports:
        logger.info("Open ports found:")
        for port in open_ports:
            service = get_service_name(port)
            logger.info(f"Port: {port}\tService: {service}")
    else:
        logger.info("No open ports found.")
    
    return open_ports

def get_os_detection(target, timeout=1.0):
    """
    Attempt to detect the operating system of the target
    Uses TCP/IP stack fingerprinting techniques
    """
    os_indicators = {
        'windows': 0,
        'linux': 0,
        'bsd': 0,
        'macos': 0,
        'router': 0,
        'other': 0
    }
    
    try:
        # Try to detect OS by TTL and window size
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
        
        # Send ICMP echo request (ping)
        icmp_packet = b'\x08\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f'
        s.sendto(icmp_packet, (target, 0))
        
        # Get response
        recv_packet, addr = s.recvfrom(1024)
        
        # Extract TTL (Time to Live) value
        ttl = recv_packet[8]
        
        # Analyze TTL for OS hints
        if ttl <= 64:
            os_indicators['linux'] += 3
            os_indicators['bsd'] += 2
            os_indicators['macos'] += 2
        elif ttl <= 128:
            os_indicators['windows'] += 3
        elif ttl <= 254:
            os_indicators['router'] += 2
            os_indicators['other'] += 1
        
        s.close()
    except Exception as e:
        logger.debug(f"OS detection via ICMP failed: {str(e)}")
    
    try:
        # Try TCP connection fingerprinting
        # Different OS's have different TCP window sizes and options
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((target, 80))  # Try connecting to HTTP port
        
        if result == 0:  # Connection successful
            # Get socket options like TCP window size
            sock_opts = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            window_size = sock_opts
            
            # Analyze window size
            if window_size == 8192:
                os_indicators['linux'] += 2
            elif window_size == 16384:
                os_indicators['windows'] += 2
                os_indicators['macos'] += 1
            elif window_size == 65535:
                os_indicators['windows'] += 3
            
        s.close()
    except Exception as e:
        logger.debug(f"OS detection via TCP failed: {str(e)}")
    
    # Get the most likely OS
    most_likely_os = max(os_indicators, key=os_indicators.get)
    confidence = os_indicators[most_likely_os] / sum(os_indicators.values()) * 100 if sum(os_indicators.values()) > 0 else 0
    
    return {
        'os': most_likely_os,
        'confidence': confidence,
        'indicators': os_indicators
    }

def scan_most_common_ports(target, timeout=1.0, scan_type=ScanType.TCP_CONNECT, max_threads=50):
    """Scan most common ports on target - useful for quick reconnaissance"""
    common_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        1723, 3306, 3389, 5900, 8080, 8443
    ]
    
    return scan_ports(target, common_ports, scan_type, max_threads, timeout)

def get_service_fingerprint(target, port, timeout=2.0):
    """Get detailed service fingerprint for better identification"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            if result == 0:
                # Try to get service banner
                try:
                    # Send different probes based on port
                    probes = {
                        21: b"USER anonymous\r\n",       # FTP
                        22: b"\r\n",                     # SSH
                        23: b"\r\n",                     # TELNET
                        25: b"EHLO portscanner.local\r\n", # SMTP
                        80: b"HEAD / HTTP/1.0\r\n\r\n",  # HTTP
                        110: b"CAPA\r\n",                # POP3
                        143: b"A001 CAPABILITY\r\n",     # IMAP
                        443: b"HEAD / HTTP/1.0\r\n\r\n", # HTTPS
                        3306: b"\x00\x00\x00\x00",       # MySQL
                        5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f" # PostgreSQL
                    }
                    
                    # Send appropriate probe or generic probe
                    if port in probes:
                        s.send(probes[port])
                    else:
                        s.send(b"\r\n")
                    
                    # Receive response
                    banner = s.recv(1024)
                    return banner
                except socket.timeout:
                    return None
                except socket.error:
                    return None
    except Exception as e:
        logger.debug(f"Error fingerprinting {target}:{port} - {str(e)}")
    
    return None

# Example usage when run directly
if __name__ == "__main__":
    import argparse
    
    # Configure logging for command line usage
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    parser = argparse.ArgumentParser(description='Network Port Scanner')
    parser.add_argument('-t', '--target', required=True, help='Target IP address or hostname')
    parser.add_argument('-s', '--start', type=int, default=1, help='Starting port')
    parser.add_argument('-e', '--end', type=int, default=1024, help='Ending port')
    parser.add_argument('--type', choices=[t.name for t in ScanType], default='TCP_CONNECT',
                        help='Scan type to use')
    parser.add_argument('--threads', type=int, default=100, help='Number of threads')
    parser.add_argument('--timeout', type=float, default=1.0, help='Connection timeout')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')
    
    args = parser.parse_args()
    
    # Set log level based on verbosity
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    try:
        # Print scan parameters
        scan_type = ScanType[args.type]
        print(f"Starting {scan_type.value} scan of {args.target} ports {args.start}-{args.end}")
        
        # Set up a simple progress display
        def show_progress(percentage, current_port, open_ports):
            print(f"\rProgress: {percentage:.1f}% - Current port: {current_port} - Open ports: {len(open_ports)}", end="")
        
        open_ports = run_port_scan(
            target=args.target,
            start_port=args.start,
            end_port=args.end,
            scan_type=scan_type,
            threads=args.threads,
            timeout=args.timeout,
            progress_callback=show_progress
        )
        
        print("\n\nScan Summary:")
        print(f"Target: {args.target}")
        print(f"Port range: {args.start}-{args.end}")
        print(f"Scan type: {scan_type.value}")
        print(f"Open ports: {len(open_ports)}")
        
        if open_ports:
            print("\nOpen Ports:")
            print("-" * 50)
            print(f"{'PORT':<10}{'SERVICE':<20}{'DETAILS':<20}")
            print("-" * 50)
            for port in open_ports:
                service = get_service_name(port)
                details = get_service_details(port)
                detail_str = details.get('description', '')[:20]
                print(f"{port:<10}{service:<20}{detail_str:<20}")
    
    except Exception as e:
        logger.error(f"Error: {str(e)}")
        print(f"Error: {str(e)}")
