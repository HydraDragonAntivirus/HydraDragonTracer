#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Network Tracer Module
Captures and analyzes network packets using Scapy
"""

import threading
import time
from typing import List, Dict, Any, Optional
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class NetworkTracer:
    """Captures and analyzes network packets for specified strings"""

    def __init__(self):
        self.findings = []
        self.packets_captured = 0
        self.is_capturing = False
        self.capture_thread = None
        self.capture_duration = 10  # seconds

    def trace(self, target: str, case_sensitive: bool = False) -> Dict[str, Any]:
        """
        Trace network traffic for target string

        Args:
            target: String to search for in network traffic
            case_sensitive: Whether to use case-sensitive search

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.packets_captured = 0

        if not SCAPY_AVAILABLE:
            return {
                "count": 0,
                "error": "Scapy not installed. Install with: pip install scapy",
                "findings": []
            }

        if not case_sensitive:
            target = target.lower()

        # Start packet capture
        try:
            self._capture_packets(target, case_sensitive)
        except PermissionError:
            return {
                "count": 0,
                "error": "Insufficient permissions. Run as Administrator for network capture.",
                "findings": []
            }
        except Exception as e:
            return {
                "count": 0,
                "error": f"Capture error: {str(e)}",
                "findings": []
            }

        return {
            "count": len(self.findings),
            "packets_captured": self.packets_captured,
            "findings": self.findings
        }

    def _capture_packets(self, target: str, case_sensitive: bool):
        """Capture network packets"""
        def packet_handler(packet):
            """Process captured packet"""
            self.packets_captured += 1

            try:
                packet_info = self._extract_packet_info(packet)

                # Convert packet to string for searching
                packet_str = str(packet.summary())

                # Check payload
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    try:
                        payload_str = payload.decode('utf-8', errors='ignore')
                        packet_str += " " + payload_str
                    except:
                        pass

                # Search in packet data
                search_str = packet_str if case_sensitive else packet_str.lower()
                if target in search_str:
                    self._add_finding(packet_info, packet_str[:500])

                # Check DNS queries
                if packet.haslayer(DNSQR):
                    dns_query = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                    search_dns = dns_query if case_sensitive else dns_query.lower()
                    if target in search_dns:
                        packet_info["dns_query"] = dns_query
                        self._add_finding(packet_info, f"DNS Query: {dns_query}")

                # Check IP addresses
                if packet.haslayer(IP):
                    src_ip = packet[IP].src
                    dst_ip = packet[IP].dst

                    if target in src_ip or target in dst_ip:
                        packet_info["ip_match"] = f"{src_ip} -> {dst_ip}"
                        self._add_finding(packet_info, f"IP Match: {src_ip} -> {dst_ip}")

            except Exception as e:
                pass

        # Capture packets for specified duration
        try:
            sniff(
                prn=packet_handler,
                timeout=self.capture_duration,
                store=False
            )
        except Exception as e:
            pass

    def _extract_packet_info(self, packet) -> Dict[str, Any]:
        """Extract information from packet"""
        info = {
            "timestamp": datetime.now().isoformat(),
            "summary": packet.summary()
        }

        # IP layer
        if packet.haslayer(IP):
            info["src_ip"] = packet[IP].src
            info["dst_ip"] = packet[IP].dst
            info["protocol"] = packet[IP].proto

        # TCP layer
        if packet.haslayer(TCP):
            info["src_port"] = packet[TCP].sport
            info["dst_port"] = packet[TCP].dport
            info["tcp_flags"] = str(packet[TCP].flags)

        # UDP layer
        if packet.haslayer(UDP):
            info["src_port"] = packet[UDP].sport
            info["dst_port"] = packet[UDP].dport

        # ARP layer
        if packet.haslayer(ARP):
            info["arp_op"] = packet[ARP].op
            info["arp_src"] = packet[ARP].psrc
            info["arp_dst"] = packet[ARP].pdst

        return info

    def _add_finding(self, packet_info: Dict[str, Any], context: str):
        """Add finding to results"""
        finding = {
            "location": f"{packet_info.get('src_ip', 'Unknown')} -> {packet_info.get('dst_ip', 'Unknown')}",
            "type": "network_packet",
            "match": "packet_data",
            "timestamp": packet_info.get("timestamp"),
            "context": context,
            "details": packet_info
        }
        self.findings.append(finding)

    def start_continuous_capture(self, target: str, case_sensitive: bool = False, callback=None):
        """Start continuous packet capture in background"""
        if self.is_capturing:
            return

        self.is_capturing = True

        def capture_loop():
            def packet_handler(packet):
                if not self.is_capturing:
                    return

                self.packets_captured += 1
                packet_info = self._extract_packet_info(packet)

                # Search logic (similar to _capture_packets)
                packet_str = str(packet.summary())
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    try:
                        payload_str = payload.decode('utf-8', errors='ignore')
                        packet_str += " " + payload_str
                    except:
                        pass

                search_str = packet_str if case_sensitive else packet_str.lower()
                search_target = target if case_sensitive else target.lower()

                if search_target in search_str:
                    self._add_finding(packet_info, packet_str[:500])
                    if callback:
                        callback(packet_info)

            try:
                sniff(prn=packet_handler, store=False, stop_filter=lambda x: not self.is_capturing)
            except Exception as e:
                pass

        self.capture_thread = threading.Thread(target=capture_loop, daemon=True)
        self.capture_thread.start()

    def stop_continuous_capture(self):
        """Stop continuous packet capture"""
        self.is_capturing = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
