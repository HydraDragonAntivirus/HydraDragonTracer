#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Windows Event Log Parser Module
Parses Windows Event Logs (EVTX) for forensic analysis
"""

import os
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Optional
from datetime import datetime
import glob


class EventLogParser:
    """Parses Windows Event Logs for specified strings and events"""

    COMMON_LOG_PATHS = [
        r"C:\Windows\System32\winevt\Logs\Application.evtx",
        r"C:\Windows\System32\winevt\Logs\Security.evtx",
        r"C:\Windows\System32\winevt\Logs\System.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Windows Defender%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-TaskScheduler%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    ]

    # Suspicious Event IDs
    SUSPICIOUS_EVENT_IDS = {
        # Security
        4624: "Account Logon",
        4625: "Failed Logon",
        4648: "Logon with Explicit Credentials",
        4672: "Admin Logon",
        4720: "Account Created",
        4732: "User Added to Security Group",
        4688: "Process Created",
        4697: "Service Installed",

        # Sysmon
        1: "Process Creation",
        3: "Network Connection",
        7: "Image Loaded",
        8: "CreateRemoteThread",
        10: "Process Access",
        11: "File Created",
        13: "Registry Value Set",
        22: "DNS Query",

        # PowerShell
        4103: "Module Logging",
        4104: "Script Block Logging",

        # Windows Defender
        1116: "Malware Detected",
        1117: "Malware Action Taken",
        5001: "Real-time Protection Disabled",
    }

    def __init__(self):
        self.findings = []
        self.scanned_events = 0

    def trace(self, target: str, case_sensitive: bool = False) -> Dict[str, Any]:
        """
        Trace event logs for target string

        Args:
            target: String to search for
            case_sensitive: Whether to use case-sensitive search

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.scanned_events = 0

        if not case_sensitive:
            target = target.lower()

        # Use Windows Event Log via wevtutil (better than parsing EVTX directly)
        try:
            self._search_with_wevtutil(target, case_sensitive)
        except Exception as e:
            # Fallback to simple file search if wevtutil fails
            pass

        return {
            "count": len(self.findings),
            "scanned_events": self.scanned_events,
            "findings": self.findings
        }

    def _search_with_wevtutil(self, target: str, case_sensitive: bool):
        """Search event logs using wevtutil command"""
        import subprocess

        # Get list of all event logs
        log_names = [
            "Application",
            "Security",
            "System",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-TaskScheduler/Operational",
        ]

        for log_name in log_names:
            try:
                # Query recent events (limit to last 1000 for performance)
                cmd = [
                    "wevtutil",
                    "qe",
                    log_name,
                    "/c:1000",
                    "/rd:true",
                    "/f:xml"
                ]

                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    encoding='utf-8',
                    errors='ignore'
                )

                if result.returncode == 0 and result.stdout:
                    self._parse_xml_events(result.stdout, log_name, target, case_sensitive)

            except subprocess.TimeoutExpired:
                continue
            except Exception as e:
                continue

    def _parse_xml_events(self, xml_data: str, log_name: str, target: str, case_sensitive: bool):
        """Parse XML event data"""
        try:
            # Split into individual events
            events = xml_data.split("<Event xmlns=")

            for event_xml in events[1:]:  # Skip first empty split
                try:
                    event_xml = "<Event xmlns=" + event_xml
                    self.scanned_events += 1

                    # Parse XML
                    root = ET.fromstring(event_xml)

                    # Extract event data
                    system = root.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}System")
                    event_data = root.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}EventData")

                    if system is None:
                        continue

                    event_id_elem = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}EventID")
                    time_created = system.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated")

                    event_id = event_id_elem.text if event_id_elem is not None else "Unknown"
                    timestamp = time_created.get("SystemTime") if time_created is not None else "Unknown"

                    # Convert entire event to string for searching
                    event_str = ET.tostring(root, encoding='unicode', method='text')
                    search_str = event_str if case_sensitive else event_str.lower()

                    if target in search_str:
                        # Extract relevant data
                        data_items = {}
                        if event_data is not None:
                            for data_elem in event_data:
                                name = data_elem.get("Name", f"Data{len(data_items)}")
                                value = data_elem.text or ""
                                data_items[name] = value

                        self._add_finding(
                            log_name,
                            event_id,
                            timestamp,
                            event_str[:500],  # Limit context
                            data_items
                        )

                except ET.ParseError:
                    continue
                except Exception:
                    continue

        except Exception as e:
            pass

    def _add_finding(self, log_name: str, event_id: str, timestamp: str, context: str, data: Dict[str, str]):
        """Add finding to results"""
        event_desc = self.SUSPICIOUS_EVENT_IDS.get(int(event_id), "Event") if event_id.isdigit() else "Event"

        finding = {
            "location": log_name,
            "type": "event_log",
            "match": f"Event ID {event_id}",
            "event_id": event_id,
            "event_description": event_desc,
            "timestamp": timestamp,
            "context": context.strip(),
            "details": data
        }
        self.findings.append(finding)
