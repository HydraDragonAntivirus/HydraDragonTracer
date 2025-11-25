#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Registry Tracer Module
Traces Windows Registry entries for artifacts
"""

import winreg
import re
from typing import List, Dict, Any, Optional
from datetime import datetime


class RegistryTracer:
    """Traces Windows Registry for specified strings and artifacts"""

    HIVE_NAMES = {
        winreg.HKEY_LOCAL_MACHINE: "HKLM",
        winreg.HKEY_CURRENT_USER: "HKCU",
        winreg.HKEY_CLASSES_ROOT: "HKCR",
        winreg.HKEY_USERS: "HKU",
        winreg.HKEY_CURRENT_CONFIG: "HKCC"
    }

    IMPORTANT_PATHS = [
        # Autorun locations
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",

        # Services
        r"SYSTEM\CurrentControlSet\Services",
        r"SYSTEM\ControlSet001\Services",
        r"SYSTEM\ControlSet002\Services",

        # Installed software
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",

        # Network
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",

        # User activity
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",

        # Security
        r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        r"SYSTEM\CurrentControlSet\Control\SafeBoot",
    ]

    def __init__(self):
        self.findings = []
        self.scanned_keys = 0

    def trace(self, target: str, case_sensitive: bool = False) -> Dict[str, Any]:
        """
        Trace registry for target string

        Args:
            target: String to search for
            case_sensitive: Whether to use case-sensitive search

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.scanned_keys = 0

        if not case_sensitive:
            target = target.lower()

        # Search in important registry paths
        for hive_key, hive_name in self.HIVE_NAMES.items():
            for path in self.IMPORTANT_PATHS:
                try:
                    self._scan_key(hive_key, path, target, case_sensitive, f"{hive_name}\\{path}")
                except PermissionError:
                    # Skip keys we don't have permission to read
                    continue
                except FileNotFoundError:
                    # Skip keys that don't exist
                    continue
                except Exception as e:
                    # Log but continue
                    continue

        return {
            "count": len(self.findings),
            "scanned_keys": self.scanned_keys,
            "findings": self.findings
        }

    def _scan_key(self, hive: int, path: str, target: str, case_sensitive: bool, full_path: str):
        """Recursively scan a registry key"""
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                self.scanned_keys += 1

                # Check values in this key
                try:
                    i = 0
                    while True:
                        try:
                            value_name, value_data, value_type = winreg.EnumValue(key, i)

                            # Check value name
                            search_name = value_name if case_sensitive else (value_name or "").lower()
                            if target in search_name:
                                self._add_finding(full_path, value_name, value_data, value_type, "value_name")

                            # Check value data (if string)
                            if isinstance(value_data, str):
                                search_data = value_data if case_sensitive else value_data.lower()
                                if target in search_data:
                                    self._add_finding(full_path, value_name, value_data, value_type, "value_data")

                            i += 1
                        except OSError:
                            break
                except Exception:
                    pass

                # Recursively check subkeys (limit depth to avoid excessive scanning)
                try:
                    i = 0
                    depth = full_path.count("\\")
                    if depth < 10:  # Limit recursion depth
                        while True:
                            try:
                                subkey_name = winreg.EnumKey(key, i)

                                # Check if subkey name matches
                                search_subkey = subkey_name if case_sensitive else subkey_name.lower()
                                if target in search_subkey:
                                    self._add_finding(f"{full_path}\\{subkey_name}", "(Default)", None, None, "key_name")

                                # Recursively scan (limited)
                                subkey_path = f"{path}\\{subkey_name}"
                                self._scan_key(hive, subkey_path, target, case_sensitive, f"{full_path}\\{subkey_name}")

                                i += 1
                            except OSError:
                                break
                except Exception:
                    pass

        except PermissionError:
            pass
        except FileNotFoundError:
            pass
        except Exception:
            pass

    def _add_finding(self, path: str, value_name: str, value_data: Any, value_type: int, match_type: str):
        """Add a finding to results"""
        finding = {
            "location": path,
            "type": "registry",
            "match": match_type,
            "value_name": value_name or "(Default)",
            "value_data": str(value_data) if value_data is not None else "",
            "value_type": self._get_type_name(value_type),
            "timestamp": datetime.now().isoformat(),
            "context": f"{value_name}: {value_data}" if value_data else value_name
        }
        self.findings.append(finding)

    def _get_type_name(self, value_type: Optional[int]) -> str:
        """Get registry value type name"""
        if value_type is None:
            return "Unknown"

        type_map = {
            winreg.REG_SZ: "REG_SZ",
            winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
            winreg.REG_BINARY: "REG_BINARY",
            winreg.REG_DWORD: "REG_DWORD",
            winreg.REG_QWORD: "REG_QWORD",
            winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
        }
        return type_map.get(value_type, f"Unknown({value_type})")
