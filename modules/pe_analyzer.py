#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PE Analyzer Module
Analyzes PE (Portable Executable) files for imports, exports, dependencies
"""

import os
import pefile
from typing import List, Dict, Any, Optional
from datetime import datetime


class PEAnalyzer:
    """Analyzes PE files for imports, exports, and dependencies"""

    def __init__(self):
        self.findings = []

    def trace(self, target: str) -> Dict[str, Any]:
        """
        Analyze PE file or search for string in PE artifacts

        Args:
            target: File path or string to search

        Returns:
            Dictionary containing findings
        """
        self.findings = []

        # Check if target is a file
        if os.path.isfile(target):
            self._analyze_pe_file(target, None)
        else:
            # Search for string in common executable locations
            self._search_executables(target)

        return {
            "count": len(self.findings),
            "findings": self.findings
        }

    def _analyze_pe_file(self, filepath: str, search_target: Optional[str] = None):
        """Analyze a single PE file"""
        try:
            pe = pefile.PE(filepath)

            # Basic PE info
            file_info = {
                "path": filepath,
                "machine": self._get_machine_type(pe.FILE_HEADER.Machine),
                "timestamp": datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat(),
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            }

            # Check imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                imports = []
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')

                    if search_target:
                        search_dll = dll_name if True else dll_name.lower()
                        search_target_lower = search_target.lower()
                        if search_target_lower in search_dll:
                            self._add_finding(filepath, "import_dll", dll_name, file_info)

                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode('utf-8', errors='ignore')
                            imports.append({"dll": dll_name, "function": func_name})

                            if search_target:
                                search_func = func_name if True else func_name.lower()
                                if search_target.lower() in search_func:
                                    self._add_finding(
                                        filepath,
                                        "import_function",
                                        f"{dll_name}!{func_name}",
                                        file_info
                                    )

                file_info["imports"] = imports

            # Check exports
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                exports = []
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        func_name = exp.name.decode('utf-8', errors='ignore')
                        exports.append({
                            "name": func_name,
                            "ordinal": exp.ordinal,
                            "address": hex(exp.address)
                        })

                        if search_target:
                            search_func = func_name if True else func_name.lower()
                            if search_target.lower() in search_func:
                                self._add_finding(
                                    filepath,
                                    "export_function",
                                    func_name,
                                    file_info
                                )

                file_info["exports"] = exports

            # Check sections
            sections = []
            for section in pe.sections:
                section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                sections.append({
                    "name": section_name,
                    "virtual_address": hex(section.VirtualAddress),
                    "virtual_size": hex(section.Misc_VirtualSize),
                    "raw_size": hex(section.SizeOfRawData),
                    "characteristics": hex(section.Characteristics)
                })

                if search_target:
                    # Search in section data
                    data = section.get_data()
                    try:
                        data_str = data.decode('utf-8', errors='ignore')
                        if search_target.lower() in data_str.lower():
                            self._add_finding(
                                filepath,
                                "section_data",
                                f"Found in section {section_name}",
                                file_info
                            )
                    except:
                        pass

            file_info["sections"] = sections

            # Check resources
            if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                resources = self._parse_resources(pe.DIRECTORY_ENTRY_RESOURCE, search_target)
                file_info["resources"] = resources

            # Check for common suspicious patterns
            self._check_suspicious_patterns(pe, filepath, file_info)

            # If no search target, add general analysis
            if not search_target:
                self._add_finding(filepath, "pe_analysis", "Complete PE analysis", file_info)

            pe.close()

        except pefile.PEFormatError:
            # Not a valid PE file
            pass
        except Exception as e:
            pass

    def _parse_resources(self, resource_dir, search_target: Optional[str]) -> List[Dict]:
        """Parse PE resources"""
        resources = []
        try:
            for resource_type in resource_dir.entries:
                if hasattr(resource_type, 'directory'):
                    for resource_id in resource_type.directory.entries:
                        if hasattr(resource_id, 'directory'):
                            for resource_lang in resource_id.directory.entries:
                                resources.append({
                                    "type": str(resource_type.id),
                                    "id": str(resource_id.id),
                                    "lang": str(resource_lang.id)
                                })
        except:
            pass
        return resources

    def _check_suspicious_patterns(self, pe, filepath: str, file_info: Dict):
        """Check for suspicious patterns in PE"""
        suspicious = []

        # Check for suspicious imports
        suspicious_apis = [
            "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory",
            "CreateRemoteThread", "CreateThread", "LoadLibrary",
            "GetProcAddress", "WinExec", "ShellExecute", "URLDownloadToFile",
            "InternetOpen", "InternetOpenUrl", "CreateProcess"
        ]

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name.decode('utf-8', errors='ignore')
                        if func_name in suspicious_apis:
                            suspicious.append(f"Suspicious API: {func_name}")

        # Check entropy (packed executables have high entropy)
        for section in pe.sections:
            entropy = section.get_entropy()
            if entropy > 7.0:
                section_name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                suspicious.append(f"High entropy in {section_name}: {entropy:.2f}")

        if suspicious:
            file_info["suspicious_indicators"] = suspicious
            self._add_finding(filepath, "suspicious_pattern", ", ".join(suspicious), file_info)

    def _search_executables(self, target: str):
        """Search for target string in common executable locations"""
        common_paths = [
            r"C:\Windows\System32",
            r"C:\Windows\SysWOW64",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
        ]

        # Limit search to prevent excessive scanning
        searched = 0
        max_files = 50

        for base_path in common_paths:
            if searched >= max_files:
                break

            if not os.path.exists(base_path):
                continue

            try:
                for root, dirs, files in os.walk(base_path):
                    # Only search one level deep
                    dirs.clear()

                    for filename in files:
                        if searched >= max_files:
                            break

                        if filename.lower().endswith(('.exe', '.dll', '.sys')):
                            filepath = os.path.join(root, filename)
                            self._analyze_pe_file(filepath, target)
                            searched += 1

            except Exception:
                continue

    def _add_finding(self, filepath: str, match_type: str, match_value: str, details: Dict):
        """Add finding to results"""
        finding = {
            "location": filepath,
            "type": "pe_file",
            "match": match_type,
            "value": match_value,
            "timestamp": datetime.now().isoformat(),
            "context": f"{match_type}: {match_value}",
            "details": details
        }
        self.findings.append(finding)

    def _get_machine_type(self, machine: int) -> str:
        """Get machine type name"""
        machine_types = {
            0x14c: "I386",
            0x8664: "AMD64",
            0x1c0: "ARM",
            0xaa64: "ARM64",
        }
        return machine_types.get(machine, f"Unknown(0x{machine:x})")
