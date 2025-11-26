#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Prefetch Tracer Module
Analyzes Windows Prefetch files for forensic artifacts
"""

import os
import struct
import hashlib
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from pathlib import Path


class PrefetchTracer:
    """Analyzes Windows Prefetch files for execution artifacts"""

    # Prefetch file signatures
    PREFETCH_SIGNATURES = {
        b'SCCA': 'Windows XP/2003',
        b'\x11\x00\x00\x00SCCA': 'Windows Vista/7',
        b'\x17\x00\x00\x00SCCA': 'Windows 8.1',
        b'\x1A\x00\x00\x00SCCA': 'Windows 10'
    }

    # Common prefetch directory
    PREFETCH_DIR = r"C:\Windows\Prefetch"

    def __init__(self):
        self.findings = []
        self.scanned_files = 0

    def trace(self, target: str, case_sensitive: bool = False) -> Dict[str, Any]:
        """
        Trace prefetch files for target string

        Args:
            target: String to search for (executable name or hash)
            case_sensitive: Whether to use case-sensitive search

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.scanned_files = 0

        if not case_sensitive:
            target = target.lower()

        # Check if target is a specific prefetch file
        if os.path.isfile(target) and target.lower().endswith('.pf'):
            self._analyze_prefetch_file(target, None, case_sensitive)
        elif os.path.isdir(target):
            # Scan directory for prefetch files
            self._scan_directory(target, target, case_sensitive)
        else:
            # Search in default prefetch directory
            if os.path.exists(self.PREFETCH_DIR):
                self._scan_directory(self.PREFETCH_DIR, target, case_sensitive)
            else:
                # Prefetch may be disabled
                pass

        return {
            "count": len(self.findings),
            "scanned_files": self.scanned_files,
            "findings": self.findings
        }

    def _scan_directory(self, directory: str, search_target: Optional[str], case_sensitive: bool):
        """Scan directory for prefetch files"""
        try:
            for filename in os.listdir(directory):
                if filename.upper().endswith('.PF'):
                    filepath = os.path.join(directory, filename)

                    # Always analyze the file - we'll filter inside _analyze_prefetch_file
                    # based on the executable name parsed from the file
                    self._analyze_prefetch_file(filepath, search_target, case_sensitive)

                    self.scanned_files += 1

                    # Limit to prevent excessive scanning
                    if self.scanned_files >= 500:
                        break

        except PermissionError:
            # May need Administrator privileges
            pass
        except Exception as e:
            pass

    def _analyze_prefetch_file(self, filepath: str, search_target: Optional[str], case_sensitive: bool):
        """Analyze a single prefetch file"""
        try:
            with open(filepath, 'rb') as f:
                data = f.read()

            if len(data) < 84:
                return

            # Determine prefetch version
            version = self._detect_version(data)
            if not version:
                return

            # Parse prefetch data
            prefetch_data = self._parse_prefetch(data, version, filepath)

            if not prefetch_data:
                return

            # If search target specified, check if this file matches
            if search_target:
                executable_name = prefetch_data.get('executable_name', '')

                # Remove .exe extension from search target for better matching
                search_term = search_target
                if search_term.lower().endswith('.exe'):
                    search_term = search_term[:-4]
                if search_term.lower().endswith('.pf'):
                    search_term = search_term[:-3]

                # Prepare for comparison
                if not case_sensitive:
                    executable_name_lower = executable_name.lower()
                    search_lower = search_term.lower()
                else:
                    executable_name_lower = executable_name
                    search_lower = search_term

                # Check if search term matches executable name
                match_found = search_lower in executable_name_lower

                # Also check the original filename from the prefetch file path
                if not match_found:
                    prefetch_filename = os.path.basename(filepath)
                    if not case_sensitive:
                        prefetch_filename = prefetch_filename.lower()
                    match_found = search_lower in prefetch_filename

                # Also check file paths referenced by the executable
                if not match_found:
                    file_paths = prefetch_data.get('file_paths', [])
                    for path in file_paths:
                        search_path = path if case_sensitive else path.lower()
                        if search_lower in search_path:
                            match_found = True
                            break

                if not match_found:
                    return

            # Add finding
            self._add_finding(filepath, prefetch_data)

        except PermissionError:
            pass
        except Exception as e:
            pass

    def _detect_version(self, data: bytes) -> Optional[str]:
        """Detect prefetch file version"""
        # Check first 8 bytes for version signature
        for sig, version in self.PREFETCH_SIGNATURES.items():
            if data.startswith(sig) or data[4:8] == b'SCCA':
                # Version is in first 4 bytes
                if len(data) >= 4:
                    version_num = struct.unpack('<I', data[0:4])[0]

                    if version_num == 17:  # 0x17
                        return 'Windows Vista/7'
                    elif version_num == 23:  # 0x17
                        return 'Windows 8.1'
                    elif version_num == 26:  # 0x1A
                        return 'Windows 10'
                    else:
                        return 'Windows XP/2003'

        return None

    def _parse_prefetch(self, data: bytes, version: str, filepath: str) -> Optional[Dict[str, Any]]:
        """Parse prefetch file data"""
        try:
            result = {
                'version': version,
                'file_path': filepath,
                'file_size': len(data)
            }

            # Parse based on version
            if 'Windows 10' in version or 'Windows 8' in version:
                result.update(self._parse_win10_prefetch(data))
            elif 'Vista/7' in version:
                result.update(self._parse_win7_prefetch(data))
            else:
                result.update(self._parse_winxp_prefetch(data))

            return result

        except Exception as e:
            return None

    def _parse_win10_prefetch(self, data: bytes) -> Dict[str, Any]:
        """Parse Windows 10 prefetch format"""
        result = {}

        try:
            # Version (offset 0x00)
            version = struct.unpack('<I', data[0:4])[0]
            result['format_version'] = version

            # Signature (offset 0x04)
            signature = data[4:8]
            result['signature'] = signature.decode('ascii', errors='ignore')

            # Executable name (offset 0x10, Unicode, max 60 chars)
            exe_name_raw = data[0x10:0x10 + 60]
            exe_name = exe_name_raw.decode('utf-16-le', errors='ignore').rstrip('\x00')
            result['executable_name'] = exe_name

            # Prefetch hash (offset 0x4C)
            if len(data) >= 0x50:
                prefetch_hash = struct.unpack('<I', data[0x4C:0x50])[0]
                result['prefetch_hash'] = f"0x{prefetch_hash:08X}"

            # Run count (offset 0xD0 for Win10)
            if len(data) >= 0xD4:
                run_count = struct.unpack('<I', data[0xD0:0xD4])[0]
                result['run_count'] = run_count

            # Last execution time (offset 0x80, FILETIME)
            if len(data) >= 0x88:
                filetime = struct.unpack('<Q', data[0x80:0x88])[0]
                if filetime > 0:
                    last_exec = self._filetime_to_datetime(filetime)
                    if last_exec:
                        result['last_execution'] = last_exec.isoformat()

            # Parse additional execution times (up to 8 in Windows 10)
            execution_times = []
            for i in range(8):
                offset = 0x80 + (i * 8)
                if len(data) >= offset + 8:
                    filetime = struct.unpack('<Q', data[offset:offset + 8])[0]
                    if filetime > 0:
                        exec_time = self._filetime_to_datetime(filetime)
                        if exec_time:
                            execution_times.append(exec_time.isoformat())

            if execution_times:
                result['execution_times'] = execution_times

            # Try to extract file paths (complex, approximate)
            file_paths = self._extract_file_paths(data)
            if file_paths:
                result['file_paths'] = file_paths[:20]  # Limit to first 20
                result['total_file_paths'] = len(file_paths)

        except Exception as e:
            pass

        return result

    def _parse_win7_prefetch(self, data: bytes) -> Dict[str, Any]:
        """Parse Windows 7/Vista prefetch format"""
        result = {}

        try:
            # Version
            version = struct.unpack('<I', data[0:4])[0]
            result['format_version'] = version

            # Signature
            signature = data[4:8]
            result['signature'] = signature.decode('ascii', errors='ignore')

            # Executable name (offset 0x10)
            exe_name_raw = data[0x10:0x10 + 60]
            exe_name = exe_name_raw.decode('utf-16-le', errors='ignore').rstrip('\x00')
            result['executable_name'] = exe_name

            # Prefetch hash (offset 0x4C)
            if len(data) >= 0x50:
                prefetch_hash = struct.unpack('<I', data[0x4C:0x50])[0]
                result['prefetch_hash'] = f"0x{prefetch_hash:08X}"

            # Run count (offset 0x98)
            if len(data) >= 0x9C:
                run_count = struct.unpack('<I', data[0x98:0x9C])[0]
                result['run_count'] = run_count

            # Last execution time (offset 0x78)
            if len(data) >= 0x80:
                filetime = struct.unpack('<Q', data[0x78:0x80])[0]
                if filetime > 0:
                    last_exec = self._filetime_to_datetime(filetime)
                    if last_exec:
                        result['last_execution'] = last_exec.isoformat()

            # Extract file paths
            file_paths = self._extract_file_paths(data)
            if file_paths:
                result['file_paths'] = file_paths[:20]
                result['total_file_paths'] = len(file_paths)

        except Exception as e:
            pass

        return result

    def _parse_winxp_prefetch(self, data: bytes) -> Dict[str, Any]:
        """Parse Windows XP/2003 prefetch format"""
        result = {}

        try:
            # Signature
            signature = data[4:8]
            result['signature'] = signature.decode('ascii', errors='ignore')

            # Executable name (offset 0x10)
            exe_name_raw = data[0x10:0x10 + 60]
            exe_name = exe_name_raw.decode('utf-16-le', errors='ignore').rstrip('\x00')
            result['executable_name'] = exe_name

            # Prefetch hash (offset 0x4C)
            if len(data) >= 0x50:
                prefetch_hash = struct.unpack('<I', data[0x4C:0x50])[0]
                result['prefetch_hash'] = f"0x{prefetch_hash:08X}"

            # Run count (offset 0x90)
            if len(data) >= 0x94:
                run_count = struct.unpack('<I', data[0x90:0x94])[0]
                result['run_count'] = run_count

            # Last execution time (offset 0x78)
            if len(data) >= 0x80:
                filetime = struct.unpack('<Q', data[0x78:0x80])[0]
                if filetime > 0:
                    last_exec = self._filetime_to_datetime(filetime)
                    if last_exec:
                        result['last_execution'] = last_exec.isoformat()

        except Exception as e:
            pass

        return result

    def _extract_file_paths(self, data: bytes) -> List[str]:
        """Extract file paths from prefetch data"""
        paths = []

        try:
            # Look for Unicode strings (paths are stored as Unicode)
            # This is a simplified extraction - full parsing requires offset tables
            i = 0
            current_string = []

            while i < len(data) - 1:
                # Check for Unicode character (ASCII + null byte)
                if 0x20 <= data[i] <= 0x7E and data[i + 1] == 0x00:
                    current_string.append(chr(data[i]))
                    i += 2
                elif data[i] == 0x00 and data[i + 1] == 0x00:
                    # End of string
                    if current_string:
                        path = ''.join(current_string)
                        # Filter for paths (contain backslash or common path indicators)
                        if '\\' in path and len(path) > 3:
                            paths.append(path)
                        current_string = []
                    i += 2
                else:
                    current_string = []
                    i += 1

        except Exception:
            pass

        return paths

    def _filetime_to_datetime(self, filetime: int) -> Optional[datetime]:
        """Convert Windows FILETIME to Python datetime"""
        try:
            # FILETIME is 100-nanosecond intervals since January 1, 1601
            if filetime == 0:
                return None

            # Convert to microseconds
            microseconds = filetime / 10

            # Epoch difference between 1601 and 1970 (in microseconds)
            epoch_diff = 11644473600000000

            # Convert to Unix timestamp
            unix_timestamp = (microseconds - epoch_diff) / 1000000

            return datetime.utcfromtimestamp(unix_timestamp)

        except Exception:
            return None

    def _add_finding(self, filepath: str, prefetch_data: Dict[str, Any]):
        """Add finding to results"""
        executable_name = prefetch_data.get('executable_name', 'Unknown')
        run_count = prefetch_data.get('run_count', 0)
        last_execution = prefetch_data.get('last_execution', 'Unknown')

        # Format execution times
        exec_times = prefetch_data.get('execution_times', [])
        exec_summary = f"Last: {last_execution}"
        if exec_times:
            exec_summary += f" | Total executions: {len(exec_times)}"

        # Get file paths
        file_paths = prefetch_data.get('file_paths', [])
        total_paths = prefetch_data.get('total_file_paths', len(file_paths))

        # Create context
        context_parts = [
            f"Executable: {executable_name}",
            f"Run Count: {run_count}",
            f"Execution: {exec_summary}",
            f"Files Referenced: {total_paths}"
        ]

        # Add some file paths to context
        if file_paths:
            context_parts.append(f"Sample Paths: {', '.join(file_paths[:3])}")

        finding = {
            "location": filepath,
            "type": "prefetch",
            "match": "prefetch_analysis",
            "executable": executable_name,
            "run_count": run_count,
            "last_execution": last_execution,
            "timestamp": datetime.now().isoformat(),
            "context": " | ".join(context_parts),
            "details": prefetch_data
        }

        self.findings.append(finding)

    def get_all_prefetch_files(self) -> List[str]:
        """Get list of all prefetch files in system"""
        prefetch_files = []

        if os.path.exists(self.PREFETCH_DIR):
            try:
                for filename in os.listdir(self.PREFETCH_DIR):
                    if filename.upper().endswith('.PF'):
                        prefetch_files.append(os.path.join(self.PREFETCH_DIR, filename))
            except Exception:
                pass

        return prefetch_files

    def get_execution_timeline(self) -> List[Dict[str, Any]]:
        """Get timeline of all executable executions from prefetch"""
        timeline = []

        for finding in self.findings:
            details = finding.get('details', {})
            exec_times = details.get('execution_times', [])

            for exec_time in exec_times:
                timeline.append({
                    'timestamp': exec_time,
                    'executable': details.get('executable_name', 'Unknown'),
                    'prefetch_file': finding.get('location', 'Unknown')
                })

        # Sort by timestamp
        timeline.sort(key=lambda x: x['timestamp'], reverse=True)

        return timeline
