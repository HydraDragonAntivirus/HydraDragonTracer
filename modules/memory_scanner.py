#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Memory Scanner Module
Scans process memory for specified strings and artifacts
"""

import os
import ctypes
from ctypes import wintypes
import struct
from typing import List, Dict, Any, Optional
from datetime import datetime


# Windows API constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

# Structures
class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class MemoryScanner:
    """Scans process memory for specified strings"""

    def __init__(self):
        self.findings = []
        self.scanned_processes = 0
        self.scanned_regions = 0

        # Load Windows API functions
        self.kernel32 = ctypes.windll.kernel32
        self.psapi = ctypes.windll.psapi

    def trace(self, target: str, case_sensitive: bool = False) -> Dict[str, Any]:
        """
        Scan process memory for target string

        Args:
            target: String to search for in memory
            case_sensitive: Whether to use case-sensitive search

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.scanned_processes = 0
        self.scanned_regions = 0

        if not case_sensitive:
            target = target.lower()

        # Get list of running processes
        process_ids = self._get_process_list()

        # Scan each process (limit to prevent excessive scanning)
        max_processes = 20
        for pid in process_ids[:max_processes]:
            try:
                self._scan_process_memory(pid, target, case_sensitive)
                self.scanned_processes += 1
            except Exception as e:
                continue

        return {
            "count": len(self.findings),
            "scanned_processes": self.scanned_processes,
            "scanned_regions": self.scanned_regions,
            "findings": self.findings
        }

    def _get_process_list(self) -> List[int]:
        """Get list of running process IDs"""
        max_processes = 1024
        process_ids = (wintypes.DWORD * max_processes)()
        bytes_returned = wintypes.DWORD()

        if self.psapi.EnumProcesses(
            ctypes.byref(process_ids),
            ctypes.sizeof(process_ids),
            ctypes.byref(bytes_returned)
        ):
            count = bytes_returned.value // ctypes.sizeof(wintypes.DWORD)
            return [process_ids[i] for i in range(count) if process_ids[i] != 0]

        return []

    def _scan_process_memory(self, pid: int, target: str, case_sensitive: bool):
        """Scan memory of a specific process"""
        # Open process
        h_process = self.kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            False,
            pid
        )

        if not h_process:
            return

        try:
            # Get process name
            process_name = self._get_process_name(h_process)

            # Scan memory regions
            address = 0
            max_address = 0x7FFFFFFF0000  # Max user-mode address on 64-bit

            while address < max_address:
                mbi = MEMORY_BASIC_INFORMATION()
                if self.kernel32.VirtualQueryEx(
                    h_process,
                    ctypes.c_void_p(address),
                    ctypes.byref(mbi),
                    ctypes.sizeof(mbi)
                ) == 0:
                    break

                # Check if region is committed and readable
                if mbi.State == MEM_COMMIT and mbi.Protect in [
                    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
                    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY
                ]:
                    self.scanned_regions += 1

                    # Read memory region
                    try:
                        buffer = ctypes.create_string_buffer(mbi.RegionSize)
                        bytes_read = ctypes.c_size_t()

                        if self.kernel32.ReadProcessMemory(
                            h_process,
                            ctypes.c_void_p(mbi.BaseAddress),
                            buffer,
                            mbi.RegionSize,
                            ctypes.byref(bytes_read)
                        ):
                            # Search for target in memory
                            self._search_memory_region(
                                pid,
                                process_name,
                                mbi.BaseAddress,
                                buffer.raw[:bytes_read.value],
                                target,
                                case_sensitive
                            )
                    except Exception:
                        pass

                address = mbi.BaseAddress + mbi.RegionSize

        finally:
            self.kernel32.CloseHandle(h_process)

    def _get_process_name(self, h_process: int) -> str:
        """Get process name from handle"""
        try:
            name_buffer = ctypes.create_unicode_buffer(260)
            if self.psapi.GetModuleBaseNameW(
                h_process,
                None,
                name_buffer,
                ctypes.sizeof(name_buffer)
            ):
                return name_buffer.value
        except:
            pass
        return "Unknown"

    def _search_memory_region(
        self,
        pid: int,
        process_name: str,
        base_address: int,
        data: bytes,
        target: str,
        case_sensitive: bool
    ):
        """Search for target string in memory region"""
        try:
            # Try to decode as UTF-8
            try:
                text = data.decode('utf-8', errors='ignore')
            except:
                # Try to decode as ASCII
                text = data.decode('ascii', errors='ignore')

            # Search
            search_text = text if case_sensitive else text.lower()
            target_bytes = target.encode('utf-8')

            # String search
            if target in search_text:
                # Find position
                pos = search_text.find(target)
                context_start = max(0, pos - 50)
                context_end = min(len(text), pos + len(target) + 50)
                context = text[context_start:context_end]

                self._add_finding(
                    pid,
                    process_name,
                    base_address + pos,
                    "string",
                    context
                )

            # Byte search
            if target_bytes in data:
                pos = data.find(target_bytes)
                context = data[max(0, pos-20):pos+len(target_bytes)+20].hex()

                self._add_finding(
                    pid,
                    process_name,
                    base_address + pos,
                    "bytes",
                    context
                )

        except Exception:
            pass

    def _add_finding(
        self,
        pid: int,
        process_name: str,
        address: int,
        match_type: str,
        context: str
    ):
        """Add finding to results"""
        finding = {
            "location": f"PID {pid} ({process_name})",
            "type": "memory",
            "match": match_type,
            "address": hex(address),
            "pid": pid,
            "process": process_name,
            "timestamp": datetime.now().isoformat(),
            "context": context[:200]  # Limit context
        }
        self.findings.append(finding)
