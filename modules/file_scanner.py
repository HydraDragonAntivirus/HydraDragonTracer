#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
File Scanner Module
Scans files and directories for specified strings with multiple encoding support
"""

import os
import re
import hashlib
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path


class FileScanner:
    """Scans files and directories for specified strings"""

    # File extensions to scan
    TEXT_EXTENSIONS = {
        '.txt', '.log', '.cfg', '.conf', '.ini', '.xml', '.json', '.yaml', '.yml',
        '.py', '.js', '.java', '.c', '.cpp', '.h', '.hpp', '.cs', '.go', '.rs',
        '.html', '.htm', '.css', '.php', '.rb', '.pl', '.sh', '.bat', '.ps1',
        '.md', '.rst', '.csv', '.sql', '.env'
    }

    BINARY_EXTENSIONS = {
        '.exe', '.dll', '.sys', '.bin', '.dat'
    }

    # Encodings to try
    ENCODINGS = ['utf-8', 'utf-16', 'utf-16-le', 'utf-16-be', 'ascii', 'latin-1', 'cp1252']

    def __init__(self):
        self.findings = []
        self.scanned_files = 0
        self.max_file_size = 10 * 1024 * 1024  # 10 MB

    def trace(
        self,
        target: str,
        recursive: bool = True,
        case_sensitive: bool = False,
        regex_filter: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Scan files for target string

        Args:
            target: String or file path to search
            recursive: Whether to search recursively
            case_sensitive: Whether to use case-sensitive search
            regex_filter: Optional regex pattern to filter results

        Returns:
            Dictionary containing findings
        """
        self.findings = []
        self.scanned_files = 0

        if not case_sensitive:
            target_lower = target.lower()
        else:
            target_lower = target

        # Check if target is a file path
        if os.path.isfile(target):
            self._scan_file(target, None, case_sensitive, regex_filter)
        elif os.path.isdir(target):
            self._scan_directory(target, None, recursive, case_sensitive, regex_filter)
        else:
            # Search for string in common locations
            self._search_common_locations(target, recursive, case_sensitive, regex_filter)

        return {
            "count": len(self.findings),
            "scanned_files": self.scanned_files,
            "findings": self.findings
        }

    def _scan_directory(
        self,
        directory: str,
        search_target: Optional[str],
        recursive: bool,
        case_sensitive: bool,
        regex_filter: Optional[str]
    ):
        """Scan all files in a directory"""
        try:
            if recursive:
                for root, dirs, files in os.walk(directory):
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        self._scan_file(filepath, search_target, case_sensitive, regex_filter)

                        # Limit number of scanned files
                        if self.scanned_files >= 1000:
                            return
            else:
                for filename in os.listdir(directory):
                    filepath = os.path.join(directory, filename)
                    if os.path.isfile(filepath):
                        self._scan_file(filepath, search_target, case_sensitive, regex_filter)

        except Exception as e:
            pass

    def _scan_file(
        self,
        filepath: str,
        search_target: Optional[str],
        case_sensitive: bool,
        regex_filter: Optional[str]
    ):
        """Scan a single file"""
        try:
            # Skip large files
            if os.path.getsize(filepath) > self.max_file_size:
                return

            self.scanned_files += 1
            file_ext = Path(filepath).suffix.lower()

            # Get file hash
            file_hash = self._calculate_hash(filepath)

            # Determine scan method based on extension
            if file_ext in self.TEXT_EXTENSIONS:
                self._scan_text_file(filepath, search_target, case_sensitive, regex_filter, file_hash)
            elif file_ext in self.BINARY_EXTENSIONS:
                self._scan_binary_file(filepath, search_target, case_sensitive, file_hash)
            else:
                # Try text scan first, fall back to binary
                try:
                    self._scan_text_file(filepath, search_target, case_sensitive, regex_filter, file_hash)
                except:
                    self._scan_binary_file(filepath, search_target, case_sensitive, file_hash)

        except Exception as e:
            pass

    def _scan_text_file(
        self,
        filepath: str,
        search_target: Optional[str],
        case_sensitive: bool,
        regex_filter: Optional[str],
        file_hash: str
    ):
        """Scan text file with multiple encodings"""
        content = None

        # Try multiple encodings
        for encoding in self.ENCODINGS:
            try:
                with open(filepath, 'r', encoding=encoding, errors='ignore') as f:
                    content = f.read()
                break
            except Exception:
                continue

        if content is None:
            return

        # Search for target
        if search_target:
            search_content = content if case_sensitive else content.lower()
            search_target_lower = search_target if case_sensitive else search_target.lower()

            if search_target_lower in search_content:
                # Find all occurrences with line numbers
                lines = content.split('\n')
                for line_num, line in enumerate(lines, 1):
                    search_line = line if case_sensitive else line.lower()
                    if search_target_lower in search_line:
                        # Apply regex filter if provided
                        if regex_filter:
                            try:
                                if not re.search(regex_filter, line, re.IGNORECASE if not case_sensitive else 0):
                                    continue
                            except re.error:
                                pass

                        self._add_finding(
                            filepath,
                            "text_file",
                            f"Line {line_num}",
                            line.strip()[:200],
                            {"line_number": line_num, "hash": file_hash}
                        )
        else:
            # Just analyze the file
            self._add_finding(
                filepath,
                "text_file",
                "file_scan",
                f"{len(content)} characters",
                {"size": len(content), "hash": file_hash, "lines": content.count('\n')}
            )

    def _scan_binary_file(
        self,
        filepath: str,
        search_target: Optional[str],
        case_sensitive: bool,
        file_hash: str
    ):
        """Scan binary file"""
        try:
            with open(filepath, 'rb') as f:
                data = f.read()

            if search_target:
                # Try to find as UTF-8 string
                search_bytes = search_target.encode('utf-8')

                if search_bytes in data:
                    pos = data.find(search_bytes)
                    context = data[max(0, pos-50):pos+len(search_bytes)+50]

                    # Try to decode context
                    try:
                        context_str = context.decode('utf-8', errors='ignore')
                    except:
                        context_str = context.hex()[:100]

                    self._add_finding(
                        filepath,
                        "binary_file",
                        f"Offset 0x{pos:x}",
                        context_str,
                        {"offset": pos, "hash": file_hash}
                    )

                # Also try ASCII search in binary
                try:
                    ascii_str = data.decode('ascii', errors='ignore')
                    search_ascii = ascii_str if case_sensitive else ascii_str.lower()
                    search_target_lower = search_target if case_sensitive else search_target.lower()

                    if search_target_lower in search_ascii:
                        pos = search_ascii.find(search_target_lower)
                        context = ascii_str[max(0, pos-50):pos+len(search_target)+50]

                        self._add_finding(
                            filepath,
                            "binary_file",
                            f"ASCII at offset 0x{pos:x}",
                            context,
                            {"offset": pos, "hash": file_hash}
                        )
                except:
                    pass

        except Exception as e:
            pass

    def _search_common_locations(
        self,
        target: str,
        recursive: bool,
        case_sensitive: bool,
        regex_filter: Optional[str]
    ):
        """Search common file locations for target string"""
        common_paths = [
            os.path.expanduser("~"),
            os.path.join(os.path.expanduser("~"), "Documents"),
            os.path.join(os.path.expanduser("~"), "Desktop"),
            os.path.join(os.path.expanduser("~"), "Downloads"),
            r"C:\ProgramData",
            r"C:\Temp",
            r"C:\Windows\Temp",
        ]

        for path in common_paths:
            if os.path.exists(path):
                # Limit depth for common locations
                self._scan_directory(path, target, False, case_sensitive, regex_filter)

                if self.scanned_files >= 500:
                    break

    def _calculate_hash(self, filepath: str) -> str:
        """Calculate SHA256 hash of file"""
        try:
            sha256_hash = hashlib.sha256()
            with open(filepath, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except:
            return "unknown"

    def _add_finding(
        self,
        filepath: str,
        file_type: str,
        match_location: str,
        context: str,
        details: Dict[str, Any]
    ):
        """Add finding to results"""
        # Get file metadata
        try:
            stat_info = os.stat(filepath)
            file_size = stat_info.st_size
            modified_time = datetime.fromtimestamp(stat_info.st_mtime).isoformat()
        except:
            file_size = 0
            modified_time = "unknown"

        finding = {
            "location": filepath,
            "type": file_type,
            "match": match_location,
            "context": context,
            "timestamp": datetime.now().isoformat(),
            "details": {
                **details,
                "size": file_size,
                "modified": modified_time
            }
        }
        self.findings.append(finding)
