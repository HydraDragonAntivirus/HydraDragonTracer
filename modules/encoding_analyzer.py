#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Encoding Analyzer Module
Analyzes and decodes various encoding schemes (base64, base32, hex, etc.)
"""

import base64
import base32_crockford
import binascii
import re
from typing import List, Dict, Any, Optional
from datetime import datetime


class EncodingAnalyzer:
    """Analyzes and decodes encoded strings"""

    def __init__(self):
        self.findings = []

    def trace(self, target: str) -> Dict[str, Any]:
        """
        Analyze target for encoded data

        Args:
            target: String to analyze or file containing encoded data

        Returns:
            Dictionary containing findings
        """
        self.findings = []

        # If target is a file, read it
        import os
        if os.path.isfile(target):
            try:
                with open(target, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                self._analyze_content(content, target)
            except:
                pass
        else:
            # Analyze the string itself
            self._analyze_content(target, "input_string")

        return {
            "count": len(self.findings),
            "findings": self.findings
        }

    def _analyze_content(self, content: str, source: str):
        """Analyze content for various encodings"""

        # Base64 detection and decoding
        self._detect_base64(content, source)

        # Base32 detection and decoding
        self._detect_base32(content, source)

        # Base32 Crockford detection
        self._detect_base32_crockford(content, source)

        # Hex encoding detection
        self._detect_hex(content, source)

        # URL encoding detection
        self._detect_url_encoding(content, source)

        # Unicode escape sequences
        self._detect_unicode_escapes(content, source)

        # ROT13/Caesar cipher
        self._detect_rot13(content, source)

    def _detect_base64(self, content: str, source: str):
        """Detect and decode Base64 encoded strings"""
        # Base64 pattern: alphanumeric + / and + with optional = padding
        base64_pattern = r'[A-Za-z0-9+/]{20,}={0,2}'

        matches = re.finditer(base64_pattern, content)

        for match in matches:
            encoded = match.group()

            # Verify it's valid base64
            if len(encoded) % 4 == 0:
                try:
                    decoded_bytes = base64.b64decode(encoded, validate=True)

                    # Try to decode as UTF-8
                    try:
                        decoded_str = decoded_bytes.decode('utf-8')

                        # Check if decoded content is readable (heuristic)
                        if self._is_readable(decoded_str):
                            self._add_finding(
                                source,
                                "base64",
                                encoded[:50] + "..." if len(encoded) > 50 else encoded,
                                decoded_str[:200],
                                {
                                    "encoding": "base64",
                                    "original_length": len(encoded),
                                    "decoded_length": len(decoded_str)
                                }
                            )
                    except UnicodeDecodeError:
                        # Binary data
                        self._add_finding(
                            source,
                            "base64_binary",
                            encoded[:50] + "..." if len(encoded) > 50 else encoded,
                            decoded_bytes.hex()[:200],
                            {
                                "encoding": "base64",
                                "decoded_type": "binary",
                                "size": len(decoded_bytes)
                            }
                        )

                except Exception:
                    pass

    def _detect_base32(self, content: str, source: str):
        """Detect and decode Base32 encoded strings"""
        # Base32 pattern: A-Z and 2-7 with optional = padding
        base32_pattern = r'[A-Z2-7]{20,}={0,6}'

        matches = re.finditer(base32_pattern, content)

        for match in matches:
            encoded = match.group()

            # Verify it's valid base32
            if len(encoded) % 8 == 0 or encoded.endswith('='):
                try:
                    decoded_bytes = base64.b32decode(encoded)

                    # Try to decode as UTF-8
                    try:
                        decoded_str = decoded_bytes.decode('utf-8')

                        if self._is_readable(decoded_str):
                            self._add_finding(
                                source,
                                "base32",
                                encoded[:50] + "..." if len(encoded) > 50 else encoded,
                                decoded_str[:200],
                                {
                                    "encoding": "base32",
                                    "original_length": len(encoded),
                                    "decoded_length": len(decoded_str)
                                }
                            )
                    except UnicodeDecodeError:
                        # Binary data
                        self._add_finding(
                            source,
                            "base32_binary",
                            encoded[:50] + "..." if len(encoded) > 50 else encoded,
                            decoded_bytes.hex()[:200],
                            {
                                "encoding": "base32",
                                "decoded_type": "binary",
                                "size": len(decoded_bytes)
                            }
                        )

                except Exception:
                    pass

    def _detect_base32_crockford(self, content: str, source: str):
        """Detect and decode Base32 Crockford encoding"""
        # Crockford base32 uses 0-9 and A-Z (excluding I, L, O, U)
        crockford_pattern = r'[0-9A-HJ-NP-TV-Z]{20,}'

        matches = re.finditer(crockford_pattern, content)

        for match in matches:
            encoded = match.group()

            try:
                # Try to decode as Crockford base32
                decoded_int = base32_crockford.decode(encoded)

                # Convert to bytes
                hex_str = hex(decoded_int)[2:]
                if len(hex_str) % 2:
                    hex_str = '0' + hex_str

                decoded_bytes = bytes.fromhex(hex_str)

                try:
                    decoded_str = decoded_bytes.decode('utf-8')
                    if self._is_readable(decoded_str):
                        self._add_finding(
                            source,
                            "base32_crockford",
                            encoded[:50] + "..." if len(encoded) > 50 else encoded,
                            decoded_str[:200],
                            {
                                "encoding": "base32_crockford",
                                "decoded_number": decoded_int
                            }
                        )
                except:
                    pass

            except Exception:
                pass

    def _detect_hex(self, content: str, source: str):
        """Detect and decode hexadecimal encoded strings"""
        # Hex pattern: pairs of hex digits
        hex_pattern = r'(?:0x)?[0-9a-fA-F]{40,}'

        matches = re.finditer(hex_pattern, content)

        for match in matches:
            encoded = match.group().replace('0x', '')

            # Must be even length
            if len(encoded) % 2 == 0:
                try:
                    decoded_bytes = bytes.fromhex(encoded)

                    try:
                        decoded_str = decoded_bytes.decode('utf-8')
                        if self._is_readable(decoded_str):
                            self._add_finding(
                                source,
                                "hex",
                                encoded[:50] + "..." if len(encoded) > 50 else encoded,
                                decoded_str[:200],
                                {
                                    "encoding": "hexadecimal",
                                    "original_length": len(encoded),
                                    "decoded_length": len(decoded_str)
                                }
                            )
                    except UnicodeDecodeError:
                        # Binary data
                        self._add_finding(
                            source,
                            "hex_binary",
                            encoded[:50] + "..." if len(encoded) > 50 else encoded,
                            f"Binary data ({len(decoded_bytes)} bytes)",
                            {
                                "encoding": "hexadecimal",
                                "size": len(decoded_bytes)
                            }
                        )

                except ValueError:
                    pass

    def _detect_url_encoding(self, content: str, source: str):
        """Detect and decode URL encoded strings"""
        import urllib.parse

        # URL encoding pattern
        url_pattern = r'(?:%[0-9a-fA-F]{2})+'

        matches = re.finditer(url_pattern, content)

        for match in matches:
            encoded = match.group()

            try:
                decoded = urllib.parse.unquote(encoded)

                if decoded != encoded and self._is_readable(decoded):
                    self._add_finding(
                        source,
                        "url_encoding",
                        encoded[:50] + "..." if len(encoded) > 50 else encoded,
                        decoded[:200],
                        {
                            "encoding": "url_encoding",
                            "original_length": len(encoded),
                            "decoded_length": len(decoded)
                        }
                    )
            except Exception:
                pass

    def _detect_unicode_escapes(self, content: str, source: str):
        """Detect Unicode escape sequences"""
        # Unicode escape patterns
        patterns = [
            (r'(?:\\u[0-9a-fA-F]{4})+', 'unicode_u'),
            (r'(?:\\x[0-9a-fA-F]{2})+', 'unicode_x'),
        ]

        for pattern, encoding_type in patterns:
            matches = re.finditer(pattern, content)

            for match in matches:
                encoded = match.group()

                try:
                    # Decode the escape sequence
                    decoded = encoded.encode('utf-8').decode('unicode_escape')

                    if self._is_readable(decoded):
                        self._add_finding(
                            source,
                            encoding_type,
                            encoded[:50] + "..." if len(encoded) > 50 else encoded,
                            decoded[:200],
                            {
                                "encoding": encoding_type,
                                "original_length": len(encoded),
                                "decoded_length": len(decoded)
                            }
                        )
                except Exception:
                    pass

    def _detect_rot13(self, content: str, source: str):
        """Detect potential ROT13 encoding"""
        # Only check strings longer than 20 chars
        if len(content) < 20:
            return

        # Apply ROT13
        import codecs
        decoded = codecs.decode(content, 'rot_13')

        # Check if decoded version has more common words
        if decoded != content and self._has_common_words(decoded):
            self._add_finding(
                source,
                "rot13",
                content[:50] + "..." if len(content) > 50 else content,
                decoded[:200],
                {
                    "encoding": "rot13"
                }
            )

    def _is_readable(self, text: str) -> bool:
        """Check if text is human-readable"""
        if not text:
            return False

        # Check if it's mostly printable characters
        printable_count = sum(1 for c in text if c.isprintable() or c in '\n\r\t')
        ratio = printable_count / len(text)

        return ratio > 0.8

    def _has_common_words(self, text: str) -> bool:
        """Check if text contains common English words"""
        common_words = {
            'the', 'be', 'to', 'of', 'and', 'a', 'in', 'that', 'have', 'i',
            'it', 'for', 'not', 'on', 'with', 'he', 'as', 'you', 'do', 'at',
            'this', 'but', 'his', 'by', 'from', 'they', 'we', 'say', 'her', 'she'
        }

        words = re.findall(r'\b\w+\b', text.lower())
        if not words:
            return False

        common_count = sum(1 for word in words if word in common_words)
        return common_count >= 3

    def _add_finding(
        self,
        source: str,
        encoding_type: str,
        encoded: str,
        decoded: str,
        details: Dict[str, Any]
    ):
        """Add finding to results"""
        finding = {
            "location": source,
            "type": "encoding",
            "match": encoding_type,
            "encoded": encoded,
            "decoded": decoded,
            "timestamp": datetime.now().isoformat(),
            "context": f"Decoded {encoding_type}: {decoded[:100]}",
            "details": details
        }
        self.findings.append(finding)
