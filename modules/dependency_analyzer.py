#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dependency Analyzer Module
Analyzes file dependencies, DLL imports, and API usage
"""

import os
import subprocess
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path


class DependencyAnalyzer:
    """Analyzes dependencies and API usage"""

    def __init__(self):
        self.findings = []

    def trace(self, target: str) -> Dict[str, Any]:
        """
        Analyze dependencies for target

        Args:
            target: File path or string to analyze

        Returns:
            Dictionary containing findings
        """
        self.findings = []

        # Check if target is a file
        if os.path.isfile(target):
            file_ext = Path(target).suffix.lower()

            if file_ext in ['.exe', '.dll', '.sys']:
                self._analyze_pe_dependencies(target)
            elif file_ext in ['.py']:
                self._analyze_python_dependencies(target)
            elif file_ext in ['.js', '.mjs']:
                self._analyze_javascript_dependencies(target)
            else:
                # Generic file dependency check
                self._analyze_generic_dependencies(target)
        else:
            # Search for dependencies related to string
            self._search_dependency_references(target)

        return {
            "count": len(self.findings),
            "findings": self.findings
        }

    def _analyze_pe_dependencies(self, filepath: str):
        """Analyze PE file dependencies using various methods"""

        # Method 1: Use pefile (already done in PE analyzer, but we'll add more detail here)
        try:
            import pefile

            pe = pefile.PE(filepath)

            # Get import table
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                dll_dependencies = []

                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')
                    dll_dependencies.append(dll_name)

                    functions = []
                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode('utf-8', errors='ignore')
                            functions.append(func_name)

                    self._add_finding(
                        filepath,
                        "dll_dependency",
                        dll_name,
                        f"{len(functions)} imported functions",
                        {
                            "dll": dll_name,
                            "functions": functions[:20],  # Limit to first 20
                            "total_functions": len(functions)
                        }
                    )

            # Get delay-import table
            if hasattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore')

                    self._add_finding(
                        filepath,
                        "delay_import",
                        dll_name,
                        "Delay-loaded DLL",
                        {"dll": dll_name, "type": "delay_import"}
                    )

            pe.close()

        except Exception as e:
            pass

        # Method 2: Try using dumpbin if available (Windows SDK)
        try:
            result = subprocess.run(
                ['dumpbin', '/DEPENDENTS', filepath],
                capture_output=True,
                text=True,
                timeout=10,
                encoding='utf-8',
                errors='ignore'
            )

            if result.returncode == 0:
                # Parse dumpbin output
                dependencies = self._parse_dumpbin_output(result.stdout)
                for dep in dependencies:
                    self._add_finding(
                        filepath,
                        "dumpbin_dependency",
                        dep,
                        "Dependency found by dumpbin",
                        {"dll": dep, "tool": "dumpbin"}
                    )

        except FileNotFoundError:
            # dumpbin not available
            pass
        except Exception:
            pass

    def _parse_dumpbin_output(self, output: str) -> List[str]:
        """Parse dumpbin output for dependencies"""
        dependencies = []
        in_dependencies = False

        for line in output.split('\n'):
            line = line.strip()

            if 'Image has the following dependencies:' in line:
                in_dependencies = True
                continue

            if in_dependencies:
                if line and not line.startswith('Summary'):
                    # DLL names are typically indented
                    if line.endswith('.dll') or line.endswith('.DLL'):
                        dependencies.append(line)

        return dependencies

    def _analyze_python_dependencies(self, filepath: str):
        """Analyze Python file dependencies"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Find import statements
            import re

            # Standard imports
            import_pattern = r'^import\s+([\w\.,\s]+)'
            from_import_pattern = r'^from\s+([\w\.]+)\s+import'

            imports = set()

            for match in re.finditer(import_pattern, content, re.MULTILINE):
                modules = match.group(1).split(',')
                for module in modules:
                    imports.add(module.strip().split()[0])

            for match in re.finditer(from_import_pattern, content, re.MULTILINE):
                module = match.group(1).strip()
                imports.add(module.split('.')[0])

            if imports:
                self._add_finding(
                    filepath,
                    "python_imports",
                    f"{len(imports)} modules",
                    ", ".join(sorted(imports)[:10]),
                    {
                        "language": "python",
                        "imports": sorted(imports),
                        "count": len(imports)
                    }
                )

        except Exception as e:
            pass

    def _analyze_javascript_dependencies(self, filepath: str):
        """Analyze JavaScript file dependencies"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            import re

            # Find require/import statements
            require_pattern = r'require\([\'"]([^\'"]+)[\'"]\)'
            import_pattern = r'import\s+.*?from\s+[\'"]([^\'"]+)[\'"]'

            dependencies = set()

            for match in re.finditer(require_pattern, content):
                dependencies.add(match.group(1))

            for match in re.finditer(import_pattern, content):
                dependencies.add(match.group(1))

            if dependencies:
                self._add_finding(
                    filepath,
                    "javascript_dependencies",
                    f"{len(dependencies)} modules",
                    ", ".join(sorted(dependencies)[:10]),
                    {
                        "language": "javascript",
                        "dependencies": sorted(dependencies),
                        "count": len(dependencies)
                    }
                )

        except Exception as e:
            pass

    def _analyze_generic_dependencies(self, filepath: str):
        """Analyze generic file for dependency patterns"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Look for common dependency patterns
            import re

            patterns = {
                'dll_references': r'([a-zA-Z0-9_]+\.dll)',
                'api_calls': r'(?:Get|Set|Create|Open|Close|Read|Write|Load|Delete)(?:[A-Z][a-z]+)+',
                'file_paths': r'[A-Z]:\\[^"\'\s]+',
                'urls': r'https?://[^\s\'"<>]+',
                'registry_keys': r'HKEY_[A-Z_]+\\[^"\'\s]+',
            }

            for pattern_name, pattern in patterns.items():
                matches = re.findall(pattern, content)

                if matches:
                    unique_matches = list(set(matches))[:20]  # Limit to 20 unique

                    self._add_finding(
                        filepath,
                        pattern_name,
                        f"{len(unique_matches)} found",
                        ", ".join(unique_matches[:5]),
                        {
                            "pattern": pattern_name,
                            "matches": unique_matches,
                            "count": len(unique_matches)
                        }
                    )

        except Exception as e:
            pass

    def _search_dependency_references(self, target: str):
        """Search for dependency references to target string"""

        # Search in system DLLs directory
        system_paths = [
            r"C:\Windows\System32",
            r"C:\Windows\SysWOW64",
        ]

        for sys_path in system_paths:
            if not os.path.exists(sys_path):
                continue

            try:
                # Check if any DLL matches the target
                for filename in os.listdir(sys_path):
                    if target.lower() in filename.lower():
                        filepath = os.path.join(sys_path, filename)

                        self._add_finding(
                            filepath,
                            "dll_match",
                            filename,
                            f"DLL name matches: {target}",
                            {
                                "filename": filename,
                                "path": filepath
                            }
                        )

            except Exception:
                pass

        # Search in PATH environment variable
        try:
            path_dirs = os.environ.get('PATH', '').split(';')

            for path_dir in path_dirs[:10]:  # Limit search
                if not os.path.exists(path_dir):
                    continue

                try:
                    for filename in os.listdir(path_dir):
                        if target.lower() in filename.lower() and filename.endswith(('.exe', '.dll')):
                            filepath = os.path.join(path_dir, filename)

                            self._add_finding(
                                filepath,
                                "path_match",
                                filename,
                                f"Executable in PATH: {target}",
                                {
                                    "filename": filename,
                                    "path": filepath,
                                    "path_directory": path_dir
                                }
                            )
                except Exception:
                    pass

        except Exception:
            pass

    def _add_finding(
        self,
        location: str,
        dependency_type: str,
        name: str,
        context: str,
        details: Dict[str, Any]
    ):
        """Add finding to results"""
        finding = {
            "location": location,
            "type": "dependency",
            "match": dependency_type,
            "name": name,
            "context": context,
            "timestamp": datetime.now().isoformat(),
            "details": details
        }
        self.findings.append(finding)
