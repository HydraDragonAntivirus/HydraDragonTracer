#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HydraDragon Tracer - Advanced Forensic Analysis Tool
Traces registry, logs, executables, network, memory, and file artifacts
"""

import os
import sys
import json
import base64
import base32_crockford
import threading
import queue
from datetime import datetime
from pathlib import Path
import customtkinter as ctk
from typing import List, Dict, Any, Optional
import hashlib
import re

# Core analysis modules
from modules.registry_tracer import RegistryTracer
from modules.event_log_parser import EventLogParser
from modules.pe_analyzer import PEAnalyzer
from modules.network_tracer import NetworkTracer
from modules.memory_scanner import MemoryScanner
from modules.file_scanner import FileScanner
from modules.encoding_analyzer import EncodingAnalyzer
from modules.dependency_analyzer import DependencyAnalyzer

# Import logger from HydraDragonAntivirus
sys.path.append(r"C:\Users\victim\Documents\GitHub\HydraDragonAntivirus")
try:
    from hydradragon.antivirus_scripts.hydra_logger import logger
except ImportError:
    # Fallback logger
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


class HydraDragonTracer(ctk.CTk):
    """Main GUI application for HydraDragon Tracer"""

    def __init__(self):
        super().__init__()

        # Configure window
        self.title("HydraDragon Tracer - Advanced Forensic Analysis")
        self.geometry("1600x900")

        # Set theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # Initialize analysis modules
        self.registry_tracer = RegistryTracer()
        self.event_parser = EventLogParser()
        self.pe_analyzer = PEAnalyzer()
        self.network_tracer = NetworkTracer()
        self.memory_scanner = MemoryScanner()
        self.file_scanner = FileScanner()
        self.encoding_analyzer = EncodingAnalyzer()
        self.dependency_analyzer = DependencyAnalyzer()

        # Queue for thread-safe updates
        self.result_queue = queue.Queue()
        self.is_scanning = False

        # Results storage
        self.scan_results = []

        # Create GUI
        self.create_widgets()

        # Start result processor
        self.process_results()

        logger.info("HydraDragon Tracer initialized")

    def create_widgets(self):
        """Create all GUI widgets"""

        # Main container with grid
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Left sidebar for controls
        self.sidebar = ctk.CTkFrame(self, width=300, corner_radius=0)
        self.sidebar.grid(row=0, column=0, rowspan=2, sticky="nsew")
        self.sidebar.grid_rowconfigure(20, weight=1)

        # Title
        self.logo_label = ctk.CTkLabel(
            self.sidebar,
            text="🐉 HydraDragon Tracer",
            font=ctk.CTkFont(size=20, weight="bold")
        )
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # Target input section
        self.target_label = ctk.CTkLabel(self.sidebar, text="Target to Trace:", anchor="w")
        self.target_label.grid(row=1, column=0, padx=20, pady=(10, 0))

        self.target_entry = ctk.CTkEntry(self.sidebar, placeholder_text="String, file, or hash...")
        self.target_entry.grid(row=2, column=0, padx=20, pady=(5, 10), sticky="ew")

        self.browse_button = ctk.CTkButton(
            self.sidebar,
            text="Browse File",
            command=self.browse_file
        )
        self.browse_button.grid(row=3, column=0, padx=20, pady=(0, 10), sticky="ew")

        # Scan type selection
        self.scan_type_label = ctk.CTkLabel(self.sidebar, text="Scan Types:", anchor="w")
        self.scan_type_label.grid(row=4, column=0, padx=20, pady=(10, 5))

        # Checkboxes for scan types
        self.scan_types = {}
        scan_options = [
            ("Registry Entries", "registry"),
            ("Windows Event Logs", "events"),
            ("PE Imports/Exports", "pe"),
            ("Network Traces", "network"),
            ("Memory Artifacts", "memory"),
            ("File System", "files"),
            ("Encoding Analysis", "encoding"),
            ("Dependencies/APIs", "dependencies")
        ]

        for idx, (label, key) in enumerate(scan_options):
            var = ctk.BooleanVar(value=True)
            checkbox = ctk.CTkCheckBox(self.sidebar, text=label, variable=var)
            checkbox.grid(row=5+idx, column=0, padx=20, pady=2, sticky="w")
            self.scan_types[key] = var

        # Advanced options
        self.advanced_label = ctk.CTkLabel(self.sidebar, text="Advanced Options:", anchor="w")
        self.advanced_label.grid(row=13, column=0, padx=20, pady=(15, 5))

        self.deep_scan_var = ctk.BooleanVar(value=False)
        self.deep_scan_check = ctk.CTkCheckBox(
            self.sidebar,
            text="Deep Scan (Slower)",
            variable=self.deep_scan_var
        )
        self.deep_scan_check.grid(row=14, column=0, padx=20, pady=2, sticky="w")

        self.recursive_var = ctk.BooleanVar(value=True)
        self.recursive_check = ctk.CTkCheckBox(
            self.sidebar,
            text="Recursive Search",
            variable=self.recursive_var
        )
        self.recursive_check.grid(row=15, column=0, padx=20, pady=2, sticky="w")

        self.case_sensitive_var = ctk.BooleanVar(value=False)
        self.case_sensitive_check = ctk.CTkCheckBox(
            self.sidebar,
            text="Case Sensitive",
            variable=self.case_sensitive_var
        )
        self.case_sensitive_check.grid(row=16, column=0, padx=20, pady=2, sticky="w")

        # Custom regex filter
        self.regex_label = ctk.CTkLabel(self.sidebar, text="Custom Regex Filter:", anchor="w")
        self.regex_label.grid(row=17, column=0, padx=20, pady=(10, 0))

        self.regex_entry = ctk.CTkEntry(self.sidebar, placeholder_text=".*malware.*")
        self.regex_entry.grid(row=18, column=0, padx=20, pady=(5, 10), sticky="ew")

        # Action buttons
        self.start_button = ctk.CTkButton(
            self.sidebar,
            text="🔍 Start Trace",
            command=self.start_trace,
            fg_color="green",
            hover_color="darkgreen"
        )
        self.start_button.grid(row=19, column=0, padx=20, pady=10, sticky="ew")

        self.stop_button = ctk.CTkButton(
            self.sidebar,
            text="⏹ Stop",
            command=self.stop_trace,
            fg_color="red",
            hover_color="darkred",
            state="disabled"
        )
        self.stop_button.grid(row=20, column=0, padx=20, pady=(0, 10), sticky="ew")

        self.export_button = ctk.CTkButton(
            self.sidebar,
            text="💾 Export Results",
            command=self.export_results
        )
        self.export_button.grid(row=21, column=0, padx=20, pady=(0, 10), sticky="ew")

        self.clear_button = ctk.CTkButton(
            self.sidebar,
            text="🗑 Clear Results",
            command=self.clear_results
        )
        self.clear_button.grid(row=22, column=0, padx=20, pady=(0, 20), sticky="ew")

        # Main content area - Tabview
        self.tabview = ctk.CTkTabview(self, width=250)
        self.tabview.grid(row=0, column=1, padx=(20, 20), pady=(20, 0), sticky="nsew")

        # Create tabs
        self.tabview.add("Results")
        self.tabview.add("Network Capture")
        self.tabview.add("Timeline")
        self.tabview.add("Statistics")

        # Results tab - Text widget with scrollbar
        self.results_text = ctk.CTkTextbox(
            self.tabview.tab("Results"),
            wrap="none",
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.results_text.pack(fill="both", expand=True, padx=10, pady=10)

        # Network capture tab
        self.network_text = ctk.CTkTextbox(
            self.tabview.tab("Network Capture"),
            wrap="none",
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.network_text.pack(fill="both", expand=True, padx=10, pady=10)

        # Timeline tab
        self.timeline_text = ctk.CTkTextbox(
            self.tabview.tab("Timeline"),
            wrap="none",
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.timeline_text.pack(fill="both", expand=True, padx=10, pady=10)

        # Statistics tab
        self.stats_frame = ctk.CTkFrame(self.tabview.tab("Statistics"))
        self.stats_frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.stats_text = ctk.CTkTextbox(
            self.stats_frame,
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.stats_text.pack(fill="both", expand=True)

        # Status bar
        self.status_frame = ctk.CTkFrame(self)
        self.status_frame.grid(row=1, column=1, padx=(20, 20), pady=(10, 20), sticky="ew")

        self.status_label = ctk.CTkLabel(
            self.status_frame,
            text="Ready to trace",
            anchor="w"
        )
        self.status_label.pack(side="left", padx=10, pady=5)

        self.progress_bar = ctk.CTkProgressBar(self.status_frame)
        self.progress_bar.pack(side="right", padx=10, pady=5, fill="x", expand=True)
        self.progress_bar.set(0)

    def browse_file(self):
        """Open file browser"""
        from tkinter import filedialog
        filename = filedialog.askopenfilename(
            title="Select file to trace",
            filetypes=[
                ("All files", "*.*"),
                ("Executables", "*.exe;*.dll;*.sys"),
                ("Text files", "*.txt;*.log;*.json")
            ]
        )
        if filename:
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, filename)

    def start_trace(self):
        """Start the trace operation"""
        target = self.target_entry.get().strip()
        if not target:
            self.show_error("Please enter a target to trace")
            return

        # Update UI
        self.is_scanning = True
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_label.configure(text="Tracing in progress...")
        self.progress_bar.set(0)

        # Clear previous results
        self.scan_results.clear()

        logger.info(f"Starting trace for target: {target}")

        # Start scan in separate thread
        scan_thread = threading.Thread(target=self.run_trace, args=(target,), daemon=True)
        scan_thread.start()

    def run_trace(self, target: str):
        """Execute trace operations in background thread"""
        try:
            total_scans = sum(1 for v in self.scan_types.values() if v.get())
            completed = 0

            # Get scan options
            deep_scan = self.deep_scan_var.get()
            recursive = self.recursive_var.get()
            case_sensitive = self.case_sensitive_var.get()
            regex_filter = self.regex_entry.get().strip() or None

            # Registry scan
            if self.scan_types["registry"].get() and self.is_scanning:
                self.result_queue.put(("status", "Scanning registry entries..."))
                results = self.registry_tracer.trace(target, case_sensitive)
                self.result_queue.put(("registry", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # Event log scan
            if self.scan_types["events"].get() and self.is_scanning:
                self.result_queue.put(("status", "Parsing Windows Event Logs..."))
                results = self.event_parser.trace(target, case_sensitive)
                self.result_queue.put(("events", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # PE analysis
            if self.scan_types["pe"].get() and self.is_scanning:
                self.result_queue.put(("status", "Analyzing PE imports/exports..."))
                results = self.pe_analyzer.trace(target)
                self.result_queue.put(("pe", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # Network trace
            if self.scan_types["network"].get() and self.is_scanning:
                self.result_queue.put(("status", "Capturing network packets..."))
                results = self.network_tracer.trace(target, case_sensitive)
                self.result_queue.put(("network", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # Memory scan
            if self.scan_types["memory"].get() and self.is_scanning:
                self.result_queue.put(("status", "Scanning memory artifacts..."))
                results = self.memory_scanner.trace(target, case_sensitive)
                self.result_queue.put(("memory", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # File scan
            if self.scan_types["files"].get() and self.is_scanning:
                self.result_queue.put(("status", "Scanning file system..."))
                results = self.file_scanner.trace(target, recursive, case_sensitive, regex_filter)
                self.result_queue.put(("files", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # Encoding analysis
            if self.scan_types["encoding"].get() and self.is_scanning:
                self.result_queue.put(("status", "Analyzing encodings..."))
                results = self.encoding_analyzer.trace(target)
                self.result_queue.put(("encoding", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            # Dependency analysis
            if self.scan_types["dependencies"].get() and self.is_scanning:
                self.result_queue.put(("status", "Analyzing dependencies..."))
                results = self.dependency_analyzer.trace(target)
                self.result_queue.put(("dependencies", results))
                completed += 1
                self.result_queue.put(("progress", completed / total_scans))

            self.result_queue.put(("complete", None))

        except Exception as e:
            logger.error(f"Trace error: {e}", exc_info=True)
            self.result_queue.put(("error", str(e)))

    def stop_trace(self):
        """Stop the trace operation"""
        self.is_scanning = False
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.status_label.configure(text="Trace stopped")
        logger.info("Trace stopped by user")

    def process_results(self):
        """Process results from the queue"""
        try:
            while True:
                msg_type, data = self.result_queue.get_nowait()

                if msg_type == "status":
                    self.status_label.configure(text=data)

                elif msg_type == "progress":
                    self.progress_bar.set(data)

                elif msg_type == "error":
                    self.show_error(f"Error: {data}")
                    self.stop_trace()

                elif msg_type == "complete":
                    self.finish_trace()

                else:
                    # Result data
                    self.display_results(msg_type, data)
                    self.scan_results.append({"type": msg_type, "data": data})

        except queue.Empty:
            pass

        # Schedule next check
        self.after(100, self.process_results)

    def display_results(self, result_type: str, data: Dict[str, Any]):
        """Display results in appropriate tab"""
        if not data or not data.get("findings"):
            return

        # Format results
        output = f"\n{'='*80}\n"
        output += f"[{result_type.upper()}] Found {data['count']} matches\n"
        output += f"{'='*80}\n\n"

        for finding in data["findings"]:
            output += f"Location: {finding.get('location', 'Unknown')}\n"
            output += f"Type: {finding.get('type', 'Unknown')}\n"
            output += f"Match: {finding.get('match', 'N/A')}\n"

            if finding.get('context'):
                output += f"Context: {finding['context']}\n"

            if finding.get('timestamp'):
                output += f"Timestamp: {finding['timestamp']}\n"

            if finding.get('details'):
                output += f"Details: {json.dumps(finding['details'], indent=2)}\n"

            output += f"{'-'*80}\n"

        # Add to results tab
        self.results_text.insert("end", output)

        # Add to network tab if network results
        if result_type == "network":
            self.network_text.insert("end", output)

        # Add to timeline with timestamp
        timeline_entry = f"[{datetime.now().strftime('%H:%M:%S')}] {result_type}: {data['count']} findings\n"
        self.timeline_text.insert("end", timeline_entry)

    def finish_trace(self):
        """Finalize trace operation"""
        self.is_scanning = False
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.status_label.configure(text=f"Trace complete - {len(self.scan_results)} result sets")
        self.progress_bar.set(1.0)

        # Update statistics
        self.update_statistics()

        logger.info("Trace operation completed")

    def update_statistics(self):
        """Update statistics tab"""
        stats = f"{'='*60}\n"
        stats += f"TRACE STATISTICS\n"
        stats += f"{'='*60}\n\n"

        total_findings = sum(r["data"].get("count", 0) for r in self.scan_results if r["data"])
        stats += f"Total Findings: {total_findings}\n\n"

        for result in self.scan_results:
            result_type = result["type"]
            count = result["data"].get("count", 0)
            stats += f"  {result_type.upper()}: {count} findings\n"

        stats += f"\n{'='*60}\n"
        stats += f"Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"

        self.stats_text.delete("1.0", "end")
        self.stats_text.insert("1.0", stats)

    def export_results(self):
        """Export results to JSON file"""
        if not self.scan_results:
            self.show_error("No results to export")
            return

        from tkinter import filedialog
        filename = filedialog.asksaveasfilename(
            title="Export results",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )

        if filename:
            try:
                export_data = {
                    "timestamp": datetime.now().isoformat(),
                    "target": self.target_entry.get(),
                    "results": self.scan_results
                }

                with open(filename, "w", encoding="utf-8") as f:
                    json.dump(export_data, f, indent=2, ensure_ascii=False)

                logger.info(f"Results exported to {filename}")
                self.status_label.configure(text=f"Exported to {filename}")

            except Exception as e:
                self.show_error(f"Export failed: {e}")
                logger.error(f"Export error: {e}")

    def clear_results(self):
        """Clear all results"""
        self.results_text.delete("1.0", "end")
        self.network_text.delete("1.0", "end")
        self.timeline_text.delete("1.0", "end")
        self.stats_text.delete("1.0", "end")
        self.scan_results.clear()
        self.status_label.configure(text="Results cleared")
        logger.info("Results cleared")

    def show_error(self, message: str):
        """Show error message"""
        from tkinter import messagebox
        messagebox.showerror("Error", message)


def main():
    """Main entry point"""
    try:
        app = HydraDragonTracer()
        app.mainloop()
    except Exception as e:
        logger.error(f"Application error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
