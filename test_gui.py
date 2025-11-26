#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Quick GUI Test for HydraDragon Tracer
Tests that all elements are visible and accessible
"""

import customtkinter as ctk

def test_scrollable_sidebar():
    """Test scrollable sidebar with all elements"""

    app = ctk.CTk()
    app.title("HydraDragon Tracer - GUI Test")
    app.geometry("1600x950")

    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

    # Main grid
    app.grid_columnconfigure(1, weight=1)
    app.grid_rowconfigure(0, weight=1)

    # Scrollable sidebar
    sidebar = ctk.CTkScrollableFrame(app, width=300, corner_radius=0)
    sidebar.grid(row=0, column=0, rowspan=2, sticky="nsew", padx=0, pady=0)

    # Title
    title = ctk.CTkLabel(
        sidebar,
        text="🐉 HydraDragon Tracer",
        font=ctk.CTkFont(size=20, weight="bold")
    )
    title.grid(row=0, column=0, padx=20, pady=(20, 10))

    # Target
    ctk.CTkLabel(sidebar, text="Target to Trace:", anchor="w").grid(row=1, column=0, padx=20, pady=(10, 0))
    ctk.CTkEntry(sidebar, placeholder_text="String, file, or hash...").grid(row=2, column=0, padx=20, pady=(5, 10), sticky="ew")
    ctk.CTkButton(sidebar, text="Browse File").grid(row=3, column=0, padx=20, pady=(0, 10), sticky="ew")

    # Scan types
    ctk.CTkLabel(sidebar, text="Scan Types:", anchor="w").grid(row=4, column=0, padx=20, pady=(10, 5))

    scan_types = [
        "Registry Entries",
        "Windows Event Logs",
        "Prefetch Files",
        "PE Imports/Exports",
        "Network Traces",
        "Memory Artifacts",
        "File System",
        "Encoding Analysis",
        "Dependencies/APIs"
    ]

    for idx, label in enumerate(scan_types):
        ctk.CTkCheckBox(sidebar, text=label).grid(row=5+idx, column=0, padx=20, pady=2, sticky="w")

    # Advanced options
    ctk.CTkLabel(sidebar, text="Advanced Options:", anchor="w").grid(row=14, column=0, padx=20, pady=(15, 5))
    ctk.CTkCheckBox(sidebar, text="Deep Scan (Slower)").grid(row=15, column=0, padx=20, pady=2, sticky="w")
    ctk.CTkCheckBox(sidebar, text="Recursive Search").grid(row=16, column=0, padx=20, pady=2, sticky="w")
    ctk.CTkCheckBox(sidebar, text="Case Sensitive").grid(row=17, column=0, padx=20, pady=2, sticky="w")

    # Regex
    ctk.CTkLabel(sidebar, text="Custom Regex Filter:", anchor="w").grid(row=18, column=0, padx=20, pady=(10, 0))
    ctk.CTkEntry(sidebar, placeholder_text=".*malware.*").grid(row=19, column=0, padx=20, pady=(5, 10), sticky="ew")

    # Action buttons
    start_btn = ctk.CTkButton(
        sidebar,
        text="🔍 Start Trace",
        fg_color="green",
        hover_color="darkgreen"
    )
    start_btn.grid(row=20, column=0, padx=20, pady=10, sticky="ew")

    stop_btn = ctk.CTkButton(
        sidebar,
        text="⏹ Stop",
        fg_color="red",
        hover_color="darkred"
    )
    stop_btn.grid(row=21, column=0, padx=20, pady=(0, 10), sticky="ew")

    export_btn = ctk.CTkButton(sidebar, text="💾 Export Results")
    export_btn.grid(row=22, column=0, padx=20, pady=(0, 10), sticky="ew")

    clear_btn = ctk.CTkButton(sidebar, text="🗑 Clear Results")
    clear_btn.grid(row=23, column=0, padx=20, pady=(0, 20), sticky="ew")

    # Main content area
    content = ctk.CTkTextbox(app, font=ctk.CTkFont(family="Consolas", size=12))
    content.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
    content.insert("1.0", "GUI Test - All elements should be visible!\n\n")
    content.insert("end", "✅ Title: HydraDragon Tracer\n")
    content.insert("end", "✅ Target input field\n")
    content.insert("end", "✅ Browse button\n")
    content.insert("end", "✅ 9 scan type checkboxes\n")
    content.insert("end", "✅ 3 advanced option checkboxes\n")
    content.insert("end", "✅ Regex filter\n")
    content.insert("end", "✅ Start button (GREEN)\n")
    content.insert("end", "✅ Stop button (RED)\n")
    content.insert("end", "✅ Export button\n")
    content.insert("end", "✅ Clear button\n\n")
    content.insert("end", "If you can see all buttons, the GUI is working correctly!\n")
    content.insert("end", "The sidebar is scrollable - try scrolling with your mouse wheel.\n")

    # Status bar
    status_frame = ctk.CTkFrame(app)
    status_frame.grid(row=1, column=1, padx=20, pady=(0, 20), sticky="ew")

    status_label = ctk.CTkLabel(status_frame, text="GUI Test - Ready", anchor="w")
    status_label.pack(side="left", padx=10, pady=5)

    print("="*60)
    print("GUI Test Started")
    print("="*60)
    print("\nWindow size: 1600x950")
    print("Sidebar: Scrollable (CTkScrollableFrame)")
    print("Total elements: 24")
    print("\nCheck that you can see:")
    print("  ✓ Start button (green)")
    print("  ✓ Stop button (red)")
    print("  ✓ Export button")
    print("  ✓ Clear button")
    print("\nIf buttons are not visible, scroll the sidebar!")
    print("="*60)

    app.mainloop()

if __name__ == "__main__":
    test_scrollable_sidebar()
