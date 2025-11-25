# HydraDragon Tracer - Quick Start Guide

## 5-Minute Setup

### Step 1: Install Dependencies

**Option A: Poetry (Recommended)**
```batch
install_poetry.bat
```
or
```powershell
.\install_poetry.ps1
```

**Option B: Traditional pip**
```batch
install.bat
```
or
```powershell
.\install.ps1
```

### Step 2: Launch Application

**With Poetry:**
```bash
poetry run python hydra_tracer.py
```

**With pip or Traditional:**
```batch
run_tracer.bat
```
or
```powershell
.\run_tracer.ps1
```

**Administrator Mode (for full features):**
- Right-click launcher or PowerShell
- Select "Run as Administrator"
- Run the appropriate command

### Step 3: Start Tracing
1. Enter target in the input field (string, file path, or hash)
2. Select desired scan types (all enabled by default)
3. Click "🔍 Start Trace"
4. View results in real-time

## Common Use Cases

### 🔍 Search for a Suspicious String
```
Target: malware.exe
Scan Types: ✓ All
Options: ✓ Recursive, ✓ Deep Scan
```
**Finds:** References in registry, logs, files, memory, network

---

### 📄 Analyze a File
```
Target: C:\suspicious\file.exe
Scan Types: ✓ PE Imports/Exports, ✓ Dependencies
```
**Shows:** Imported DLLs, functions, exports, suspicious APIs

---

### 🌐 Monitor Network Traffic
```
Target: malicious-domain.com
Scan Types: ✓ Network Traces
Administrator: Required
```
**Captures:** DNS queries, packets containing domain

---

### 🔓 Decode Encoded Data
```
Target: SGVsbG8gV29ybGQ=
Scan Types: ✓ Encoding Analysis
```
**Decodes:** Base64, Base32, Hex, URL encoding, etc.

---

### 💾 Check Registry Persistence
```
Target: evil_service
Scan Types: ✓ Registry Entries
```
**Searches:** Autorun keys, services, installed software

---

### 📊 Analyze Event Logs
```
Target: suspicious_process.exe
Scan Types: ✓ Windows Event Logs
Options: Case-insensitive
```
**Parses:** Security, Sysmon, PowerShell logs

---

## GUI Overview

```
┌─────────────────────────────────────────────────────────────────┐
│  🐉 HydraDragon Tracer                                         │
├──────────────┬──────────────────────────────────────────────────┤
│              │  [Results] [Network] [Timeline] [Statistics]     │
│  Target:     │                                                   │
│  [________]  │                                                   │
│  [Browse]    │  ╔══════════════════════════════════════════╗   │
│              │  ║ [REGISTRY] Found 3 matches               ║   │
│  Scan Types: │  ║ Location: HKLM\...\Run                   ║   │
│  ☑ Registry  │  ║ Match: value_data                        ║   │
│  ☑ Events    │  ║ Context: "C:\malware.exe"                ║   │
│  ☑ PE Files  │  ╠══════════════════════════════════════════╣   │
│  ☑ Network   │  ║ [PE_FILE] Found 15 imports               ║   │
│  ☑ Memory    │  ║ Location: C:\suspicious.exe              ║   │
│  ☑ Files     │  ║ Import: kernel32.dll!VirtualAlloc        ║   │
│  ☑ Encoding  │  ║ Suspicious: High entropy detected        ║   │
│  ☑ Dependencies ╚══════════════════════════════════════════╝   │
│              │                                                   │
│  Advanced:   │                                                   │
│  ☑ Deep Scan │                                                   │
│  ☑ Recursive │                                                   │
│  ☐ Case Sens │                                                   │
│              │                                                   │
│  Regex:      │                                                   │
│  [________]  │                                                   │
│              │                                                   │
│  🔍 Start    │                                                   │
│  ⏹ Stop     │                                                   │
│  💾 Export   │                                                   │
│  🗑 Clear    │                                                   │
├──────────────┴──────────────────────────────────────────────────┤
│  Status: Trace complete - 8 result sets   [████████████] 100%  │
└─────────────────────────────────────────────────────────────────┘
```

## Keyboard Shortcuts

- **Enter** in target field: Start trace
- **Ctrl+E**: Export results
- **Ctrl+C**: Clear results
- **Esc**: Stop trace

## Output Tabs Explained

### 📋 Results Tab
Shows all findings from all scan types:
- Location of match
- Type of artifact
- Match details
- Context (surrounding data)
- Timestamp

### 🌐 Network Capture Tab
Network-specific results:
- Source/destination IPs
- Protocols (TCP/UDP/DNS)
- Packet payloads
- DNS queries

### ⏱ Timeline Tab
Chronological event log:
```
[14:32:15] registry: 5 findings
[14:32:17] pe_file: 12 findings
[14:32:20] network: 3 findings
```

### 📊 Statistics Tab
Summary of scan:
```
TRACE STATISTICS
Total Findings: 45

  REGISTRY: 5 findings
  EVENTS: 8 findings
  PE_FILE: 12 findings
  NETWORK: 3 findings
  MEMORY: 7 findings
  FILES: 10 findings
```

## Export Format

Results are exported as JSON:
```json
{
  "timestamp": "2025-11-25T14:32:00",
  "target": "malware.exe",
  "results": [
    {
      "type": "registry",
      "data": {
        "count": 5,
        "findings": [...]
      }
    }
  ]
}
```

## Troubleshooting

### ❌ "Scapy not installed"
**Solution:**
```bash
pip install scapy
```

### ❌ "Insufficient permissions"
**Solution:**
- Right-click launcher
- Select "Run as Administrator"

### ❌ GUI doesn't appear
**Solution:**
```bash
# Check Python version
python --version  # Should be 3.12+

# Reinstall CustomTkinter
pip install --force-reinstall customtkinter
```

### ❌ Logger initialization failed
**Solution:**
- Ensure HydraDragonAntivirus is installed
- Check path: `C:\Users\victim\Documents\GitHub\HydraDragonAntivirus`

## Performance Tips

### 🚀 Fast Scan
- Disable deep scan
- Disable recursive search
- Limit scan types to essential ones

### 🔬 Thorough Scan
- Enable deep scan
- Enable recursive search
- Use all scan types
- Run as Administrator

### 📁 Large Directory Scan
- Use regex filter to narrow results
- Disable deep scan for speed
- Monitor progress bar

### 🌐 Network Analysis
- Run as Administrator (required)
- Use specific target strings
- Check firewall settings
- Monitor for 10-30 seconds

## Advanced Features

### Custom Regex Filters
Filter results using regex patterns:
```
Pattern: .*\.exe$
Matches: Only .exe file references

Pattern: ^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$
Matches: IP addresses

Pattern: https?://.*
Matches: URLs
```

### Combining Scan Types
**Malware Investigation:**
- ✓ Registry (persistence)
- ✓ PE Files (capabilities)
- ✓ Memory (running instances)
- ✓ Event Logs (activity timeline)

**Network IOC Search:**
- ✓ Network (active connections)
- ✓ Files (cached data)
- ✓ Memory (in-memory strings)
- ✓ Event Logs (connection history)

**Forensic Analysis:**
- ✓ All scan types
- ✓ Deep scan
- ✓ Recursive search
- Export results for reporting

## Safety Notes

✅ **Safe Operations:**
- All analysis is read-only
- No system modifications
- Local processing only
- No data transmission

⚠️ **Requires Care:**
- Memory scanning (may expose sensitive data)
- Network capture (may intercept traffic)
- Administrator mode (elevated privileges)

🔒 **Privacy:**
- All data stays on local machine
- No telemetry or reporting
- User controls all exports

## Getting Help

### Documentation
- `README.md` - Full documentation
- `PROJECT_SUMMARY.md` - Technical details
- This file - Quick start guide

### Common Issues
1. Check Python version (3.12+)
2. Verify dependencies installed
3. Run as Administrator for full features
4. Check firewall/antivirus settings

### Support
- GitHub Issues: Report bugs or request features
- HydraDragon Team: Contact for assistance

---

**Ready to trace?** Launch the app and start investigating! 🔍
