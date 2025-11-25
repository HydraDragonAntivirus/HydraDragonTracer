# HydraDragon Tracer - Project Summary

## Overview
HydraDragon Tracer is a comprehensive forensic analysis tool built with Python 3.12 and CustomTkinter, designed to trace and analyze artifacts across multiple data sources on Windows systems.

## Project Structure

```
HydraDragonTracer/
│
├── hydra_tracer.py              # Main GUI application (694 lines)
│
├── modules/                     # Analysis modules
│   ├── __init__.py              # Module initialization
│   ├── registry_tracer.py       # Windows Registry analysis
│   ├── event_log_parser.py      # Event log parsing (wevtutil)
│   ├── pe_analyzer.py           # PE file analysis (pefile)
│   ├── network_tracer.py        # Network capture (scapy)
│   ├── memory_scanner.py        # Process memory scanning
│   ├── file_scanner.py          # File system scanner
│   ├── encoding_analyzer.py     # Encoding detection/decoding
│   └── dependency_analyzer.py   # Dependency tracing
│
├── requirements.txt             # Python dependencies
├── install.bat                  # Windows installation script
├── install.ps1                  # PowerShell installation script
├── run_tracer.bat              # Quick launcher (batch)
├── run_tracer.ps1              # Quick launcher (PowerShell)
├── README.md                   # Comprehensive documentation
└── PROJECT_SUMMARY.md          # This file
```

## Features Implemented

### 1. Registry Tracer
- **Capabilities:**
  - Scans all major registry hives (HKLM, HKCU, HKCR, HKU, HKCC)
  - Focuses on important forensic paths (autoruns, services, software)
  - Recursive key enumeration with depth limiting
  - Matches on key names, value names, and value data
  - Case-sensitive and case-insensitive search

- **Key Paths Monitored:**
  - Autorun locations
  - Windows services
  - Installed software
  - Network settings
  - Recent documents and MRU lists
  - Security settings and exclusions

### 2. Event Log Parser
- **Capabilities:**
  - Uses `wevtutil` for efficient log querying
  - Parses XML event data
  - Tracks suspicious Event IDs
  - Extracts structured event information

- **Supported Logs:**
  - Application
  - Security
  - System
  - Sysmon/Operational
  - PowerShell/Operational
  - Windows Defender/Operational
  - Task Scheduler/Operational

- **Suspicious Event IDs Tracked:**
  - Security: 4624, 4625, 4648, 4672, 4720, 4732, 4688, 4697
  - Sysmon: 1, 3, 7, 8, 10, 11, 13, 22
  - PowerShell: 4103, 4104
  - Defender: 1116, 1117, 5001

### 3. PE Analyzer
- **Capabilities:**
  - Full PE header parsing
  - Import table extraction (DLLs and functions)
  - Export table analysis
  - Section enumeration with entropy calculation
  - Resource directory parsing
  - Suspicious pattern detection

- **Suspicious Indicators:**
  - High entropy sections (packing detection)
  - Dangerous API imports (VirtualAlloc, CreateRemoteThread, etc.)
  - Machine type identification
  - Entry point analysis

### 4. Network Tracer
- **Capabilities:**
  - Real-time packet capture with Scapy
  - Protocol support: IP, TCP, UDP, DNS, ARP
  - Payload inspection and string matching
  - DNS query extraction
  - IP address tracking
  - Continuous and timed capture modes

- **Features:**
  - Thread-safe capture
  - Configurable timeout
  - Raw payload analysis
  - Protocol-specific parsing

### 5. Memory Scanner
- **Capabilities:**
  - Process enumeration
  - Memory region scanning
  - String and byte pattern matching
  - UTF-8 and ASCII decoding
  - Address-level reporting

- **Windows API Used:**
  - OpenProcess
  - VirtualQueryEx
  - ReadProcessMemory
  - EnumProcesses

### 6. File Scanner
- **Capabilities:**
  - Multi-encoding support (UTF-8, UTF-16, ASCII, Latin-1, CP1252)
  - Text and binary file handling
  - SHA256 hash calculation
  - Regex pattern filtering
  - Recursive directory scanning
  - Size-based filtering

- **File Types:**
  - Text files (.txt, .log, .cfg, .ini, .xml, .json, etc.)
  - Source code (.py, .js, .java, .c, .cpp, .cs, etc.)
  - Binary files (.exe, .dll, .sys, .bin, .dat)

### 7. Encoding Analyzer
- **Supported Encodings:**
  - Base64 (with validation)
  - Base32 (standard)
  - Base32 Crockford
  - Hexadecimal
  - URL encoding
  - Unicode escapes (\uXXXX, \xXX)
  - ROT13

- **Features:**
  - Automatic encoding detection
  - Readability heuristics
  - Binary and text output
  - Common word detection

### 8. Dependency Analyzer
- **Capabilities:**
  - PE dependency extraction (imports, delay-imports)
  - Python import analysis
  - JavaScript module tracking
  - Generic pattern matching
  - PATH environment scanning

- **Patterns Detected:**
  - DLL references
  - API calls
  - File paths
  - URLs
  - Registry keys

## GUI Features

### Main Window
- **Size:** 1600x900 pixels
- **Theme:** Dark mode with blue accents
- **Layout:** Sidebar + main content area

### Sidebar Controls
1. **Target Input**
   - Text entry for string/path/hash
   - File browser button

2. **Scan Type Selection**
   - 8 checkboxes for module selection
   - All enabled by default

3. **Advanced Options**
   - Deep scan toggle
   - Recursive search toggle
   - Case sensitivity toggle
   - Custom regex filter

4. **Action Buttons**
   - Start Trace (green)
   - Stop (red)
   - Export Results
   - Clear Results

### Main Content - Tabbed Interface
1. **Results Tab**: All findings with detailed context
2. **Network Capture Tab**: Network-specific results
3. **Timeline Tab**: Chronological event listing
4. **Statistics Tab**: Summary statistics and counts

### Status Bar
- Real-time status messages
- Progress bar with percentage
- Current operation display

## Technical Implementation

### Threading Model
- **Main Thread**: GUI event loop
- **Worker Threads**: Analysis operations
- **Queue-based Communication**: Thread-safe result updates
- **Background Processing**: Non-blocking UI

### Error Handling
- Graceful permission failures
- Timeout protection
- Exception logging
- User-friendly error messages

### Performance Optimizations
- Limited process scanning (20 processes)
- File size limits (10 MB default)
- Registry depth limiting (10 levels)
- Network capture timeout (10 seconds)
- File count limits (1000 files)

## Dependencies

### Core Libraries
- **customtkinter** (>=5.2.0) - Modern GUI framework
- **pefile** (>=2023.2.7) - PE file analysis
- **scapy** (>=2.5.0) - Network packet capture
- **base32-crockford** (>=0.3.0) - Crockford encoding
- **logly** (>=0.1.6) - Logging framework
- **psutil** (>=5.9.0) - System utilities

### Standard Library Usage
- `winreg` - Registry access
- `ctypes` - Windows API calls
- `subprocess` - External command execution
- `threading` - Concurrency
- `queue` - Thread communication
- `xml.etree.ElementTree` - XML parsing
- `hashlib` - Hashing functions
- `re` - Regular expressions

## Installation Process

### Automated Installation
1. Run `install.bat` or `install.ps1`
2. Scripts check Python version (3.12+)
3. Upgrade pip
4. Install dependencies from requirements.txt
5. Check for Administrator privileges
6. Display completion message

### Manual Installation
```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage Workflow

1. **Launch**: Run `run_tracer.bat` or `python hydra_tracer.py`
2. **Input Target**: Enter string, file path, or hash
3. **Select Modules**: Choose which analysis modules to run
4. **Configure**: Set options (deep scan, recursive, case-sensitive, regex)
5. **Execute**: Click "Start Trace"
6. **Monitor**: Watch real-time results in tabs
7. **Export**: Save results to JSON for further analysis

## Security Considerations

### Required Privileges
- **Administrator**: Network capture, memory scanning, some event logs
- **Standard User**: Registry (limited), file scanning, PE analysis

### Privacy
- All data processed locally
- No network transmission
- Memory scanning may capture sensitive data
- Network capture may intercept traffic

### Safety
- Read-only operations (no system modifications)
- Configurable limits to prevent resource exhaustion
- Graceful handling of permission errors

## Integration Points

### HydraDragon Antivirus
- Uses `hydra_logger.py` for logging
- Shares logging infrastructure
- Compatible file path structure
- Common security analysis goals

### Logging
- Location: `C:\Users\victim\Documents\GitHub\HydraDragonAntivirus\hydradragon\antivirus_scripts\log\antivirus.log`
- Format: Structured with timestamps
- Rotation: Daily with 7-day retention
- Async writing for performance

## Future Enhancements (Potential)

1. **Database Backend**: SQLite for result storage
2. **Report Generation**: HTML/PDF reports
3. **Yara Integration**: Custom rule scanning
4. **API Server**: REST API for programmatic access
5. **Plugin System**: User-defined analysis modules
6. **Timeline Visualization**: Graphical timeline of events
7. **Comparison Mode**: Compare scan results over time
8. **Signature Database**: Custom signature matching
9. **Cloud Integration**: Optional cloud storage for results
10. **Multi-language Support**: Internationalization

## Code Statistics

### Lines of Code (Approximate)
- `hydra_tracer.py`: 694 lines
- `registry_tracer.py`: 234 lines
- `event_log_parser.py`: 174 lines
- `pe_analyzer.py`: 311 lines
- `network_tracer.py`: 233 lines
- `memory_scanner.py`: 258 lines
- `file_scanner.py`: 312 lines
- `encoding_analyzer.py`: 377 lines
- `dependency_analyzer.py`: 347 lines

**Total**: ~2,940 lines of Python code

### Documentation
- README.md: 368 lines
- PROJECT_SUMMARY.md: This file
- Inline code comments throughout

## Testing Recommendations

### Unit Tests (To Be Implemented)
- Module initialization tests
- Search pattern matching tests
- Encoding detection tests
- File parsing tests

### Integration Tests
- GUI interaction tests
- Thread safety tests
- Error handling tests
- Permission failure tests

### Performance Tests
- Large file handling
- Memory usage profiling
- Scan time benchmarks
- GUI responsiveness tests

## Known Limitations

1. **Windows Only**: Registry, event logs, and memory scanning require Windows
2. **Administrator Required**: Some features need elevated privileges
3. **Performance**: Large scans may take significant time
4. **Memory Usage**: Scanning many files or processes increases memory consumption
5. **Network Capture**: Requires Administrator and may miss encrypted traffic
6. **Event Log Access**: Some logs may be restricted based on user permissions

## Compliance and Legal

### Designed For
- Authorized security analysis
- Forensic investigation
- Educational purposes
- Security research
- Incident response

### Not For
- Unauthorized system access
- Malicious activities
- Privacy violations
- Illegal surveillance

## Credits

- **Framework**: CustomTkinter by Tom Schimansky
- **Network**: Scapy by Philippe Biondi
- **PE Analysis**: pefile by Ero Carrera
- **Encoding**: base32-crockford community library
- **Logging**: logly framework
- **Development**: HydraDragon Team

---

**Project Status**: Complete and ready for deployment
**Version**: 1.0.0
**Last Updated**: 2025-11-25
