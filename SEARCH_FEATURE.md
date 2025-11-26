# Search Feature Documentation

## Overview

The Search feature allows you to quickly find specific information within trace results across all analysis modules.

## Features

### 🔍 Comprehensive Search
- **Searches all results** from all scan types (Registry, Events, Prefetch, PE, Network, Memory, Files, Encoding, Dependencies)
- **Case-sensitive option** for precise matching
- **Highlighted results** with `>>>term<<<` markers
- **Detailed match display** with full context
- **Real-time search** through cached results

### 📊 Search Capabilities

1. **Multi-field Search**
   - Searches in: location, type, match, context, timestamps, details
   - Searches through JSON details
   - Searches in file paths, registry keys, event data

2. **Smart Highlighting**
   - Highlights matched terms in context with `>>>...<<<` markers
   - Preserves original case while highlighting
   - Shows surrounding context

3. **Match Summary**
   - Total matches found
   - Total findings searched
   - Search term and options used

## How to Use

### Basic Search

1. **Run a Trace**
   ```
   Target: malware.exe
   Click: 🔍 Start Trace
   Wait for results...
   ```

2. **Navigate to Search Tab**
   ```
   Click on "Search" tab
   ```

3. **Enter Search Term**
   ```
   Type: kernel32.dll
   Press: Enter (or click 🔍 Search)
   ```

4. **View Results**
   ```
   Matches displayed with highlighting
   Summary shown at bottom
   ```

### Advanced Search

#### Case-Sensitive Search
```
Search: MALWARE.EXE
☑ Case Sensitive
🔍 Search
```

**Use Case:** Differentiate between `malware.exe` and `MALWARE.EXE`

#### Pattern Matching
```
Search: C:\Windows\System32
🔍 Search
```

**Use Case:** Find all references to specific paths

#### Hash Search
```
Search: 0xA1B2C3D4
🔍 Search
```

**Use Case:** Find prefetch or file hashes

#### Timestamp Search
```
Search: 2025-11-25
🔍 Search
```

**Use Case:** Find all activities on specific date

## Search Interface

### Layout
```
┌─────────────────────────────────────────────────────────┐
│  Search in Results: [____________________] [🔍 Search]  │
│                     ☐ Case Sensitive      [Clear]      │
├─────────────────────────────────────────────────────────┤
│  SEARCH RESULTS FOR: 'kernel32.dll'                    │
│  Case Sensitive: False                                  │
│  ════════════════════════════════════════════════       │
│                                                         │
│  ──────────────────────────────────────────────        │
│  Match #1 [PE]                                          │
│  ──────────────────────────────────────────────        │
│  Location: C:\malware.exe                               │
│  Type: pe_file                                          │
│  Match: import_dll                                      │
│  Context: Imports >>>kernel32.dll<<<!VirtualAlloc       │
│  Timestamp: 2025-11-25T14:32:15                        │
│                                                         │
│  ════════════════════════════════════════════════       │
│  SEARCH SUMMARY                                         │
│  Search Term: 'kernel32.dll'                           │
│  Matches Found: 15                                      │
│  Total Findings Searched: 450                          │
└─────────────────────────────────────────────────────────┘
```

### Controls

| Control | Function | Shortcut |
|---------|----------|----------|
| Search Entry | Enter search term | - |
| 🔍 Search Button | Execute search | Enter key |
| Case Sensitive | Toggle case matching | - |
| Clear Button | Clear search & results | - |

## Search Examples

### Example 1: Find DLL References
```
After trace completes:
1. Go to Search tab
2. Enter: ntdll.dll
3. Click Search
```

**Results:**
- All imports of ntdll.dll
- Registry entries mentioning ntdll.dll
- File paths containing ntdll.dll
- Memory artifacts with ntdll.dll

### Example 2: Find Execution Artifacts
```
Search: malware.exe
```

**Finds:**
- Prefetch files for malware.exe
- Registry Run keys with malware.exe
- Event logs of malware.exe execution
- File system references to malware.exe

### Example 3: Find Network Activity
```
Search: 192.168.1.100
```

**Finds:**
- Network packets to/from IP
- DNS queries
- File paths mentioning IP
- Registry entries with IP

### Example 4: Find API Calls
```
Search: CreateRemoteThread
```

**Finds:**
- PE imports of CreateRemoteThread
- Memory strings with CreateRemoteThread
- Event log entries
- Dependencies using the API

## Search Tips

### 1. Use Partial Matches
```
❌ Don't: C:\Users\victim\Desktop\malware.exe
✅ Do:   Desktop\malware
```

**Reason:** Partial matches are more flexible

### 2. Search After Each Trace
```
1. Run trace
2. Search for specific IOCs
3. Run another trace
4. Search combines all results
```

**Benefit:** Build comprehensive artifact database

### 3. Use Case-Sensitive for Precision
```
☑ Case Sensitive
Search: TEMP
```

**Finds:** Only "TEMP", not "temp" or "Temp"

### 4. Search Error Messages
```
Search: error
Search: failed
Search: denied
```

**Use Case:** Find anomalies in results

### 5. Search File Extensions
```
Search: .dll
Search: .exe
Search: .sys
```

**Use Case:** Find all binaries referenced

## Search Highlighting

### Highlight Markers
Search results use `>>>...<<<` markers to highlight matches:

```
Before: The file kernel32.dll was loaded
After:  The file >>>kernel32.dll<<< was loaded
```

### Multiple Matches
```
Context: kernel32.dll loaded by ntdll.dll
Becomes: >>>kernel32.dll<<< loaded by ntdll.>>>dll<<<
```

## Performance

### Search Speed
- **Fast**: Searches through cached results in memory
- **Instant**: No disk I/O needed
- **Efficient**: Only searches findings, not raw data

### Scalability
- **Handles large result sets** (1000s of findings)
- **Progressive display** for better UX
- **Summary statistics** for quick overview

## Use Cases

### 1. Malware Investigation
**Scenario:** Trace malware.exe, then search for:
```
Search: CreateProcess   (process injection)
Search: VirtualAlloc    (memory manipulation)
Search: WriteFile       (file drops)
Search: RegSetValue     (persistence)
```

### 2. IOC Hunting
**Scenario:** After trace, search for known IOCs:
```
Search: evil-domain.com
Search: 192.168.1.100
Search: C2-server
Search: backdoor
```

### 3. Timeline Analysis
**Scenario:** Find all activities in timeframe:
```
Search: 2025-11-25T14
Search: 2025-11-24
```

### 4. Path Analysis
**Scenario:** Track file access patterns:
```
Search: AppData
Search: Temp
Search: System32
Search: ProgramData
```

### 5. Registry Investigation
**Scenario:** Find persistence mechanisms:
```
Search: Run
Search: RunOnce
Search: Services
Search: Startup
```

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| Enter | Execute search (when in search entry) |
| Ctrl+F | Focus search entry (if implemented) |
| Escape | Clear search (if implemented) |

## Integration with Other Features

### Export Search Results
After searching:
1. Results are displayed in Search tab
2. Click "💾 Export Results" to export ALL results (including search hits)
3. Filter exported JSON for search matches

### Combine with Filters
1. Use regex filter during trace
2. Use Search to find within filtered results
3. Narrow down to specific artifacts

### Timeline + Search
1. Check Timeline tab for chronological view
2. Use Search to find specific time periods
3. Correlate events

## Limitations

### Current Limitations
1. **No regex in search** - Only literal string matching
2. **No wildcards** - Must match exact substring
3. **No field-specific search** - Searches all fields
4. **No save searches** - Must re-search each time

### Workarounds
1. **Use partial terms** instead of regex
2. **Be specific** with search terms
3. **Use case-sensitive** for precision
4. **Export and use external tools** for advanced filtering

## Future Enhancements

Potential improvements:
- [ ] Regular expression support
- [ ] Wildcard matching (* and ?)
- [ ] Field-specific search (search only in location, only in context, etc.)
- [ ] Save/load search queries
- [ ] Search history
- [ ] Advanced filters (date range, result type, etc.)
- [ ] Color-coded highlighting
- [ ] Export search results separately

## API Reference

### Search Methods

```python
# Perform search
perform_search()
  - Searches all scan results
  - Displays matches in Search tab
  - Updates status bar

# Clear search
clear_search()
  - Clears search input
  - Clears search results
  - Resets status

# Internal helpers
_finding_to_text(finding)
  - Converts finding dict to searchable text
  - Returns: concatenated string

_highlight_term(text, term, case_sensitive)
  - Highlights term with >>> <<< markers
  - Returns: highlighted string
```

## Troubleshooting

### No Results Found
**Problem:** Search returns 0 matches

**Solutions:**
1. Check spelling of search term
2. Try case-insensitive search
3. Use partial term (e.g., "kernel" instead of "kernel32.dll")
4. Verify trace completed successfully
5. Check that results exist in Results tab

### Too Many Results
**Problem:** Search returns too many matches

**Solutions:**
1. Be more specific with search term
2. Use case-sensitive search
3. Use full path instead of filename
4. Combine multiple searches

### Search Slow
**Problem:** Search takes long time

**Solutions:**
1. Reduce number of scan types in trace
2. Use more specific search terms
3. Clear old results before new trace
4. Export and use external tools

## Best Practices

### ✅ Do:
- Clear old results before new traces
- Use specific search terms
- Start with case-insensitive, refine with case-sensitive
- Export important search results
- Document your searches

### ❌ Don't:
- Search with empty string
- Search before running trace
- Expect regex support (not yet implemented)
- Search for very common terms (like "the", "a")
- Forget to check Search tab for results

---

**Search Feature** - Find anything, anytime in your trace results! 🔍
