# Changelog

All notable changes to HydraDragon Tracer will be documented in this file.

## [1.0.0] - 2025-11-25

### Added

#### Prefetch Analysis Module
- **Prefetch Tracer** for Windows Prefetch file analysis
- Supports Windows XP/2003, Vista/7, 8.1, and Windows 10 formats
- Extracts executable names, run counts, and execution timestamps
- Builds execution timelines from prefetch artifacts
- Identifies file paths referenced by executables
- Integrated into main GUI with checkbox option
- Comprehensive documentation in `PREFETCH_FEATURE.md`

#### Poetry Integration
- **Poetry support** with `pyproject.toml` for modern dependency management
- **poetry.lock** file for reproducible builds (committed to git)
- Dependencies specified **without version pinning** for flexibility
- Poetry installation scripts (`install_poetry.bat`, `install_poetry.ps1`)
- Comprehensive Poetry documentation in `POETRY_SETUP.md`

#### Logging System
- **Standalone hydra_logger.py** copied and modified from HydraDragonAntivirus
- Self-contained logging with no external project dependencies
- Logs stored in `logs/hydra_tracer.log` within project directory
- Daily log rotation with 7-day retention
- Async logging for performance

#### Core Features
- Advanced CustomTkinter GUI with dark mode
- 9 specialized analysis modules:
  - Registry Tracer
  - Event Log Parser
  - Prefetch Tracer (NEW)
  - PE Analyzer
  - Network Tracer
  - Memory Scanner
  - File Scanner
  - Encoding Analyzer
  - Dependency Analyzer

#### Documentation
- Comprehensive README.md
- PROJECT_SUMMARY.md with technical details
- QUICK_START.md for user-friendly setup
- POETRY_SETUP.md for Poetry-specific documentation
- This CHANGELOG.md

#### Installation Options
- **Poetry-based installation** (recommended)
- **Traditional pip installation** (alternative)
- Automated installation scripts for both methods
- Quick launcher scripts

### Changed
- **Logger import** updated to use standalone `hydra_logger.py`
- Removed dependency on HydraDragonAntivirus project path
- Updated all documentation to include Poetry instructions
- Enhanced .gitignore with Poetry and project-specific entries

### Technical Details

#### Dependencies (pyproject.toml)
All dependencies use flexible version constraints (`*`):
- python = "^3.12"
- customtkinter = "*"
- pefile = "*"
- scapy = "*"
- base32-crockford = "*"
- logly = "*"
- psutil = "*"
- python-dateutil = "*"

#### Development Dependencies
- pytest = "*"
- black = "*"
- flake8 = "*"
- mypy = "*"

#### Project Structure Changes
```
Added:
  - pyproject.toml (Poetry configuration)
  - poetry.lock (Dependency lock file)
  - hydra_logger.py (Standalone logger)
  - install_poetry.bat (Poetry installer - Windows)
  - install_poetry.ps1 (Poetry installer - PowerShell)
  - POETRY_SETUP.md (Poetry documentation)
  - CHANGELOG.md (This file)

Modified:
  - hydra_tracer.py (Updated logger import)
  - .gitignore (Added Poetry and project-specific ignores)
  - README.md (Added Poetry installation instructions)
  - QUICK_START.md (Added Poetry usage instructions)
```

### Why Poetry?

#### Advantages
- ✅ **Reproducible builds** - poetry.lock ensures everyone gets same versions
- ✅ **Automatic dependency resolution** - No version conflicts
- ✅ **Virtual environment management** - Handled automatically
- ✅ **Modern tooling** - Industry standard for Python projects
- ✅ **Development dependencies** - Separated from production deps
- ✅ **No version pinning needed** - Poetry handles compatibility

#### Flexibility
- Both Poetry and pip installations supported
- Users can choose their preferred method
- Full backwards compatibility maintained

### Migration Guide

#### From pip to Poetry
```bash
# Remove old virtual environment (if any)
deactivate
rm -rf venv/

# Install with Poetry
poetry install

# Run application
poetry run python hydra_tracer.py
```

#### Staying with pip
```bash
# Continue using traditional method
pip install -r requirements.txt
python hydra_tracer.py
```

### Breaking Changes
None - fully backwards compatible with pip-based installation.

### Logging Changes

#### Before
- Required HydraDragonAntivirus installation
- Logs stored in: `C:\Users\victim\Documents\GitHub\HydraDragonAntivirus\hydradragon\antivirus_scripts\log\antivirus.log`
- Shared logging with antivirus project

#### After
- Standalone logging module
- Logs stored in: `<project_root>/logs/hydra_tracer.log`
- Independent from other projects
- Fallback to basic logging if logly not available

### Installation Methods Comparison

| Method | Command | Use Case |
|--------|---------|----------|
| Poetry (Auto) | `install_poetry.bat` | Recommended for development |
| Poetry (Manual) | `poetry install` | Advanced users |
| pip (Auto) | `install.bat` | Simple deployment |
| pip (Manual) | `pip install -r requirements.txt` | CI/CD, containers |

### File Modifications

#### hydra_tracer.py
```python
# Before
from hydradragon.antivirus_scripts.hydra_logger import logger

# After
try:
    from hydra_logger import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)
```

#### .gitignore
Added:
- `logs/`
- `*.log`
- `results/`
- `exports/`
- `.venv/`

### Known Issues
None currently identified.

### Future Enhancements
- Automated testing with pytest
- Code formatting with black
- Type checking with mypy
- Continuous integration setup
- Docker containerization
- Pre-commit hooks

### Contributors
- HydraDragon Team

---

## Version History

### [1.0.0] - 2025-11-25
Initial release with Poetry support and standalone logging.

---

## Upgrade Instructions

### For New Installations
Simply use the Poetry installation method for best results.

### For Existing Users
1. Pull latest changes
2. Choose installation method:
   - **Poetry**: Run `install_poetry.bat`
   - **pip**: Run `install.bat` (no changes needed)
3. Update documentation references as needed

---

## Support

For issues or questions:
- Check documentation: `README.md`, `POETRY_SETUP.md`, `QUICK_START.md`
- Review this changelog for recent changes
- Contact HydraDragon Team

---

**Note:** This project follows semantic versioning (SemVer).
