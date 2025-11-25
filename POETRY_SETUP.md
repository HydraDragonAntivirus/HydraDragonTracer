# Poetry Setup Guide for HydraDragon Tracer

## What is Poetry?

Poetry is a modern dependency management and packaging tool for Python that provides:
- **Reproducible builds** with `poetry.lock`
- **Virtual environment management** automatically
- **Dependency resolution** without version conflicts
- **Clean project structure** with `pyproject.toml`

## Installation Options

### Option 1: Poetry (Recommended)
Poetry provides better dependency management and reproducible builds.

### Option 2: Traditional pip
Use `requirements.txt` for simpler, traditional installation.

---

## Quick Start with Poetry

### 1. Install Poetry

**Windows (PowerShell):**
```powershell
(Invoke-WebRequest -Uri https://install.python-poetry.org -UseBasicParsing).Content | python -
```

**Windows (Command Prompt):**
```batch
curl -sSL https://install.python-poetry.org | python -
```

**Add Poetry to PATH** (if needed):
```
%APPDATA%\Python\Scripts
```

### 2. Install Dependencies

**Automated Installation:**
```batch
install_poetry.bat
```
or
```powershell
.\install_poetry.ps1
```

**Manual Installation:**
```bash
# Configure Poetry to create venv in project
poetry config virtualenvs.in-project true

# Install all dependencies
poetry install
```

### 3. Run the Application

**Option A: Using Poetry run**
```bash
poetry run python hydra_tracer.py
```

**Option B: Activate virtual environment**
```bash
# Activate the environment
poetry shell

# Run the application
python hydra_tracer.py
```

---

## Understanding pyproject.toml

The `pyproject.toml` file defines all project dependencies **without specific versions**:

```toml
[tool.poetry.dependencies]
python = "^3.12"
customtkinter = "*"
pefile = "*"
scapy = "*"
base32-crockford = "*"
logly = "*"
psutil = "*"
python-dateutil = "*"
```

**Why no specific versions?**
- ✅ Always gets latest compatible versions
- ✅ Automatically resolves dependencies
- ✅ Reduces maintenance burden
- ✅ `poetry.lock` ensures reproducibility

---

## Understanding poetry.lock

The `poetry.lock` file contains **exact versions** of all dependencies:
- Generated automatically by Poetry
- **Committed to git** for reproducibility
- Ensures everyone gets the same versions
- Updated with `poetry update`

### When to Update poetry.lock

**Update all dependencies:**
```bash
poetry update
```

**Update specific package:**
```bash
poetry update customtkinter
```

**Add new dependency:**
```bash
poetry add new-package
```

---

## Common Poetry Commands

### Installation & Setup
```bash
# Install dependencies from poetry.lock
poetry install

# Install without dev dependencies
poetry install --no-dev

# Show installed packages
poetry show

# Show dependency tree
poetry show --tree
```

### Running Code
```bash
# Run Python script
poetry run python hydra_tracer.py

# Activate virtual environment
poetry shell

# Run any command in venv
poetry run <command>
```

### Dependency Management
```bash
# Add a new dependency
poetry add package-name

# Add dev dependency
poetry add --group dev pytest

# Remove a dependency
poetry remove package-name

# Update all dependencies
poetry update

# Update specific package
poetry update package-name
```

### Virtual Environment
```bash
# Show venv info
poetry env info

# List all venvs
poetry env list

# Remove current venv
poetry env remove python

# Create venv in project
poetry config virtualenvs.in-project true
```

---

## Comparison: Poetry vs pip

### Poetry Advantages
✅ **Automatic dependency resolution**
✅ **Reproducible builds** with poetry.lock
✅ **Virtual environment management**
✅ **Modern tooling** with pyproject.toml
✅ **Easy package publishing**
✅ **Development dependencies** separated

### pip Advantages
✅ **Simpler for beginners**
✅ **More widespread adoption**
✅ **Direct installation**
✅ **No additional tools needed**

---

## Troubleshooting

### Poetry not found after installation
**Solution:** Add Poetry to PATH
```
%APPDATA%\Python\Scripts
```

### Virtual environment in wrong location
**Solution:** Configure in-project venv
```bash
poetry config virtualenvs.in-project true
poetry install
```

### Dependency conflict errors
**Solution:** Update poetry.lock
```bash
poetry lock --no-update
poetry install
```

### "This command requires poetry"
**Solution:** Use traditional installation
```bash
pip install -r requirements.txt
```

### Slow dependency resolution
**Solution:** Use cached dependencies
```bash
poetry install --no-root
```

---

## Migration from requirements.txt

Both installation methods are supported:

**Poetry (Recommended):**
```bash
poetry install
```

**Traditional pip:**
```bash
pip install -r requirements.txt
```

The project maintains both:
- `pyproject.toml` + `poetry.lock` for Poetry users
- `requirements.txt` for pip users

---

## Development Workflow

### 1. Clone Repository
```bash
git clone https://github.com/yourusername/HydraDragonTracer.git
cd HydraDragonTracer
```

### 2. Install Dependencies
```bash
poetry install
```

### 3. Activate Environment
```bash
poetry shell
```

### 4. Make Changes
Edit code as needed...

### 5. Run Application
```bash
python hydra_tracer.py
```

### 6. Run Tests (if available)
```bash
poetry run pytest
```

### 7. Update Dependencies (if needed)
```bash
poetry update
```

---

## CI/CD Integration

### GitHub Actions Example
```yaml
- name: Install Poetry
  run: |
    curl -sSL https://install.python-poetry.org | python -

- name: Install dependencies
  run: |
    poetry install

- name: Run application
  run: |
    poetry run python hydra_tracer.py
```

---

## Best Practices

### ✅ Do:
- Commit `poetry.lock` to version control
- Use `poetry install` for consistent environments
- Update dependencies regularly with `poetry update`
- Use `poetry shell` for interactive work
- Use `poetry run` for scripts/automation

### ❌ Don't:
- Don't manually edit `poetry.lock`
- Don't mix pip and poetry in same environment
- Don't ignore `poetry.lock` in git
- Don't use `pip install` inside poetry environment

---

## Additional Resources

- **Poetry Documentation:** https://python-poetry.org/docs/
- **pyproject.toml Spec:** https://peps.python.org/pep-0621/
- **Poetry Commands:** https://python-poetry.org/docs/cli/

---

## Summary

**For most users:**
```bash
# Install Poetry
curl -sSL https://install.python-poetry.org | python -

# Install dependencies
poetry install

# Run application
poetry run python hydra_tracer.py
```

**For traditional setup:**
```bash
# Install with pip
pip install -r requirements.txt

# Run application
python hydra_tracer.py
```

Both methods are fully supported! 🎉
