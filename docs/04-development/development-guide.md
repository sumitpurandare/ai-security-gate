# Development Guide

**Status:** Proposed

## Prerequisites
- Python 3.12 or later.
- Git.
- A virtual environment tool (Python venv is sufficient).
- Optional: Docker for future isolated integration tests.

Supported operating systems will be confirmed through CI.

## Initial setup

~~~bash
git clone https://github.com/sumitpurandare/ai-security-gate.git
cd ai-security-gate
python -m venv .venv
~~~

Activate the environment:

**Windows PowerShell**
~~~powershell
.\.venv\Scripts\Activate.ps1
~~~

**Linux/macOS**
~~~bash
source .venv/bin/activate
~~~

After project metadata is added:

~~~bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
~~~

## Development loop
1. Define an issue and acceptance criteria.
2. Create a focused branch.
3. Implement code and tests.
4. Run relevant unit tests.
5. Run the full test suite and lint/format checks.
6. Update documentation and ADRs.
7. Open a pull request.

## Documentation status convention
- **Proposed:** designed, not implemented.
- **In progress:** implementation underway.
- **Implemented:** code and tests are merged.
- **Verified:** behavior validated in the stated environment.

Do not label a capability implemented based only on a design document.