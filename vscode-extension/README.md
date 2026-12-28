# AI Security Gate for VS Code

AI Security Gate (AISG) brings the local-first Python scanner into VS Code. Findings appear as editor diagnostics and in the Problems panel.

[Install from the Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=sumitailabs.ai-security-gate-sumitailabs)

## Requirements

- VS Code 1.85 or newer.
- Python 3.10 or newer.
- AISG installed in an environment accessible to the VS Code extension host.

## Install the AISG CLI

Clone the repository and run the following commands from the repository root — the directory containing `pyproject.toml`:

```bash
git clone https://github.com/sumitpurandare/ai-security-gate.git
cd ai-security-gate
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
aisg --help
```

Use your available Python 3.10+ executable in place of `python3.12` if needed.

On Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
aisg --help
```

If pip reports that `setup.py`, `setup.cfg`, or `pyproject.toml` cannot be found, check that your terminal is in the repository root with `pwd` (macOS/Linux) or `Get-Location` (PowerShell). Do not run the editable install from your home directory.

## Use

1. Open an AI-agent project folder in VS Code.
2. Ensure the AISG environment is available to the VS Code extension host, or configure the executable path below.
3. Run **AISG: Scan Workspace** from the Command Palette.
4. Review findings in the editor and Problems panel.

Commands:
- **AISG: Scan Workspace**
- **AISG: Scan Active File**
- **AISG: Clear Findings**
- **AISG: Share Feedback**

By default, supported files are scanned when saved. Disable this with `aisg.scanOnSave`. Optional scanning on open is controlled by `aisg.scanOnOpen`.

## Settings

- `aisg.executable`: AISG CLI command or absolute executable path. Defaults to `aisg`.
- `aisg.policyPath`: Optional policy YAML path, relative to each workspace folder or absolute.
- `aisg.scanOnSave`: Scan supported files on save (default true).
- `aisg.scanOnOpen`: Scan supported files on open (default false).
- `aisg.scanTimeoutSeconds`: Per-scan timeout, 5–300 seconds (default 60).

If VS Code cannot find the CLI inside a virtual environment, set `aisg.executable` to its full path. For example, on macOS/Linux:

```text
/absolute/path/to/ai-security-gate/.venv/bin/aisg
```

On Windows:

```text
C:\\absolute\\path\\to\\ai-security-gate\\.venv\\Scripts\\aisg.exe
```

To verify the executable in the active terminal, run `which aisg` on macOS/Linux or `Get-Command aisg` in PowerShell. If the CLI is not found, activate the environment where you installed AISG, or configure the absolute path in the setting.

## Privacy and safety

- Scanning runs locally through the AISG CLI.
- The extension does not upload source code or findings.
- The extension does not import or execute scanned project code.
- The extension does not automatically modify source files.
- Feedback opens the project's GitHub issue chooser; no code or scan results are submitted automatically.

## Author and support

Developed by **Sumit Purandare**.

For questions, suggestions, or support, contact [it.sumit@outlook.com](mailto:it.sumit@outlook.com).

## Build and package

From this directory:

```bash
npm install
npm run compile
npx @vscode/vsce package
```

This produces an installable `.vsix` file. To install locally, use **Extensions: Install from VSIX...** in VS Code.

## Current limitations

The extension visualises current AISG CLI findings; it does not add new security detection rules. Detection coverage and false positives are inherited from the scanner. A clean scan is not proof that an application is secure.
