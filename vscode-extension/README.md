# AI Security Gate for VS Code

AI Security Gate (AISG) brings the existing local-first Python scanner into VS Code. Findings appear as editor diagnostics and in the Problems panel.

## Requirements

- VS Code 1.85 or newer.
- Python 3.10 or newer.
- AISG installed in an environment accessible to the VS Code extension host.

Install AISG from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1`.

## Use

1. Open an AI-agent project folder in VS Code.
2. Ensure the AISG environment is active or configure the executable path.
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

If VS Code cannot find the CLI inside a virtual environment, set `aisg.executable` to its full path, e.g. `.venv/bin/aisg` on macOS/Linux or `.venv\\Scripts\\aisg.exe` on Windows.

## Privacy and safety

- Scanning runs locally through the AISG CLI.
- The extension does not upload source code or findings.
- The extension does not import or execute scanned project code.
- The extension does not automatically modify source files.
- Feedback opens the project's GitHub issue chooser; no code or scan results are submitted automatically.

## Author and support

Developed by **Sumit Purandare**.

For any questions, suggestions, or support, contact [it.sumit@outlook.com](mailto:it.sumit@outlook.com).

## Build and package

From this directory:

```bash
npm install
npm run compile
npx @vscode/vsce package
```

This produces an installable `.vsix` file. To install locally, use **Extensions: Install from VSIX...** in VS Code.

Marketplace publication requires a registered publisher matching the `publisher` field in `package.json`. The initial publisher ID is `aisecuritygate`; confirm it is available and registered before publishing.

## Current limitations

The extension visualises current AISG CLI findings; it does not add new security detection rules. Detection coverage and false positives are inherited from the scanner. A clean scan is not proof that an application is secure.
