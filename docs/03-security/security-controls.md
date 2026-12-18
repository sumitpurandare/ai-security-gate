# Security Controls

**Status:** Proposed implementation requirements

## Input handling
- Use safe YAML loading and strict schema validation.
- Reject unsupported file types and enforce file-size limits.
- Avoid following symlinks outside the selected repository root unless explicitly supported.
- Do not extract archives in the initial MVP.

## Code and artifact inspection
- Parse source code; do not import, execute, or evaluate it.
- Never unpickle untrusted model files.
- Inspect artifact metadata only unless isolated analysis is separately designed.
- Do not run package installation scripts from scanned repositories.

## Dynamic testing
- Require explicit opt-in and an explicit target.
- Use bounded requests, timeouts, and concurrency.
- Prefer mocked tools; deny destructive actions by default.
- Test only systems for which authorization exists.
- Avoid saving raw request/response content by default.

## Secret handling
- Use synthetic secrets in fixtures.
- Redact secret values from terminal, JSON, SARIF, and debug logs.
- Do not include full prompts or responses in findings by default.
- Ensure exceptions do not echo secret-bearing input fragments.

## CI/CD
- Grant only required workflow permissions.
- Upload SARIF only when the workflow has the required GitHub permission.
- Avoid exposing secrets to workflows triggered by untrusted pull requests.
- Pin third-party actions to reviewed immutable commit SHAs for production use.

## Reporting and failure behavior
- Escape terminal control characters and treat paths/messages as untrusted strings.
- Do not embed secrets or sensitive snippets in SARIF.
- Invalid policy must not silently fall back to permissive defaults.
- Scanner failures must be distinguishable from clean results.