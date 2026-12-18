# Security Policy

## Project status
AISG is at the initial design stage. It is not a production security product and must not be used as the sole control protecting an AI application.

## Reporting a vulnerability
Do not publish exploitable details in a public issue. Use GitHub private vulnerability reporting for this repository if enabled. Otherwise, contact the maintainer privately. Include impact, affected commit/version, safe reproduction steps, and suggested mitigation. Do not test systems or data without authorization.

## Security requirements for AISG
- Parse untrusted YAML safely and validate schemas.
- Never execute scanned source code.
- Never deserialize untrusted pickle-based model files.
- Avoid logging secrets and sensitive prompt content.
- Apply file-size, archive-expansion, request, and execution-time limits.
- Treat external model endpoints and agent tools as trust boundaries.
- Use mocked or sandboxed tools for destructive scenarios.
- Minimize GitHub Actions token permissions.
- Label heuristic findings and coverage limitations clearly.

## Supported versions
No releases are currently supported. This section will be updated when release and vulnerability-response processes are established.