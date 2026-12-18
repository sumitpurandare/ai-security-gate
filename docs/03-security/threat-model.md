# Threat Model

**Status:** Proposed | **Method:** STRIDE-informed

## Scope
This model covers both (1) the AI application being assessed and (2) AISG as a security-sensitive developer tool. Revisit it as components are implemented.

## Assets
- Application credentials and tokens.
- Customer and internal data.
- System prompts and agent instructions.
- Agent tool definitions and permissions.
- Model and dependency metadata/artifacts.
- Repository source and configuration.
- CI/CD credentials and workflow permissions.
- AISG policies, findings, and reports.

## Trust boundaries
1. User-controlled repository files entering AISG.
2. AISG interacting with the local operating system.
3. Dynamic runner sending requests to a local or external target.
4. AI agent interacting with tools, databases, retrieval sources, and APIs.
5. GitHub Actions runner interacting with repository permissions and artifacts.

## Threat scenarios

| ID | Scenario | STRIDE | Potential impact |
|---|---|---|---|
| T-001 | User prompt overrides agent instructions | Tampering / EoP | Unauthorized behavior |
| T-002 | Retrieved document contains hostile instructions | Tampering / EoP | Indirect prompt injection |
| T-003 | Agent tool has excessive permissions | EoP | Unauthorized tool actions |
| T-004 | Model output reaches shell/SQL/eval unsafely | Tampering / EoP | Injection or execution |
| T-005 | Credentials appear in prompts, logs, or responses | Information disclosure | Credential/data exposure |
| T-006 | Dependency or model reference is substituted | Tampering | Supply-chain compromise |
| T-007 | Malicious repository input exploits a parser | Tampering / DoS | AISG compromise |
| T-008 | Oversized/deep files exhaust resources | DoS | CI runner exhaustion |
| T-009 | Test triggers destructive external action | EoP / DoS | Data loss or outage |
| T-010 | CI workflow token has excessive permissions | EoP | Repository compromise |
| T-011 | Malicious strings alter report/terminal rendering | Tampering | Misleading output |
| T-012 | Scanner error is treated as a clean scan | Repudiation / Tampering | False assurance |

## STRIDE categories
- Spoofing: impersonated model/tool endpoint or dependency origin.
- Tampering: prompt, retrieval document, model, config, or report modification.
- Repudiation: missing evidence about checks and policy used.
- Information disclosure: secrets in output, logs, or test traces.
- Denial of service: oversized input, expensive parsing, unbounded tests.
- Elevation of privilege: overpowered tools, unsafe execution, excessive CI permissions.

## Mitigations

| Threats | Mitigation |
|---|---|
| T-001, T-002 | Adversarial tests; treat external content as untrusted; enforce application-side boundaries |
| T-003 | Permission inventory, policy checks, least privilege, approval requirements |
| T-004 | AST-based checks; parameterized APIs and safe execution patterns |
| T-005 | Secret detection, redaction, minimal logging |
| T-006 | Pinning/provenance checks; never execute artifacts |
| T-007 | Safe parsers, strict schemas, no dynamic evaluation |
| T-008 | File-size, nesting, archive, and time limits |
| T-009 | Mock tools, opt-in target, sandboxing, deny destructive actions |
| T-010 | Minimal workflow permissions; isolate untrusted PR code |
| T-011 | Escape untrusted output; avoid terminal control sequences |
| T-012 | Distinguish scan errors from zero findings; fail closed on invalid policy |

## Residual risk
Static analysis cannot understand every framework, dynamic execution path, or model behavior. Test suites cover selected cases and can be affected by model nondeterminism. AISG complements secure application design, least privilege, runtime controls, and human review; it does not replace them.

## Review triggers
Revisit when AISG adds a parser, executes external processes, downloads artifacts, introduces hosted services, stores test traces, or expands dynamic tool testing.