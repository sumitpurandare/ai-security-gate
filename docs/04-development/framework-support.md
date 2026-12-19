# Framework-aware checks

AISG's Phase 2 adds a narrow static-analysis profile for Python agent tools. The scanner parses source with Python's built-in AST module; it never imports framework packages or executes repository code.

## Supported framework markers

| Framework | Recognized tool import | Decorator |
|---|---|---|
| LangChain | `langchain.tools` or `langchain_core.tools` | `tool` |
| CrewAI | `crewai.tools` | `tool` |
| OpenAI Agents SDK | `agents` | `function_tool` |

The scanner only treats a function as a framework tool when the decorator is imported from one of these recognized modules. Aliased imports are supported.

## Rule

### AISG-FRAMEWORK-TOOL-DANGEROUS-EXEC

Reports a recognized framework tool function when its body contains a direct call to selected execution primitives:

- `subprocess.run`, `Popen`, `call`, `check_call`, or `check_output`
- `os.system`
- built-in `eval` or `exec`
- selected directly imported subprocess functions

The finding points to the call line and names the framework and tool function. Default policy behavior is `warn`, like other rules not explicitly configured.

## Security boundaries and limitations

- This is syntax-based evidence, not proof of a vulnerability. A process call may be safe when arguments are fixed, validated, and isolated.
- The rule does not perform taint analysis and cannot establish whether model-controlled input reaches the execution primitive.
- Indirect calls, wrapper functions, dynamic imports, reflection, framework registration APIs, class-based tools, and decorators not listed above may be missed.
- Only Python source is analyzed by this rule. Framework configuration schemas and runtime agent behavior are not validated.
- AST parsing does not execute imports, decorators, or function bodies.
- A clean result is not evidence that an agent is secure.

Treat findings as review signals until broader framework-specific coverage and adversarial tests are available.
