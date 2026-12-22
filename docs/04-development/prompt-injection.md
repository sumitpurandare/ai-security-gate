# Prompt-injection pattern checks (early heuristic)

AISG includes an initial static check for explicit instruction-override language in files that appear to define prompts or agent instructions. It looks for patterns such as requests to ignore prior instructions or disclose hidden system prompts.

Rule: \`AISG-PROMPT-INJECTION-001\` (default action: \`warn\`).

## Scope and limitations

- The check is a text heuristic. It does not execute prompts, call a model, or test whether an injection succeeds.
- It only evaluates files containing recognizable prompt/instruction context and reports matching lines.
- Benign examples, security tests, and defensive prompt guidance can still be flagged.
- It will miss paraphrases, encoded instructions, indirect prompt injection in retrieved content, and context-dependent attacks.
- A finding is a review signal, not proof of exploitability. A clean scan is not proof that prompts are safe.

Review matches in context. Treat user input and retrieved content as untrusted data, keep trusted instructions separate, and avoid giving models unnecessary tools or secrets.
