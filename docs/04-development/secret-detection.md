# Secret detection (early heuristic)

AISG includes an initial read-only secret-detection heuristic for supported repository files. It checks credential-like assignments (API keys, access tokens, client secrets and passwords), selected provider token formats, and private-key PEM headers.

## Safety and limitations

- Scanned project code is never imported or executed.
- Finding messages do not include matched credential values.
- Source code and findings are not sent to a remote service.
- Rule `AISG-SECRET-001` defaults to `warn` and supports `ignore`, `warn` and `block`.
- Pattern checks can miss credentials and flag benign values; placeholder filtering is intentionally limited.
- This is not a comprehensive secret scanner. Use dedicated secret-scanning and secret-management tools too. Rotate credentials that may have been exposed; deleting a line does not remove it from Git history.

Run `aisg scan . --policy policies/default.yaml` to include the rule.
