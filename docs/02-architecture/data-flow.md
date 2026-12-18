# Data Flow

**Status:** Proposed

## Static scan

~~~mermaid
flowchart TD
    A[CLI invocation] --> B[Validate arguments]
    B --> C[Load policy safely]
    C --> D[Discover supported files]
    D --> E[Run selected scanners]
    E --> F[Normalize findings]
    F --> G[Redact sensitive evidence]
    G --> H[Evaluate policy]
    H --> I[Generate terminal / JSON / SARIF]
    I --> J[Return exit code]
~~~

## Dynamic test

~~~mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Runner
    participant Target as Explicit Test Target
    User->>CLI: Opt in and specify target
    CLI->>Runner: Load bounded test cases
    Runner->>Target: Send test request
    Target-->>Runner: Return response
    Runner->>Runner: Evaluate case-specific assertion
    Runner-->>CLI: Test result metadata
    CLI-->>User: Summary and exit status
~~~

## Data handling
- Repository files remain local during static analysis.
- Dynamic requests go only to the explicitly selected target.
- Raw prompts and responses are not persisted by default.
- Secret matches are redacted before console and report output.
- Report paths are user-controlled; do not overwrite source inputs.
- Inputs are subject to file-size, request-size, and execution-time limits.