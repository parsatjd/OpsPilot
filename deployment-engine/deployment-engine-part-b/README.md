# Deployment Engine — Part B: Intelligence

Part B performs deterministic, read-only analysis against a Part A snapshot.

## Capabilities

- Scan project files and directories with file-count and size limits.
- Detect languages, frameworks, declared dependencies, runtimes, and likely entry points.
- Detect likely secrets in text files without including secret values in reports.
- Parse Python source with `ast` to identify imports, functions, classes, route handlers, environment-variable names, and main guards.
- Produce cautious architecture hints from static evidence.
- Optionally request an AI review through OpenRouter.
- Verify snapshot integrity before and after analysis.

## Safety and privacy

- Analysis reads the Part A snapshot, not the original upload.
- Sensitive filenames are not opened by the scanner or secret scanner.
- Source code is parsed as text. It is never imported or executed.
- Secret values are never included in the report.
- Python source samples are redacted before they can be sent to an AI provider.
- External source-code sharing is **off by default**.
- AI review sends metadata only unless `OPSPILOT_AI_SHARE_REDACTED_CODE` is explicitly enabled.
- Enabling source sharing sends a limited number of redacted Python samples to OpenRouter. Redaction reduces risk but cannot guarantee removal of every secret or confidential detail. Review your data-sharing requirements before enabling it.
- AI output is untrusted advice. It cannot authorize or execute operations.
- No dependencies are installed, no shell commands are executed, and no Dockerfiles are generated.

## Installation

Use the same Python environment for Part A and Part B.

From the Part B directory, install Part A first:

```powershell
py -m pip install -e ..\deployment-engine-part-a
```

Then install Part B:

```powershell
py -m pip install -e ".[dev]"
```

## Analyze a project

```powershell
deployer-intelligence prj_XXXXXXXXXXXXXXXX --workspace ..\deployment-engine-part-a\workspace
```

Disable AI:

```powershell
deployer-intelligence prj_XXXXXXXXXXXXXXXX --workspace ..\deployment-engine-part-a\workspace --no-ai
```

## Optional OpenRouter review

```powershell
$env:OPENROUTER_API_KEY = "YOUR_API_KEY"
$env:OPENROUTER_MODEL = "openrouter/free"
```

By default, only project metadata and static-analysis results are sent to OpenRouter.

To also send a small number of redacted Python source samples:

```powershell
$env:OPSPILOT_AI_SHARE_REDACTED_CODE = "true"
```

This is an explicit third-party data-sharing choice. Redaction is best-effort, not a guarantee. Keep this setting disabled if customer policy does not permit source-code sharing.

Do not commit API keys or customer source code to Git.

## Current limitations

- Deep source analysis currently supports Python only.
- Other languages are detected by file extension and existing manifest markers, but are not parsed at AST level.
- Secret detection uses known patterns and can produce false positives or miss unknown secret formats.
- Architecture hints are evidence-based heuristics. They do not prove independent deployability or determine the final container count.
- Database client usage does not prove that a database server is included in the project.

## Output

Reports are written to:

```text
workspace/
└── intelligence/
    └── PROJECT_ID/
        └── SNAPSHOT_ID.json
```

The report is an input for Part C. It does not authorize or execute build operations.

## Tests

```powershell
py -m pytest -v
```
