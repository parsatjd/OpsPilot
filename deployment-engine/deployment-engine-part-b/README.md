
# Deployment Engine — Part B: Intelligence

Part B analyzes a verified Part A snapshot.

## Responsibilities

- Scan project files and directories.
- Detect programming languages and frameworks.
- Analyze dependency declarations.
- Identify likely runtimes and entry points.
- Discover possible application services.
- Optionally request metadata-only AI review.
- Generate a JSON intelligence report.

## Safety rules

- Part B reads the Part A snapshot, not the original customer source.
- Part B verifies snapshot integrity before analysis.
- Sensitive files are not read by the scanner.
- No dependencies are installed.
- No shell commands are executed.
- No source files are modified.
- No Dockerfiles are generated.
- AI suggestions are not execution permissions.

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

Use the project ID created by Part A:

```powershell
deployer-intelligence prj_XXXXXXXXXXXXXXXX --workspace ..\deployment-engine-part-a\workspace
```

Disable AI:

```powershell
deployer-intelligence prj_XXXXXXXXXXXXXXXX --workspace ..\deployment-engine-part-a\workspace --no-ai
```

Optional AI configuration:

```powershell
$env:OPENROUTER_API_KEY = "YOUR_API_KEY"
$env:OPENROUTER_MODEL = "openrouter/free"
```

Do not commit API keys to Git.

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

Run:

```powershell
py -m pytest -v
```
