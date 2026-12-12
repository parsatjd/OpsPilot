# Deployment Engine — Part A

Secure project intake and source management. This part receives a project from a
directory or ZIP archive, validates it, creates an independent snapshot, and writes
a project manifest.

## Requirements

- Python 3.12 or 3.13
- Runtime: Python standard library only
- Development tests: `pytest`

## Install

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

python -m pip install -e ".[dev]"
```

## Use

Receive a directory:

```bash
deployer receive ./sample-project --workspace ./workspace
```

Receive a ZIP:

```bash
deployer receive ./sample-project.zip --workspace ./workspace
```

Set intake limits:

```bash
deployer receive ./sample-project.zip --workspace ./workspace \
  --max-files 20000 --max-bytes 1073741824
```

Inspect the created project:

```bash
deployer inspect <project-id> --workspace ./workspace
```

Verify the snapshot against its recorded hashes:

```bash
deployer verify <project-id> --workspace ./workspace
```

The command prints JSON with the project ID and snapshot ID.

## Workspace layout

```text
workspace/
├── incoming/
│   └── <project-id>/
│       └── source/
├── snapshots/
│   └── <snapshot-id>/
│       ├── source/
│       └── hashes.json
└── projects/
    └── <project-id>/
        └── manifest.json
```

## Important behavior

- The original directory supplied by the user is read only by this tool.
- ZIP files are extracted using a safe path policy. Absolute paths, traversal,
  symlinks, special files, and encrypted entries are rejected.
- Symbolic links in directory input are rejected rather than followed.
- Secret-like filenames are reported by path only. Their contents are never read.
- A snapshot is a separate copy. Files are marked read-only as a guardrail, not as
  a security boundary. The build system must still use an isolated workspace.
- This module does not build, deploy, edit application code, or connect to a host.
- A successful receive operation is not a security certification of the source.

## Limits

Default intake limits are 20,000 files and 1 GiB total uncompressed content.
These are configurable. ZIP compression ratio and per-file size are also checked.

## Development

```bash
pytest
```
