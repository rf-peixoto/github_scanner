# GitHub Domain Triage Web

A minimal Flask web interface for the GitHub domain triage scanner.

## Features

- Single-domain or multi-domain scans via uploaded `.txt`
- Terminal-like dark interface with colored live logs
- Background job execution with per-run folders
- CSV and summary downloads per domain
- Optional recent-history scan for deleted or modified references in commit diffs

## Requirements

- Python 3.10+
- A GitHub token in the environment:

```bash
export GITHUB_TOKEN="ghp_xxx"
```

## Run

```bash
./start.sh
```

Then open:

```text
http://127.0.0.1:5000
```

## Notes

- This is a local single-user app.
- Jobs are kept in `runs/<job_id>/`.
- The history scan is bounded and opportunistic; it does not exhaustively search all deleted content in all repository history.
