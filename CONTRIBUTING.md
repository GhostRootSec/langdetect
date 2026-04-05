# Contributing

Thanks for your interest in contributing.

## Development Setup

1. Create and activate a virtual environment.
2. Install in editable mode:

```bash
pip install -e .
```

## Suggested Workflow

1. Create a feature branch from `main`.
2. Make focused changes.
3. Run checks locally.
4. Open a pull request with a clear description.

## Local Checks

```bash
python -m py_compile langdetect.py
langdetect langdetect.py --verbose
```

## Pull Request Guidelines

- Keep PRs small and focused.
- Include tests or reproducible samples when changing detection rules.
- Update README.md when behavior or CLI changes.
- Update CHANGELOG.md under the `Unreleased` section.

## Detection Rule Guidelines

- Prefer language-unique patterns over generic syntax.
- Keep pattern weights conservative to avoid false positives.
- Validate against at least one positive sample and one negative sample.

## Code Style

- Python 3.10+
- Keep comments concise and only where useful.
- Preserve backwards-compatible CLI behavior unless explicitly changing a major version.
