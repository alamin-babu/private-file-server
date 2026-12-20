# Contributing

Thanks for your interest! Contributions of all sizes are welcome.

## Ground rules

- **Standard library only.** The whole point of this project is
  `clone -> run`, with no `pip install`. Please don't add runtime dependencies.
- **Security first.** Anything that touches auth, sessions, file paths, or
  uploads needs extra care — see the security notes in `README.md` and
  `SECURITY.md`. If you're unsure about a change, open an issue first.
- Keep Windows scripts (`.bat` / `.ps1`) and the cross-platform core in sync:
  `server.py` must run anywhere Python 3.11+ runs.

## Getting started

```bash
git clone https://github.com/<you>/private-file-server.git
cd private-file-server
python server.py --setup     # create your local config.json
```

## Before opening a PR

1. Run the tests (they start a real server on a scratch port):

   ```bash
   python -m unittest discover -s tests -v
   ```

2. Make sure `python -m py_compile server.py` passes.
3. Don't commit `config.json`, `permanent-url.txt`, anything from `shared/`
   (except `shared/README.txt`), or downloaded binaries in `tools/` —
   they're all in `.gitignore`.
4. Describe *what* changed and *why*, and how you tested it.

## Reporting bugs

Open an issue with: your OS + Python version, what you ran, what you
expected, and what happened. **Never paste your `config.json`, password,
or personal file-server URL into an issue.**

For security vulnerabilities, follow `SECURITY.md` instead of opening a
public issue.
