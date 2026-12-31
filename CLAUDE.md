# Notes for Claude sessions working in this repository

- This repository is public. Never put people's names, logins, server addresses, customer details or passwords in it.
- `pip install -e '.[dev]'`, then `ruff check .` and `pytest -q`. The tests need no Wazuh server.
- Only `tests/windows/install-test.ps1`, in the "windows" workflow, tests the PowerShell scripts. They must work in Windows
  PowerShell 5.1 and stay ASCII. Never isolate the GitHub machine.
- The folder layout under `deploy/` is part of the kit the page hands out (`onboarding.py`, `start.ps1`, `install.ps1`).
- Only a signed-in person may create a code. Never store or log a code, a key or the enrollment password.
