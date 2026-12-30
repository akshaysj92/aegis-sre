# Contributing to AegisSRE

Thank you for contributing! Before opening a pull request, please ensure:

1. Code passes linting and formatting: `make lint`
2. Static typing passes: `make typecheck`
3. Unit and lifecycle tests pass: `make test`
4. The AI evaluation regression gate passes: `make eval`
5. Any new failure signature includes:
   - A curated runbook under `runbooks/`
   - A scenario entry in `src/aegis/scenarios.py`
   - Expected policy assertions in `src/aegis/evals/runner.py`
   - Corresponding ADR if changing safety or architecture boundaries
