# Verification: ticket-036

- `ruff check src/return_package_validator.py src/attestation_primitives.py tests/test_return_package_validator.py tests/test_attestation.py`: `All checks passed!`.
- `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_*.py' -q`: `Ran 90 tests in 1.377s OK` (zero skips).
- `PYTHONDONTWRITEBYTECODE=1 python3 -B src/attestation_check.py self-test`: `ATTEST-PASS: valid fixtures and declared negative findings passed`.
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`: `GOV-PASS: passed (0 errors, 0 warnings)`.
- Positive checks pass (`fencing_token: 1`, `fencingToken: 42`); all negative checks fail closed (`0`, `-1`, `True`, `"1"`, `"abc"`, `{"nested": 1}`, `"Bearer ..."`, `api_token: 1`, `token: 1`).
- Note: pre-existing `ruff E501` warnings remain untouched in `src/check_runs.py` and `tests/test_check_runs.py`.
