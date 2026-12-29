# Plan: ticket-036

Resolve `GAP-VA-29-FENCING-TOKEN-INT-FALSE-POSITIVE` without weakening secret detection:
- Add `_is_monotonic_fencing_token(key, value)` allowing strictly exact keys `fencing_token` and `fencingToken` when `type(value) is int and value >= 1` in both `src/return_package_validator.py` and `src/attestation_primitives.py`.
- Fix the `0 == False` check in `src/return_package_validator.py` (`child is not None and child != "" and child is not False`), tighten camelCase `fencingToken` key handling, and add the `Bearer` value pattern to match `src/attestation_io.py`.
- Add positive and fail-closed negative regression tests in `tests/test_return_package_validator.py` and `tests/test_attestation.py`.
