# Plan: ticket-036 (post-#35 follow-up)

Reconciled with merged `wellmanifest/validation-attestation#35` (`ae10e4221215cf9c87d3ba861915b7ae3874e74d`), preserving `#35`'s `_NON_SECRET_TOKEN_COUNTER_KEY_RE`, `_is_benign_token_counter`, and tests intact:
- `src/attestation_primitives.py`: allow strictly `fencing_token` / `fencingToken` when `type(value) is int and value >= 1`; fail closed on `0`, `-1`, `True`, strings, dicts, `api_token`, `token`.
- `src/return_package_validator.py`: fix the `0 == False` bypass (`child is not None and child != "" and child is not False`), match camelCase `fencingToken` when invalid, and add the `Bearer` pattern to `_SECRET_VALUE_PATTERNS`.
- Add regression tests in `tests/test_attestation.py` and `tests/test_return_package_validator.py`.
