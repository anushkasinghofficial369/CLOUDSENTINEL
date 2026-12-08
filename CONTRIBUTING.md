# Contributing

1. Use synthetic fixtures only; never commit cloud credentials or customer event data.
2. Run `python -m unittest -v` and `python -m py_compile app.py identity_analysis.py`.
3. Add positive, negative, malformed-input, and boundary tests for detection changes.
4. Document analytical assumptions and unsupported IAM policy constructs.
5. Keep finding evidence explainable and avoid claims of compromise from activity observations.
6. Submit a focused change with its scope, tests run, known limitations, and security impact.

The current repository is intentionally local-only. Contributions must not imply the service is safe for multi-user or public deployment without implementing those controls.
