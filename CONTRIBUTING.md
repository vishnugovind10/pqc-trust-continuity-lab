# Contributing

Keep scenarios synthetic, deterministic and explicit about execution mode. Do not add cryptographic primitives. Missing capability or evidence must not become pass. Include positive and adversarial tests for invariant changes, document tool/version assumptions, and avoid real keys or certificates.

```bash
python -m pip install -e '.[dev]'
pytest -q
```

Describe the invariant changed, evidence captured, environment tested and limitations in each pull request.
