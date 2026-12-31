# FCT-ForgeProof for Python

Distribution package from Flying Cloud Technology. Apache-2.0 licensed. Registry availability is separate from the public source and release artifacts.

From the repository root (Python 3.9+):

```sh
python -m pip install ./python
fct-forgeproof lookup 1017
```

Accepts a receipt ID or full 64-character hex entry hash. Lookup uses HTTPS without credentials, proxies or redirects. Mismatched results and responses over 1 MiB are rejected.

A match is retrieval only: no signature, ledger status or claim is verified.

Offline tests: `cd python && python -m unittest`
