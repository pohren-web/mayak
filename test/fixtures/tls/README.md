# Test-only TLS certificates

`router-a` and `router-b`: two self-signed certificates (ECDSA P-256, valid
2026–2125) with their private keys. `test/api/rest-pinning.test.js`: two
different routers answering at the same address; `internal/certs` and
`test/api/https.test.js`: an "own" certificate for the HTTPS listener. They
protect nothing and must never be used outside tests.
