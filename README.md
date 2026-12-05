# go-risc0-verifier

[![test](https://github.com/datachainlab/go-risc0-verifier/actions/workflows/test.yml/badge.svg)](https://github.com/datachainlab/go-risc0-verifier/actions/workflows/test.yml)

A verifier for [RISC Zero](https://github.com/risc0/risc0) SNARK proofs written in Go.

Currently, the verifier supports RISC Zero versions v1.0 through v3.1.

## Security

RISC Zero's Groth16 verifiers before v3.1 accept forged proofs of arbitrary claims
([GHSA-g6qg-9j8p-7j87](https://github.com/risc0/risc0/security/advisories/GHSA-g6qg-9j8p-7j87)).
This verifier still supports v1.0 through v3.0, and `VerifyRISC0SealBySelector` verifies a seal
with the parameters of the version that its selector names. To accept only proofs of v3.1, check
that the selector is `0xe71e6620` before verifying, or call `VerifyRISC0Seal` with the parameters
from `risc0.FindVerifierParameters("3.1")`.

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](./LICENSE) file for details.
