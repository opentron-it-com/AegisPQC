# JVMAI Desktop App: Current Scope and Limitations

## What the app does today

- Provides a React/Tauri desktop shell for local security and post-quantum readiness review.
- Scans selected source directories locally for heuristic text markers associated with RSA, ECDSA/ECDH, DSA, SHA-1, ML-KEM/Kyber, and ML-DSA/Dilithium.
- Displays matched marker locations and general migration recommendations. Recommendations are informational; the app does not automatically modify source code.
- Persists audit entries, policy data, and patch proposals in a local JSON state file. Audit entries are hash-chained and can be checked for chain consistency.
- Shows readiness fields, but leaves the score explicitly unmeasured when supporting evidence is absent.
- Builds Windows MSI and NSIS installer artifacts. A PowerShell packaging script checks for an installed signing certificate before signing and verifying installers.

## Limitations

- The scanner is a heuristic source-text scan, not a compiler-aware AST or dependency-resolved cryptographic inventory. It can miss usages and produce false positives.
- Binary analysis, package/SBOM ingestion, certificate-chain inspection, protocol handshakes, downgrade resistance tests, and network or PCAP analysis are not implemented.
- The migration plan contains general recommendations only. It does not select provider-specific algorithms, generate or apply patches, run compatibility tests, or prove interoperability.
- Readiness coverage, migration completeness, and downgrade resistance are not measured. Zero values indicate missing evidence, not successful verification.
- The current UI does not collect all required evidence for complete readiness assessment, and the local JSON state is not a tamper-proof or encrypted audit vault.
- Installer builds are unsigned unless a valid code-signing certificate is installed and configured. Signing and deployment validation have not been completed here.

## JVMAI integration required to complete features

Integration with the JVMAI core still needs to be performed to complete the advertised features. Connect the desktop UI to JVMAI's production scanning and analysis pipeline, canonical cryptographic inventory/CBOM, policy and identity sources, key-management integrations, certificate and transport probes, compatibility and downgrade tests, and approved ML-KEM/ML-DSA providers. Replace the placeholder scoring inputs with verified evidence from these components, persist results under JVMAI's supported storage and audit model, and test end-to-end behavior against representative applications and infrastructure.

Until that integration and validation are complete, treat the current inventory and recommendations as preliminary developer tooling, not as a security assessment or migration sign-off.
