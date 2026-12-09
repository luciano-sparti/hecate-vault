# Security Policy

## Supported Versions

Security fixes and supply-chain updates are applied to the latest minor release of **Hecate Vault**:

| Version | Supported |
| :--- | :--- |
| `0.3.x` | :white_check_mark: |
| `< 0.3.0` | :x: |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, report them confidentially through one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security → Advisories → Report a vulnerability** button in this repository.
2. **Email:** Send details to **luciano.sparti@proton.me** with the subject `[SECURITY] Hecate Vault: <brief summary>`.

Please include:
- Affected crate(s) (`hecate-crypto`, `hecate-protocol`, `hecate-core`, `hecate-agent`) and version.
- Steps to reproduce or a minimal Proof of Concept (PoC).
- Expected impact and any suggested mitigation.

## Response Timeline

- **Acknowledgment:** Within 48 hours.
- **Triage & Severity Assessment:** Within 5 business days.
- **Fix & Coordinated Disclosure:** A patched release and advisory will be published as soon as a verified fix is ready, with credit given to the reporter unless anonymity is requested.

## Scope & Threat Model

See the [Threat Model & Security Boundary](README.md#-threat-model--security-boundary) section in `README.md` for what is considered in-scope vs. out-of-scope for a Software HSM running on general-purpose hardware.
