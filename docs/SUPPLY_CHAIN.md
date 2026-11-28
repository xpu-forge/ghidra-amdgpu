# Supply Chain Provenance Documentation

## Document Information

| Field              | Value                                              |
| ------------------ | -------------------------------------------------- |
| System Name        | ghidra-amdgpu (AMD GPU Processor Module)           |
| Author             | Christopher Wright                                 |
| Classification     | UNCLASSIFIED                                       |

---

## 1. Build Process Overview

The ghidra-amdgpu extension is built from source using a single-step build
process with no external runtime dependencies.

```
Source Code (.java, .sinc, .slaspec)
        |
        v
  Gradle buildExtension
  (uses Ghidra SDK compile-only)
        |
        v
  Ghidra Extension ZIP
  (installable artifact)
```

### Build Command

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
```

### Build Inputs

To reproduce a build, use the same inputs:

- Same source commit
- Same Ghidra SDK version
- Same Java compiler version

---

## 2. Dependency Analysis

### Runtime Dependencies: ZERO

The ghidra-amdgpu extension has **no runtime dependencies** beyond the Ghidra
platform itself.

| Component       | Role                  | Source                      |
| --------------- | --------------------- | --------------------------- |
| Ghidra API      | Host platform         | Already installed on system |
| Java Runtime    | Execution environment | Already installed on system |

### Build-Time Dependencies

| Dependency     | Version        | Source                          | Purpose                    |
| -------------- | -------------- | ------------------------------- | -------------------------- |
| Java (JDK)     | 25 (Temurin)   | Eclipse Adoptium                | Java compiler              |
| Gradle         | 8.x            | gradle.org                      | Build automation           |
| Ghidra SDK     | 12.2 (CI build job and release); 12.1.3 (CI decode test) | github.com/NationalSecurityAgency/ghidra | Compile-time API classes   |

### Development/Test Dependencies (Optional)

| Dependency       | Purpose                                    |
| ---------------- | ------------------------------------------ |
| ROCm / HIP SDK   | Compiling test kernels (Docker-based)      |
| Python 3         | Utility scripts                            |
| llvm-objdump     | Generating ground-truth disassembly        |

---

## 3. Source Code Provenance

| Property          | Value                                          |
| ----------------- | ---------------------------------------------- |
| Repository        | https://github.com/xpu-forge/ghidra-amdgpu   |
| Git submodules    | None                                           |
| Vendored code     | None in the extension. `test/` holds third-party test data (rocBLAS code objects and Tensile metadata); see `test/THIRD_PARTY_LICENSES.md` |
| Generated code    | Sleigh compiler output (generated at build time) |
| External patches  | None                                           |

---

## 4. Package Manager Usage: NONE

| Package Manager | Used? | Notes                                         |
| --------------- | ----- | --------------------------------------------- |
| Maven Central   | No    | Gradle build does not declare Maven dependencies |
| npm             | No    | No JavaScript components                      |
| PyPI / pip      | No    | Python scripts use only standard library      |

---

## 5. CI/CD Pipeline

### Release Build

- **Source:** Version controlled in Git with full history
- **Build:** The release workflow builds the extension from the tagged commit
  against a pinned, checksum-verified Ghidra download
- **Ghidra downloads:** Every Ghidra download in the CI and release workflows
  is pinned to a version and checked against its published SHA-256
- **Actions:** Every GitHub Action in the workflows is pinned by commit SHA,
  and the TruffleHog container by image tag
- **Contents:** The workflow fails if the extension ZIP holds anything other
  than `data/`, `lib/`, `extension.properties`, `Module.manifest`, `LICENSE`,
  `README.md` and `PROVENANCE.md`, or lacks any language's `.sla`
- **Release notes:** The release body is `docs/release-notes/<tag>.md` from
  the tagged commit
- **Integrity:** Each release publishes `SHA256SUMS` covering the extension
  ZIP and the SBOM
- **SBOM:** A CycloneDX SBOM (`sbom.cdx.json`) is attached to each release
- **Provenance attestation:** The workflow requests a GitHub build provenance
  attestation, but that step is allowed to fail. Do not assume a release has
  one; check with `gh attestation verify` before relying on it

---

## 6. Supply Chain Risk Summary

| Risk Factor                  | Status       | Notes                               |
| ---------------------------- | ------------ | ----------------------------------- |
| External runtime deps        | NONE         | Zero dependencies beyond Ghidra     |
| External build deps (registry) | NONE       | No Maven/npm/pip downloads          |
| Third-party test data        | PRESENT      | rocBLAS files under `test/`; not in the extension ZIP |
| Git submodules               | NONE         | Single self-contained repository    |
| Pre-built binaries in repo   | PRESENT      | Test code objects under `test/` (compiled from `test/hip/*.hip`, plus rocBLAS release binaries); not in the extension ZIP |
| Network access at runtime    | NONE         | Fully offline operation             |
| Auto-update mechanism        | NONE         | Manual installation only            |

**Supply chain risk assessment: MINIMAL.**
