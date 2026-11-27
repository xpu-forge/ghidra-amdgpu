<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Provenance

This file lists the references relevant to this module's instruction
encodings and records its validation status. Anyone correcting an encoding
should say what the correction rests on; see Contributing below.

## References

- [AMD RDNA 3 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna3-shader-instruction-set-architecture-feb-2023_0.pdf)
- [AMD RDNA 2 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna2-shader-instruction-set-architecture.pdf)
- [AMD RDNA 1 ISA Reference (PDF)](https://www.amd.com/system/files/TechDocs/rdna-shader-instruction-set-architecture.pdf)
- [AMD CDNA 3 ISA Reference — MI300 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/amd-instinct-mi300-cdna3-instruction-set-architecture.pdf)
- [AMD CDNA 2 ISA Reference — MI200 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/instinct-mi200-cdna2-instruction-set-architecture.pdf)
- [AMD CDNA 1 ISA Reference — MI100 (PDF)](https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/instruction-set-architectures/instinct-mi100-cdna1-shader-instruction-set-architecture.pdf)
- [AMD ISA Documentation Portal](https://gpuopen.com/amd-isa-documentation/)
- [AMD Machine-Readable ISA (XML specs)](https://gpuopen.com/machine-readable-isa/)
- [AMD GPU ELF Code Object Format](https://llvm.org/docs/AMDGPUUsage.html)
- [ROCm Documentation](https://rocm.docs.amd.com/)

## Licence

This module is AGPL-3.0-or-later; see LICENSE. Third-party test data under
`test/` carries its own licences; see test/THIRD_PARTY_LICENSES.md.

## Validation status

In CI, every gfx1100 code object in `test/code_objects/` must decode with no
unknown instructions. The measured agreement with `llvm-objdump` is in
docs/ACCURACY.md and docs/GRAMMAR_SWEEP.md; see the README for a summary.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
