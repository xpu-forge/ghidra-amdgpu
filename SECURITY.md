# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | Yes                |
| < 1.0   | No                 |

## Reporting a Vulnerability

The ghidra-amdgpu project takes security seriously. If you discover a security
vulnerability, please report it responsibly using one of the following methods:

### Preferred: GitHub Security Advisories

Open a draft security advisory at:
https://github.com/cwright7101/ghidra-amdgpu/security/advisories/new

This ensures the report is private and tracked.

### Alternative: Email

Send a detailed report to: **cwright7101@gmail.com**

Include the following in your report:

- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Potential impact
- Any suggested fix (optional)

Please do **not** open a public GitHub issue for security vulnerabilities.

## Response Timeline

| Action                          | Timeline     |
| ------------------------------- | ------------ |
| Acknowledge receipt of report   | 48 hours     |
| Initial triage and assessment   | 5 business days |
| Fix for CRITICAL severity       | 7 days       |
| Fix for HIGH severity           | 14 days      |
| Fix for MODERATE/LOW severity   | 30 days      |
| Public disclosure (coordinated) | After fix is released |

## Scope

The following are considered security vulnerabilities for this project:

- **ELF/code object parser bugs** that could cause arbitrary code execution,
  memory corruption, or denial of service when processing a maliciously crafted
  binary file
- **Path traversal** in file handling (e.g., extract_code_object.py writing
  outside the intended output directory)
- **Java deserialization** or injection vulnerabilities in the Ghidra extension
  code
- **Build pipeline compromise** (e.g., unauthorized modification of build
  artifacts, CI/CD credential exposure)
- **Sleigh specification bugs** that cause Ghidra to crash or hang when
  disassembling a crafted input

## Out of Scope

The following are **not** considered security vulnerabilities:

- **GPU instruction semantics accuracy** -- incorrect disassembly or
  decompilation output is a correctness bug, not a security issue
- **Cosmetic issues** in disassembly display (wrong register names, formatting)
- **Missing opcode support** -- unrecognized instructions produce UNKNOWN
  markers, not exploitable behavior
- **Vulnerabilities in Ghidra itself** -- report those to the
  [Ghidra project](https://github.com/NationalSecurityAgency/ghidra/security)
- **Vulnerabilities in AMD ROCm tools** (llvm-objdump, roc-obj-extract)
- **Social engineering or phishing** targeting project maintainers

## Bounty Program

There is no bug bounty program for this project at this time.

## Credit

Security researchers who responsibly disclose vulnerabilities will be credited
in the release notes and security advisory (unless they request anonymity).

## Security Design

This extension operates as an **offline analysis tool** with minimal attack
surface:

- **No network access**: The extension does not open sockets, make HTTP
  requests, or communicate with external services
- **No authentication**: There are no user accounts, passwords, or tokens
- **No persistent storage** beyond Ghidra's project database
- **Sandboxed execution**: Runs within the Ghidra JVM with the same permissions
  as Ghidra itself
- **Input validation**: ELF and code object parsers validate magic bytes, section
  sizes, and perform bounds checking before processing
