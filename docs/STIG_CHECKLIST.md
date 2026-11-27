# DISA STIG Applicability Assessment

## Document Information

| Field              | Value                                              |
| ------------------ | -------------------------------------------------- |
| System Name        | ghidra-amdgpu (AMD GPU Processor Module)           |
| System Type        | Ghidra Extension (offline analysis tool)           |
| Assessor           | Christopher Wright                                 |
| Classification     | UNCLASSIFIED                                       |
| STIG Version       | Application Security and Development STIG V5R3     |

## Executive Summary

ghidra-amdgpu is a Ghidra processor module that adds disassembly and decompilation
support for AMD GPU (RDNA/CDNA) binaries. It is an offline, local-only extension
with no network capabilities, no authentication system, no database, and no web
interface. It runs within the existing Ghidra JVM process and inherits the host
system's security posture.

The majority of DISA STIG controls are **Not Applicable** to this component.

---

## STIG Category: Not Applicable Controls

### Network and Communications

| Category                        | Status         | Justification                                    |
| ------------------------------- | -------------- | ------------------------------------------------ |
| Network Security                | NOT APPLICABLE | Extension performs no network I/O of any kind     |
| TLS/SSL Configuration           | NOT APPLICABLE | No network communication                         |
| Firewall Rules                  | NOT APPLICABLE | No listening ports or outbound connections        |
| DNS Security                    | NOT APPLICABLE | No DNS resolution performed                      |
| Session Management              | NOT APPLICABLE | No sessions; runs as a library within Ghidra     |

### Authentication and Access Control

| Category                        | Status         | Justification                                    |
| ------------------------------- | -------------- | ------------------------------------------------ |
| User Authentication             | NOT APPLICABLE | No user accounts; inherits Ghidra/OS auth        |
| Password Policy                 | NOT APPLICABLE | No passwords                                     |
| Multi-Factor Authentication     | NOT APPLICABLE | No authentication system                         |
| Role-Based Access Control       | NOT APPLICABLE | No access control model; single-user desktop app |
| Account Lockout                 | NOT APPLICABLE | No accounts                                      |
| PKI/Certificate Management      | NOT APPLICABLE | No certificates used                             |

### Database and Storage

| Category                        | Status         | Justification                                    |
| ------------------------------- | -------------- | ------------------------------------------------ |
| Database Security               | NOT APPLICABLE | No database; uses Ghidra's project storage       |
| SQL Injection                   | NOT APPLICABLE | No SQL                                           |
| Data-at-Rest Encryption         | NOT APPLICABLE | No sensitive data stored; relies on host OS FDE  |

### Web Application

| Category                        | Status         | Justification                                    |
| ------------------------------- | -------------- | ------------------------------------------------ |
| Web Server Configuration        | NOT APPLICABLE | No web server                                    |
| Cross-Site Scripting (XSS)      | NOT APPLICABLE | No web interface                                 |
| Cross-Site Request Forgery      | NOT APPLICABLE | No web interface                                 |
| Content Security Policy         | NOT APPLICABLE | No web interface                                 |

### Mobile and Cloud

| Category                        | Status         | Justification                                    |
| ------------------------------- | -------------- | ------------------------------------------------ |
| Mobile Application Security     | NOT APPLICABLE | Desktop application only                         |
| Cloud Security                  | NOT APPLICABLE | No cloud services; fully offline                 |
| Container Security              | NOT APPLICABLE | Not deployed in containers (Docker used for test only) |

---

## STIG Category: Applicable Controls

### Application Security and Development (V-222xxx)

| STIG ID   | Title                                              | Status    | Notes                                                                                       |
| --------- | -------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------- |
| V-222596  | Application must not be subject to input handling vulnerabilities | COMPLIANT | ELF/code object parsers validate magic bytes, section sizes, and perform bounds checking. |
| V-222602  | Application must protect from command injection     | COMPLIANT | No shell commands executed from user input. |
| V-222609  | Application must not contain embedded authentication data | PARTIAL | No credentials are known to be in the source. CI runs TruffleHog over the full history and fails on a verified secret; unverified matches are not reported as failures, and the Trivy scan runs with `exit-code: 0`, so its findings do not fail the build. |
| V-222612  | Application must generate audit records             | COMPLIANT | Ghidra provides built-in logging. |
| V-222620  | Application must not write to system directories    | COMPLIANT | Writes only to Ghidra project directories. |
| V-222625  | Application must execute without elevated privileges | COMPLIANT | Runs within Ghidra's JVM at same privilege level. |
| V-222656  | Application must be code-reviewed for security      | PARTIAL | There is no formal security code review: changes are made and merged by a single maintainer. CI runs Bandit on `scripts/` (fails on medium or higher), TruffleHog (fails on a verified secret) and Trivy (report only, non-gating). |
| V-222658  | Application must use compiler security flags        | COMPLIANT | Java compilation uses standard flags via Ghidra SDK. |
| V-222659  | Application must follow a secure coding standard    | COMPLIANT | Follows Ghidra extension development guidelines. |

### Software Integrity

| STIG ID   | Title                                              | Status    | Notes                                                                                       |
| --------- | -------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------- |
| V-222660  | Application must verify integrity of software updates | COMPLIANT | The release workflow publishes SHA-256 checksums (`SHA256SUMS`) for its assets. |
| V-222661  | Application must employ integrity verification      | COMPLIANT | SBOM generated in CycloneDX format. |

### Input Validation

| STIG ID   | Title                                              | Status    | Notes                                                                                       |
| --------- | -------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------- |
| V-222598  | Application must validate all input                 | COMPLIANT | AmdgpuLoader validates ELF magic, EM_AMDGPU, section headers. |
| V-222599  | Application must not be vulnerable to buffer overflow | COMPLIANT | Java/JVM prevents buffer overflows. |

### Least Privilege

| STIG ID   | Title                                              | Status    | Notes                                                                                       |
| --------- | -------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------- |
| V-222607  | Application must enforce least privilege            | COMPLIANT | No additional permissions requested. |

---

## Compliance Summary

| Category              | Total Controls | Compliant | Partial | Not Applicable | Non-Compliant |
| --------------------- | -------------- | --------- | ------- | -------------- | ------------- |
| Network/Comms         | 5              | 0         | 0       | 5              | 0             |
| Authentication/Access | 6              | 0         | 0       | 6              | 0             |
| Database/Storage      | 3              | 0         | 0       | 3              | 0             |
| Web Application       | 4              | 0         | 0       | 4              | 0             |
| Mobile/Cloud          | 3              | 0         | 0       | 3              | 0             |
| App Security/Dev      | 9              | 7         | 2       | 0              | 0             |
| Software Integrity    | 2              | 2         | 0       | 0              | 0             |
| Input Validation      | 2              | 2         | 0       | 0              | 0             |
| Least Privilege       | 1              | 1         | 0       | 0              | 0             |
| **Total**             | **35**         | **12**    | **2**   | **21**         | **0**         |
