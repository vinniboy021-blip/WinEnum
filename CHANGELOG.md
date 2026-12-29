# Changelog

## [2.0.0] - 2026-12-29

### Added
- **ADCS ESC3-ESC8 detection** (Enrollment Agent, Template ACL, EDITF flag, HTTP enrollment)
- **Shadow Credentials** detection (msDS-KeyCredentialLink)
- **SCCM/MECM** NAA extraction, Task Sequences, Collection Variables, Deployed Packages
- **Redaction system** (`-Redact` flag) for credentials in output
- **Auto-cleanup** (`-AutoCleanMin N`) background process to delete artifacts
- **Progress bar** with Write-Progress and percentage display
- **Exit code** equals risk score for CI/automation pipelines
- **ACL enforcement** on output directory (owner-only)
- **Section validation** warns on invalid `-Sections` names
- **Symlink protection** in directory tree enumeration
- **AV/EDR detection** (30+ products), AMSI/ETW status, AppLocker/WDAC
- **Credential Guard / VBS** detection
- **VM/Sandbox fingerprinting** (VMware, Hyper-V, VirtualBox, QEMU, Docker)
- **COM hijacking**, WMI persistence, Named Pipes, DLL search order hijack
- **Kerberos tickets**, Clipboard capture, LSASS minidump, Token enumeration
- **RDP sessions**, Mapped drives enumeration
- **PrintNightmare** (CVE-2021-34527) full assessment with driver vuln DB
- **HTML report** with dark theme, color-coded severity, risk dashboard
- **JSON/CSV export** with host metadata
- **Risk scoring** (Critical=100, High=50, Medium=10, Low=2)
- **SHA-256 chain of custody** for all output files

### Security
- SQLite parser: bounds checking on all ReadInt*BE, ReadVarInt, ReadValue
- Clipboard: GlobalSize buffer validation before PtrToStringUni
- ProcessDumper: explicit FileStream Dispose in try/finally
- Show-Tree: ReparsePoint filter prevents symlink traversal

### Changed
- Comprehensive Portuguese comments throughout all code
- Parametrized execution with `-Sections`, `-Quick`, `-NoDump`, `-LiveOutput`, `-Format`
- Modular section map with `Should-RunSection` helper
- Deduplication of findings before export
- Timeout detection per section (`-TimeoutSec`)

## [1.0.0] - Original

- Initial Windows enumeration script
- Basic system info, network, users, services, processes
- Registry checks, file searches, credential harvesting
- Active Directory enumeration (domain info, SPNs, delegation)
