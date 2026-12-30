# WinEnum v2.0

<p align="center">
  <b>Windows Post-Exploitation Enumeration Toolkit</b><br>
  <i>Para testes de penetracao autorizados</i>
</p>

<p align="center">
  <a href="https://github.com/vinniboy021-blip/WinEnum/actions/workflows/ci.yml"><img src="https://github.com/vinniboy021-blip/WinEnum/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell" alt="PowerShell 5.1+">
  <img src="https://img.shields.io/badge/Windows-10%2F11%2FServer-0078D6?logo=windows" alt="Windows">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT">
  <img src="https://img.shields.io/badge/Tests-Pester%205-purple" alt="Pester">
  <img src="https://img.shields.io/badge/Lines-2800%2B-orange" alt="Lines">
  <img src="https://img.shields.io/badge/Sections-109-red" alt="Sections">
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-crimson" alt="MITRE">
</p>

---

## Visao Geral

Script PowerShell standalone para enumeracao completa de ambientes Windows durante pentests. Sem dependencias externas — usa APIs nativas, WMI, ADSI e C# inline (P/Invoke).

```
 +------------------------------------------------------+
 |   WinEnum - Windows Enumeration & PrivEsc Toolkit   |
 |   3352 lines | 128 sections | 179 findings          |
 |   MITRE ATT&CK mapped | Attack path suggestions     |
 +------------------------------------------------------+
```

## Uso Rapido

```powershell
# Enumeracao completa
.\WinEnum.ps1

# Apenas privesc e credenciais, modo rapido
.\WinEnum.ps1 -Sections Privesc,Creds -Quick

# Exportar HTML com redacao de credenciais
.\WinEnum.ps1 -Format html -Redact

# Sem dumps de memoria, auto-limpeza em 30 min
.\WinEnum.ps1 -NoDump -AutoCleanMin 30

# Todas as secoes AD com output em tempo real
.\WinEnum.ps1 -Sections AD -LiveOutput
```

## Parametros

| Parametro | Tipo | Default | Descricao |
|-----------|------|---------|-----------|
| `-OutputDir` | string | `WinEnum_<hostname>` | Diretorio de saida |
| `-Sections` | string[] | todas | Secoes a executar (ver lista abaixo) |
| `-Quick` | switch | false | Pula enumeracoes demoradas |
| `-NoDump` | switch | false | Nao faz dump de processos/LSASS |
| `-LiveOutput` | switch | false | Exibe findings em tempo real no console |
| `-Format` | string | `all` | Formato de saida: `txt`, `json`, `csv`, `html`, `all` |
| `-TimeoutSec` | int | 120 | Timeout por secao (segundos) |
| `-Redact` | switch | false | Redacta credenciais no output |
| `-AutoCleanMin` | int | 0 | Auto-deleta artefatos apos N minutos |

## Secoes Disponiveis

| Secao | Conteudo |
|-------|----------|
| `System` | OS, hardware, hotfixes, variaveis de ambiente, .NET/PS versions |
| `Network` | Interfaces, rotas, ARP, DNS, conexoes TCP/UDP, firewall, Wi-Fi |
| `Users` | Usuarios locais, grupos, sessoes RDP, drives mapeados |
| `Services` | Servicos, processos, tarefas agendadas, drivers, startups |
| `Creds` | Cmdkey, Vault, AutoLogon, VNC/WinSCP/PuTTY, DPAPI, LSA |
| `Privesc` | PATH hijack, AlwaysInstallElevated, UAC, LAPS |
| `Files` | Strings sensiveis, historico PS, Wi-Fi, GPP, configs |
| `AD` | Dominio, grupos, SPNs, AS-REP, delegacao, GPOs, **AD CS ESC1-ESC8**, Shadow Credentials |
| `PrivescAdv` | SDDL, tarefas gravaveis, Run/RunOnce, Defender exclusions, WSUS, IFEO, COM hijack, DLL hijack |
| `CredsAdv` | SAM backup, SSH keys, cloud creds, browser creds, SNMP, Kerberos tickets, clipboard, LSASS, tokens |
| `Detection` | Auditoria, logging PS, BitLocker, AV/EDR, AMSI/ETW, AppLocker/WDAC, Credential Guard, VM fingerprint |
| `SCCM` | Agent, NAA extraction, Task Sequences, Collection Variables |
| `PrintSpooler` | PrintNightmare assessment, drivers vulneraveis, pipes |
| `AdvRecon` | DPAPI blobs, RDP history, WinRM, RBCD, LAPS v2, gMSA, AdminSDHolder, DNS Admin, Docker/WSL, LLMNR/NBT-NS, NTLM/SMB signing, Coerce surface, AD Trusts, Password Policy |
| `ADAbuse` | ACL abuse paths, DCSync rights, SID History, pre-created computer accounts, stale accounts |
| `Forensics` | Failed logon events (4625), ScriptBlock log mining, Sysmon, ETW ThreatIntel, active sessions |
| `Infra` | MSSQL instances/linked servers, certificates, CLM bypass, credential file sweep, writable COM DLLs |

## Output

```
WinEnum_HOSTNAME/
├── WinEnum_HOSTNAME.txt      # Relatorio completo em texto
├── WinEnum_HOSTNAME.json     # Findings estruturados + metadados
├── WinEnum_HOSTNAME.csv      # Findings tabulares
├── WinEnum_HOSTNAME.html     # Dashboard HTML dark-theme
└── dumps/                    # Minidumps (se habilitado)
```

### Risk Scoring

| Severidade | Pontos | Exemplo |
|------------|--------|---------|
| Critical | 100 | AD CS ESC1, SCCM NAA, senha em cleartext |
| High | 50 | Servico gravavel, PrintNightmare, chave privada exportavel |
| Medium | 10 | Spooler ativo, AutoLogon, unquoted path |
| Low | 2 | Firewall desabilitado, conta sem expirar |
| Info | 0 | Versao do OS, dominio, AV instalado |

O exit code do script e o risk score total — util para pipelines CI/CD:

```powershell
.\WinEnum.ps1 -Quick -Format json
if ($LASTEXITCODE -ge 200) { Write-Host "RISCO ALTO detectado!" }
```

## Tecnicas Implementadas

### Privilege Escalation
- Unquoted service paths
- Writable service binaries/configs
- AlwaysInstallElevated (MSI)
- PATH directory hijacking
- DLL search order hijack
- COM object hijacking
- IFEO debugger injection
- Scheduled tasks with writable targets
- PSModulePath writable
- WSUS over HTTP

### Active Directory
- Kerberoasting (SPN enumeration)
- AS-REP Roasting
- Unconstrained/Constrained/RBCD delegation
- **AD CS ESC1-ESC8** (Certificate Services abuse)
- **Shadow Credentials** (msDS-KeyCredentialLink)
- GPO enumeration
- High-value group membership
- **AdminSDHolder** ACL abuse detection
- **DNS Admin** group abuse (DLL injection on DC)
- **gMSA** (Group Managed Service Accounts)
- **LAPS v2** (Windows LAPS) policy and password reading
- **Machine Account Quota** (RBCD prerequisite)
- **AD Trust relationships** with SID filtering check
- **Fine-grained password policies** (PSOs)
- **Domain/local password policy** enumeration

### Credential Harvesting
- Browser passwords (SQLite + DPAPI)
- PuTTY / MobaXterm / WinSCP / FileZilla / HeidiSQL
- SSH private keys
- Cloud credentials (AWS/Azure/GCP)
- Wi-Fi passwords
- GPP cpassword (MS14-025)
- SNMP community strings
- Git credentials / .netrc
- Kerberos ticket cache
- **SCCM NAA** (Network Access Account)
- **DPAPI credential blobs** and master keys
- **Windows Vault** (DPAPI) detailed
- **RDP saved connections** and .rdp files
- **Unattend/Sysprep** credential extraction
- **IIS** web.config and applicationHost.config passwords
- **Cached GPP** (local policy cache)

### Network / Relay Surface
- **LLMNR / NBT-NS / mDNS** poisoning detection
- **IPv6 DHCPv6** relay attack surface (mitm6)
- **NTLM / SMB / LDAP signing** configuration audit
- **Coerce surface** (PetitPotam / PrinterBug / WebDAV)
- **WinRM / PSRemoting** trustedhosts
- **Proxy / WPAD** configuration and MITM surface

### Detection & Evasion Assessment
- 30+ AV/EDR product detection
- AMSI / ETW patching status
- AppLocker / WDAC policies
- Credential Guard / VBS status
- VM / Sandbox fingerprinting
- PowerShell language mode
- **Docker / Container** detection and escape surface
- **WSL** distro enumeration with sensitive file scanning

### AD Abuse Paths
- **ACL Abuse Paths** (GenericAll/WriteDacl/WriteOwner on key objects)
- **DCSync Rights** detection (Replicating Directory Changes)
- **SID History** abuse detection
- **Pre-Created Computer Accounts** (PASSWD_NOTREQD)
- **Stale/Inactive Admin Accounts** (>90 days, enabled)

### Infrastructure
- **MSSQL Instances** (service account analysis, xp_cmdshell surface)
- **MSSQL Linked Servers**
- **Certificates with Exportable Private Key**
- **CLM Bypass Indicators** (MSBuild, InstallUtil, LOLBAS binaries)
- **Credential File Sweep** (web.config, .env, .pfx, .kdbx, .key, shadow)
- **Writable COM DLLs** (hijack surface)

### Forensics / Blue Team
- **Failed Logon Events** (brute force detection, Event 4625)
- **PowerShell ScriptBlock Log Mining** (mimikatz, rubeus, etc.)
- **Sysmon Detection** (presence and config)
- **ETW Threat Intelligence** provider status
- **Active Sessions** (qwinsta/query user)

### Intelligence
- **MITRE ATT&CK** technique ID mapping for all findings
- **Automated attack path suggestions** based on findings
- **Executive summary** with risk assessment and duration
- **Dangerous privilege analysis** (10 token privileges: SeImpersonate, SeBackup, SeDebug, etc.)

## OPSEC / Stealth

```powershell
# Stealth mode: sem banner, sem cores, sem output no console
.\WinEnum.ps1 -Stealth -Format json -Quick -AutoCleanMin 5

# Sem cores (para pipe/redirecionamento)
.\WinEnum.ps1 -NoColor
```

## Seguranca do Output

- **`-Redact`**: substitui credenciais por `[REDACTED]` no output
- **`-Stealth`**: suprime toda saida no console (OPSEC)
- **`-NoColor`**: desabilita cores ANSI (para pipe/log)
- **ACL**: diretorio de saida configurado com permissoes owner-only
- **`-AutoCleanMin`**: auto-deleta artefatos apos N minutos
- **SHA-256**: cadeia de custodia para todos os arquivos gerados

## Comparacao com Outras Ferramentas

| Feature | WinEnum | WinPEAS | Seatbelt | SharpUp |
|---------|:-------:|:-------:|:--------:|:-------:|
| Linguagem | PowerShell | C# | C# | C# |
| Dependencias externas | Nenhuma | .NET | .NET | .NET |
| AD CS ESC1-ESC8 | Yes | Parcial | No | No |
| Shadow Credentials | Yes | No | No | No |
| SCCM/MECM NAA | Yes | No | Parcial | No |
| Kerberoasting | Yes | Yes | Yes | No |
| Browser credentials | Yes | Yes | Yes | No |
| PrintNightmare check | Yes | Yes | Parcial | No |
| AV/EDR detection | Yes | Yes | Yes | No |
| Risk scoring | Yes | No | No | No |
| HTML report | Yes | No | No | No |
| JSON/CSV export | Yes | No | No | No |
| Auto-cleanup | Yes | No | No | No |
| Credential redaction | Yes | No | No | No |
| Get-Help integrado | Yes | N/A | N/A | N/A |
| Pester tests | Yes | N/A | N/A | N/A |
| CI/CD pipeline | Yes | Yes | Yes | No |
| DCSync detection | Yes | No | No | No |
| ACL abuse paths | Yes | No | Parcial | No |
| LLMNR/NBT-NS check | Yes | No | No | No |
| NTLM relay surface | Yes | No | Parcial | No |
| MSSQL enumeration | Yes | No | Yes | No |
| Docker/WSL detect | Yes | No | No | No |
| Stealth mode | Yes | No | No | No |
| MITRE ATT&CK mapping | Yes | No | No | No |
| Attack path suggest | Yes | No | No | No |
| Event log forensics | Yes | No | Parcial | No |

## Requisitos

- PowerShell 5.1+ (Windows 10/11/Server 2016+)
- Sem modulos externos necessarios
- Elevacao (Admin) recomendada para enumeracao completa
- Funciona sem elevacao com escopo reduzido

## Contribuindo

Veja [CONTRIBUTING.md](CONTRIBUTING.md) para guidelines.

## Aviso Legal

> **Este toolkit e destinado EXCLUSIVAMENTE para testes de penetracao autorizados e avaliacoes de seguranca.**
> O uso nao autorizado contra sistemas que voce nao possui ou nao tem permissao explicita para testar e ilegal.
> O autor nao se responsabiliza pelo uso indevido desta ferramenta.

## Licenca

MIT License — veja [LICENSE](LICENSE)
