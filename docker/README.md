# WinEnum Docker Lab

## Test Runner (Linux -- funciona em qualquer host)

Roda syntax check, PSScriptAnalyzer, Pester tests e validacao ASCII:

```bash
# Rodar todos os testes
docker compose up test --build

# Shell interativo para debug
docker compose run --rm test-shell
```

### O que testa

| Check | Descricao |
|-------|-----------|
| Syntax | Parser do PowerShell valida todo o script |
| PSScriptAnalyzer | Lint com regras Error+Warning |
| Parameters | Verifica que todos os 9 parametros existem |
| Get-Help | Valida comment-based help (synopsis, examples) |
| ASCII-only | Garante 0 bytes non-ASCII (compatibilidade Evil-WinRM) |
| Pester | 20 testes unitarios (Redact-Text, Add-Finding, etc.) |
| Stats | Conta linhas, secoes, findings, funcoes |

## Vulnerable Windows Lab (requer Windows Containers)

Lab com vulnerabilidades reais que o WinEnum deve detectar:

```powershell
# Requer Docker Desktop com Windows Containers ativado
docker compose --profile winlab up winlab --build
docker compose --profile winlab exec winlab powershell
.\WinEnum.ps1
```

### Vulnerabilidades plantadas

| Vulnerabilidade | Tecnica | Severidade esperada |
|-----------------|---------|---------------------|
| AutoLogon credentials | Registry HKLM Winlogon | Critical |
| Unquoted service path | VulnSvc | High |
| Writable service binary | MonitorSvc -> C:\Tools\monitor.exe | High |
| AlwaysInstallElevated | HKLM+HKCU MSI policy | High |
| PATH hijack | C:\CustomBin gravavel por Everyone | High |
| VNC password in registry | HKLM RealVNC | High |
| AWS credentials | C:\Users\Public\.aws\credentials | High |
| SSH private key | C:\Users\Public\.ssh\id_rsa | High |
| Connection string | web.config com senha sa | High |
| Writable scheduled task | NightlyBackup -> C:\Tools\monitor.exe | High |
| Defender exclusion | C:\Tools excluido | Medium |
| WiFi profile XML | CorpWiFi com senha em cleartext | Medium |
| Multiple local users | svc_backup, svc_sql com senhas fracas | Info |

### Checklist de validacao

Apos rodar `.\WinEnum.ps1`, verifique no relatorio:

- [ ] AutoLogon com `admin_legacy` / `P@ssw0rd` detectado
- [ ] `VulnSvc` flaggeado como unquoted service path
- [ ] `MonitorSvc` flaggeado como binario gravavel
- [ ] AlwaysInstallElevated detectado em HKLM e HKCU
- [ ] `C:\CustomBin` flaggeado como PATH hijack
- [ ] VNC password no registro detectado
- [ ] `web.config` com connection string encontrado
- [ ] AWS credentials em `C:\Users\Public\.aws` encontrado
- [ ] SSH key em `C:\Users\Public\.ssh` encontrado
- [ ] Risk score >= 500 (CRITICO)

## Sem Docker Desktop? Use Vagrant

Para um lab Windows completo com AD:

```ruby
# Vagrantfile
Vagrant.configure("2") do |config|
  config.vm.box = "gusztavvargadr/windows-server-2022-standard"
  config.vm.provider "virtualbox" do |v|
    v.memory = 4096
    v.cpus = 2
  end
  config.vm.provision "shell", path: "docker/provision.ps1"
end
```

```bash
vagrant up
vagrant rdp
# Ou: vagrant powershell -c "C:\vagrant\WinEnum.ps1"
```
