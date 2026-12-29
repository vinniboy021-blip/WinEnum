# Contribuindo com o WinEnum

Obrigado pelo interesse em contribuir! Este guia explica como participar.

## Como Contribuir

1. **Fork** o repositorio
2. Crie uma branch: `git checkout -b feature/minha-feature`
3. Faca suas alteracoes
4. Teste no Windows (PowerShell 5.1+)
5. Commit: `git commit -m "feat: descricao curta"`
6. Push: `git push origin feature/minha-feature`
7. Abra um **Pull Request**

## Convencoes

### Commits
Seguimos [Conventional Commits](https://www.conventionalcommits.org/):
- `feat:` nova funcionalidade
- `fix:` correcao de bug
- `docs:` documentacao
- `ci:` pipeline CI/CD
- `refactor:` refatoracao sem mudanca de comportamento
- `test:` testes

### Codigo
- Comentarios em **portugues**
- Sem dependencias externas (somente APIs nativas Windows)
- Toda secao nova usa `Try-Sec` para tratamento de erro e timeout
- Findings via `Add-Finding` com severidade adequada
- Sem `Write-Host` em secoes de enumeracao (usar `Out-File`)
- Variavel e funcao em inglês, comentarios em portugues

### Testes
- Adicione testes Pester em `tests/` para funcoes puras
- O CI roda PSScriptAnalyzer — corrija warnings antes do PR
- Teste em Windows 10/11 e Server 2019+ se possivel

## Seguranca

- **NUNCA** inclua credenciais reais em exemplos ou testes
- Valide bounds em parsers (SQLite, registry, etc.)
- Filtre symlinks/reparse points em travessias de diretorio
- Use `-ErrorAction SilentlyContinue` em enumeracoes que podem falhar

## Reportando Bugs

Abra uma Issue com:
- Versao do Windows e PowerShell (`$PSVersionTable`)
- Secao onde ocorreu o erro
- Mensagem de erro completa
- Se possivel, trecho do output

## Sugestoes de Features

Abra uma Issue com tag `enhancement` descrevendo:
- O que a feature faz
- Por que e util em um pentest
- Referencias (CVE, tecnica MITRE ATT&CK, etc.)

## Aviso Legal

Ao contribuir, voce concorda que suas contribuicoes serao licenciadas sob a MIT License.
Todas as features devem ser destinadas exclusivamente a testes de penetracao autorizados.
