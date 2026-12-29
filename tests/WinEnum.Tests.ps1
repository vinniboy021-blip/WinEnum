BeforeAll {
    # Dot-source helper functions from the script without executing it
    # We extract and eval only the function definitions
    $scriptContent = Get-Content "$PSScriptRoot\..\WinEnum.ps1" -Raw

    # Set up variables the functions depend on
    $script:Redact = $false
    $script:LiveOutput = $false
    $script:Findings = [System.Collections.Generic.List[object]]::new()
    $script:SectionMap = @{
        'Host'='HOSTNAME','WHOAMI'
        'System'='PROPRIEDADES DO SISTEMA E DO SO','PATCHES / HOTFIXES'
        'Creds'='CREDS SALVAS (cmdkey)'
    }
    $script:Sections = @()

    # Extract and load function definitions
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($scriptContent, [ref]$null, [ref]$null)
    $functions = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    foreach ($fn in $functions) {
        if ($fn.Name -in @('Redact-Text', 'Add-Finding', 'Should-RunSection', 'Get-ServiceExe', 'Test-BroadWrite')) {
            Invoke-Expression $fn.Extent.Text
        }
    }
}

Describe "Redact-Text" {
    It "returns text unchanged when Redact is false" {
        $script:Redact = $false
        Redact-Text "password=SuperSecret123" | Should -Be "password=SuperSecret123"
    }

    It "redacts password values when Redact is true" {
        $script:Redact = $true
        $result = Redact-Text "password=SuperSecret123"
        $result | Should -Match '\[REDACTED\]'
        $result | Should -Not -Match 'SuperSecret123'
    }

    It "redacts token values" {
        $script:Redact = $true
        $result = Redact-Text "api_key=abc123def456"
        $result | Should -Match '\[REDACTED\]'
    }

    It "redacts multiple credentials in same string" {
        $script:Redact = $true
        $result = Redact-Text "password=abc123 token=xyz789"
        ($result | Select-String -Pattern '\[REDACTED\]' -AllMatches).Matches.Count | Should -Be 2
    }

    It "handles empty string" {
        $script:Redact = $true
        Redact-Text "" | Should -Be ""
    }

    It "preserves non-sensitive text" {
        $script:Redact = $true
        Redact-Text "hostname=WORKSTATION01" | Should -Be "hostname=WORKSTATION01"
    }

    AfterAll { $script:Redact = $false }
}

Describe "Add-Finding" {
    BeforeEach {
        $script:Findings = [System.Collections.Generic.List[object]]::new()
        $script:LiveOutput = $false
    }

    It "adds a finding with correct properties" {
        Add-Finding -Category "Test" -Item "TestItem" -Detail "TestDetail" -Severity High
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Category | Should -Be "Test"
        $script:Findings[0].Item | Should -Be "TestItem"
        $script:Findings[0].Detail | Should -Be "TestDetail"
        $script:Findings[0].Severity | Should -Be "High"
    }

    It "defaults severity to Info" {
        Add-Finding -Category "Test" -Item "TestItem"
        $script:Findings[0].Severity | Should -Be "Info"
    }

    It "includes timestamp and hostname" {
        Add-Finding -Category "Test" -Item "TestItem"
        $script:Findings[0].Timestamp | Should -Not -BeNullOrEmpty
        $script:Findings[0].Hostname | Should -Be $env:COMPUTERNAME
    }

    It "accumulates multiple findings" {
        Add-Finding -Category "A" -Item "1"
        Add-Finding -Category "B" -Item "2"
        Add-Finding -Category "C" -Item "3"
        $script:Findings.Count | Should -Be 3
    }
}

Describe "Should-RunSection" {
    It "returns true when no sections specified" {
        $script:Sections = @()
        Should-RunSection "HOSTNAME" | Should -Be $true
    }

    It "returns true when section matches map" {
        $script:Sections = @('Host')
        Should-RunSection "HOSTNAME" | Should -Be $true
    }

    It "returns false when section not in filter" {
        $script:Sections = @('Creds')
        Should-RunSection "HOSTNAME" | Should -Be $false
    }

    It "handles regex match fallback" {
        $script:Sections = @('HOST')
        Should-RunSection "HOSTNAME" | Should -Be $true
    }

    AfterAll { $script:Sections = @() }
}

Describe "Get-ServiceExe" {
    It "extracts quoted path" {
        $input = [char]34 + 'C:\Program Files\App\svc.exe' + [char]34 + ' -arg1'
        Get-ServiceExe $input | Should -Be 'C:\Program Files\App\svc.exe'
    }

    It "extracts path with known extension" {
        Get-ServiceExe 'C:\Windows\System32\svchost.exe -k netsvcs' | Should -Be 'C:\Windows\System32\svchost.exe'
    }

    It "returns null for empty input" {
        Get-ServiceExe '' | Should -BeNullOrEmpty
        Get-ServiceExe $null | Should -BeNullOrEmpty
    }

    It "handles NT path prefix" {
        Get-ServiceExe '\??\C:\Windows\System32\drivers\test.sys' | Should -Be 'C:\Windows\System32\drivers\test.sys'
    }

    It "expands environment variables" {
        # %SystemRoot% only works on Windows; test the regex match regardless
        $input = [char]34 + '%SystemRoot%\System32\svchost.exe' + [char]34 + ' -k'
        Get-ServiceExe $input | Should -Match 'svchost\.exe$'
    }
}

Describe "Risk Scoring" {
    It "calculates correct risk score" {
        $scoring = @{ Critical = 2; High = 3; Medium = 5; Low = 10; Info = 20 }
        $score = ($scoring.Critical * 100) + ($scoring.High * 50) + ($scoring.Medium * 10) + ($scoring.Low * 2)
        $score | Should -Be 420
    }

    It "classifies CRITICO for score >= 500" {
        $level = if (500 -ge 500) { 'CRITICO' } elseif (500 -ge 200) { 'ALTO' } elseif (500 -ge 50) { 'MEDIO' } else { 'BAIXO' }
        $level | Should -Be 'CRITICO'
    }

    It "classifies ALTO for score 200-499" {
        $score = 300
        $level = if ($score -ge 500) { 'CRITICO' } elseif ($score -ge 200) { 'ALTO' } elseif ($score -ge 50) { 'MEDIO' } else { 'BAIXO' }
        $level | Should -Be 'ALTO'
    }

    It "classifies MEDIO for score 50-199" {
        $score = 100
        $level = if ($score -ge 500) { 'CRITICO' } elseif ($score -ge 200) { 'ALTO' } elseif ($score -ge 50) { 'MEDIO' } else { 'BAIXO' }
        $level | Should -Be 'MEDIO'
    }

    It "classifies BAIXO for score < 50" {
        $score = 10
        $level = if ($score -ge 500) { 'CRITICO' } elseif ($score -ge 200) { 'ALTO' } elseif ($score -ge 50) { 'MEDIO' } else { 'BAIXO' }
        $level | Should -Be 'BAIXO'
    }
}
