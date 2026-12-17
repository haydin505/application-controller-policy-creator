#requires -Version 5.1
# On an isolated Windows 11 PC: powershell.exe -NoProfile -STA -File .\Test-Windows.ps1
# Reads Windows binary metadata and inert test scripts. Never executes the inputs.
[CmdletBinding()]
param([switch]$SkipUI, [switch]$KeepDrafts)

$ErrorActionPreference = 'Stop'
$stage = 'Windows test host'
trap {
    Write-Host "FAIL  $stage" -ForegroundColor Red
    # Preserve the original PowerShell error, source position and nonzero exit.
    break
}
$apartment = [Threading.Thread]::CurrentThread.GetApartmentState()
Write-Host "PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)  $([IntPtr]::Size * 8)-bit  $apartment  $($Host.Name)"
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
    -not [Environment]::Is64BitProcess) {
    throw 'Run in 64-bit Windows PowerShell 5.1 on an isolated Windows 11 test PC.'
}
$os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Host "Windows $($os.InstallationType) build $($os.CurrentBuildNumber).$($os.UBR)"
if ($os.InstallationType -ne 'Client' -or [int]$os.CurrentBuildNumber -lt 22000) {
    throw 'This check targets a Windows 11 test PC.'
}
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use a standard, non-elevated Windows PowerShell session.'
}

$stage = 'Portable engine tests'
& (Join-Path $PSScriptRoot 'Tests.ps1')
$stage = 'WPF smoke check'
if ($SkipUI) { Write-Host 'WPF smoke check skipped by request.' }
else {
    if ($apartment -ne 'STA') {
        throw 'Start powershell.exe with -STA for the WPF smoke check.'
    }
    & (Join-Path $PSScriptRoot 'Studio.ps1') -SmokeTest
}

$stage = 'Inbox ConfigCI module and command signatures'
$enginePath = Join-Path $PSScriptRoot 'Engine.ps1'
. $enginePath
Initialize-ConfigCI
Write-Host "ConfigCI $((Get-Module ConfigCI).Version)"

# Check the actual calls. Individually valid parameters may not belong to
# the same parameter set on the installed Windows build.
function Test-ConfigCICommands([string]$EnginePath) {
    $ast = [Management.Automation.Language.Parser]::ParseFile($EnginePath,[ref]$null,[ref]$null)
    $calls = $ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -like 'ConfigCI\*'
    }, $true)
    if (-not $calls.Count) { throw 'No ConfigCI calls found in Engine.ps1.' }
    foreach ($call in $calls) {
        $name = $call.GetCommandName()
        $cmd = Get-Command -Name $name -ListImported -ErrorAction Stop
        $given = @($call.CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] } |
            ForEach-Object { $_.ParameterName })
        $compatible = foreach ($set in $cmd.ParameterSets) {
            $accepted = @($set.Parameters.Name) + @($set.Parameters | ForEach-Object { $_.Aliases })
            if ($given | Where-Object { $_ -notin $accepted }) { continue }
            $missing = $set.Parameters | Where-Object {
                $_.IsMandatory -and $_.Name -notin $given -and -not ($_.Aliases | Where-Object { $_ -in $given })
            }
            if (-not $missing) { $set.Name }
        }
        if (-not $compatible) {
            throw "No compatible parameter set for $name -$($given -join ' -') on this build. Check Get-Command $name -Syntax."
        }
        Write-Host "PASS  $name -$($given -join ' -')  [$($compatible -join ', ')]"
    }
}
Test-ConfigCICommands $enginePath

# Match Studio.ps1's isolated runspace and object arguments.
function Invoke-StudioWorker([string]$Mode, $Payload, $Tracker = $null) {
    if ($null -eq $Tracker) { $Tracker = [hashtable]::Synchronized(@{Message='Starting worker'; Cancel=$false}) }
    $ps = [PowerShell]::Create()
    try {
        $worker = Join-Path $PSScriptRoot 'Worker.ps1'
        $null = $ps.AddCommand($worker).AddArgument($Mode).AddArgument($Payload).AddArgument($tracker)
        $handle = $ps.BeginInvoke()
        $results = $ps.EndInvoke($handle)
        if ($ps.HadErrors) { throw ($ps.Streams.Error | Out-String) }
        if ($results.Count -ne 1) { throw "Expected one result, got $($results.Count)." }
        return $results[0]
    } catch {
        throw "Worker $Mode failed during '$($tracker.Message)'. $($_.Exception.GetBaseException().Message)"
    } finally { $ps.Dispose() }
}

function Assert-Integration([bool]$OK, [string]$Label) {
    if (-not $OK) { throw "Integration check failed: $Label" }
    Write-Host "PASS  $Label"
}

function Assert-ExportBlocked($Request, [string]$Expected, [bool]$Cancel = $false) {
    try { $null = Export-PolicyDraft $Request @{ Cancel=$Cancel; Message='' } }
    catch {
        if ($_.Exception.Message -notmatch $Expected) { throw }
        Assert-Integration ([IO.Directory]::GetDirectories($Request.Folder).Length -eq 0) "No draft after rejection ($Expected)"
        return
    }
    throw "Expected export to stop: $Expected"
}

function Test-ExportFiles($Request, [string]$Folder) {
    $isBase = $Request.Mode -eq 'Base'
    $fileName = if ($isBase) { 'Base.xml' } else { 'Supplemental.xml' }
    $xmlPath = Join-Path $Folder $fileName
    $jsonPath = Join-Path $Folder 'Review.json'
    Assert-Integration ([IO.File]::Exists($xmlPath) -and [IO.File]::Exists($jsonPath) -and
        [IO.Directory]::GetFileSystemEntries($Folder).Length -eq 2) 'Exactly two files, no compiled policy retained'
    $verified = Invoke-StudioWorker Verify $Folder
    $xml = Read-PolicyXml $xmlPath
    $root = $xml.DocumentElement
    $receipt = [IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json
    $id = Get-PolicyGuid $root.PolicyID
    $base = Get-PolicyGuid $root.BasePolicyID
    Assert-Integration ($verified.FileCount -eq $Request.Items.Count -and $verified.BasePolicyID -eq $base -and
        $verified.PolicyID -eq $id -and $verified.XmlSHA256 -eq $receipt.XmlSHA256) 'Background verification of the saved draft'
    Assert-Integration ((Get-PolicyGuid $receipt.PolicyID) -eq $id -and (Get-PolicyGuid $receipt.BasePolicyID) -eq $base -and
        $receipt.Name -ceq $Request.Name -and $receipt.XmlSHA256 -eq (Get-FileHash -LiteralPath $xmlPath -Algorithm SHA256).Hash
    ) 'Receipt name, policy IDs and XML checksum agree'
    if ($isBase) {
        $import = Read-BasePolicy $xmlPath
        $template = Get-BaseTemplate $Request.Template
        Assert-Integration ($receipt.PolicyType -ceq 'Base Policy' -and $receipt.BaseSource.Kind -ceq 'Template' -and
            $receipt.BaseSource.Template -ceq $Request.Template -and $receipt.BaseSource.Audit -eq $true -and
            $receipt.BaseSource.SHA256 -eq (Get-FileHash -LiteralPath $template.Path -Algorithm SHA256).Hash
        ) 'Base receipt identifies the selected template, its SHA-256 and audit mode'
        Assert-Integration ($root.GetAttribute('PolicyType') -ceq 'Base Policy' -and $id -eq $base -and
            $import.Id -eq $id -and $import.Audit -and $import.SHA256 -eq $receipt.XmlSHA256
        ) 'New base supports audit, user mode, supplemental policies and re-import'
    } else {
        Assert-Integration ($root.GetAttribute('PolicyType') -ceq 'Supplemental Policy' -and
            $id -ne $base -and $base -eq $Request.BaseId) 'Supplemental draft links to the requested base'
        if ($null -eq $Request.BaseInfo) {
            Assert-Integration ($receipt.BaseSource.Kind -eq 'Manual') 'Manual base identified'
        } else {
            Assert-Integration ($receipt.BaseSource.Kind -eq 'XML' -and $receipt.BaseSource.SHA256 -eq $Request.BaseInfo.SHA256) 'Imported base identified'
        }
    }

    $ns = [Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('c','urn:schemas-microsoft-com:sipolicy')
    $namePath = "c:Settings/c:Setting[@Provider='PolicyInfo' and @Key='Information' and @ValueName='Name']/c:Value/c:String"
    $names = $root.SelectNodes($namePath,$ns)
    Assert-Integration ($names.Count -eq 1 -and $names[0].InnerText -ceq $Request.Name) "XML policy name is '$($Request.Name)'"
    $hashes = @($root.SelectNodes('c:FileRules/c:Allow',$ns) | ForEach-Object { $_.GetAttribute('Hash') } | Sort-Object -Unique)
    $userRules = "c:SigningScenarios/c:SigningScenario[@Value='12']/c:ProductSigners"
    $outsideUser = "c:SigningScenarios/c:SigningScenario[not(@Value='12')]"
    if ($isBase -and -not $Request.Items.Count) {
        Assert-Integration ($receipt.Files.Count -eq 0 -and $verified.FileCount -eq 0) 'Template alone with an empty review list'
        return $id
    }
    Assert-Integration ($hashes.Count -gt 0 -and $root.SelectNodes("$userRules/c:FileRulesRef/c:FileRuleRef",$ns).Count -gt 0) 'User-mode hash rules present'
    # Microsoft base templates can include their own kernel and deny rules.
    if (-not $isBase) {
        Assert-Integration (-not $root.SelectSingleNode("$outsideUser//c:AllowedSigner | $outsideUser//c:FileRuleRef",$ns) -and
            -not $root.SelectSingleNode('.//c:Deny | .//*[@FilePath] | .//c:DeniedSigner',$ns)) 'Supplemental contains no driver, deny or path rules'
        if (-not ($Request.Items | Where-Object { $_.Choice -eq 'FilePublisher' })) {
            Assert-Integration (-not $root.SelectSingleNode('.//c:AllowedSigner | .//c:Signer',$ns)) 'Hash-only supplemental has no signers'
        }
    }
    Assert-Integration ($receipt.Files.Count -eq $Request.Items.Count) 'Only the selected entries appear in the receipt'
    $byBuild = @{}
    foreach ($item in $Request.Items) {
        $match = @($receipt.Files | Where-Object { $_.Path -eq $item.Path })
        Assert-Integration ($match.Count -eq 1 -and $match[0].Rule -eq $item.Choice -and
            $match[0].Status -eq $item.Status -and $match[0].ReviewSHA256 -eq $item.Fingerprint -and
            $match[0].ReviewSHA256 -eq (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash) "Reviewed file $($item.Name)"
        if ($item.Choice -eq 'Hash') {
            $ci = @($match[0].CodeIntegrityHashes | Sort-Object -Unique)
            Assert-Integration ($ci.Count -gt 0 -and $match[0].CertificateRoots.Count -eq 0) "Hash evidence for $($item.Name)"
            if ($byBuild.ContainsKey($item.Fingerprint)) {
                Assert-Integration (-not (Compare-Object $byBuild[$item.Fingerprint] $ci)) 'Identical script copies share CI hashes'
            }
            $byBuild[$item.Fingerprint] = $ci
        } else {
            $attr = @($root.SelectNodes('c:FileRules/c:FileAttrib',$ns) | Where-Object {
                $_.GetAttribute('FileName') -eq $item.OriginalName -and $_.GetAttribute('MinimumFileVersion') -eq $item.Version
            })
            Assert-Integration ($attr.Count -gt 0 -and $root.SelectNodes("$userRules/c:AllowedSigners/c:AllowedSigner",$ns).Count -gt 0 -and
                $match[0].Signer -eq $item.Signer -and $match[0].CertificateThumbprint -eq $item.Thumbprint -and
                $match[0].CodeIntegrityHashes.Count -eq 0 -and $match[0].CertificateRoots.Count -gt 0) 'FilePublisher identity, minimum version, leaf thumbprint and TBS roots'
        }
    }
    $expected = @($byBuild.Values | ForEach-Object { $_ } | Sort-Object -Unique)
    if ($isBase) {
        Assert-Integration (-not ($expected | Where-Object { $_ -notin $hashes })) 'Base includes all reviewed CI hashes'
    } else {
        Assert-Integration (-not (Compare-Object $hashes $expected)) 'Supplemental CI hashes match exactly the selected builds'
    }
    if ($byBuild.Count -gt 1) {
        $builds = @($byBuild.Keys)
        Assert-Integration ($byBuild.Count -eq 2 -and (Compare-Object $byBuild[$builds[0]] $byBuild[$builds[1]])) 'Distinct scripts have distinct CI hash sets'
    }
    return $id
}

$stage = 'Local temporary folder and input scan'
$temp = Get-CanonicalLocalPath ([IO.Path]::GetTempPath())
$folder = Join-Path $temp ('PolicyStudio-Test-' + [guid]::NewGuid().ToString('N'))
$sample = Join-Path $folder 'Unsigned.ps1'
$other = Join-Path $folder 'Second.ps1'
$copy = Join-Path $folder 'Copy.ps1'
$excluded = Join-Path $folder 'Excluded.txt'
$basePath = Join-Path $folder 'Base.xml'
$drafts = @()
$completed = $false
$null = New-Item -Path $folder -ItemType Directory
try {
    [IO.File]::WriteAllText($sample, "Write-Output 'Inert test fixture'")
    [IO.File]::WriteAllText($excluded, 'Unsupported fixture')
    $scan = Invoke-StudioWorker Scan @($folder, $sample, $excluded)
    Assert-Integration ($scan.Rows.Count -eq 1 -and $scan.Rows[0].Path -eq $sample -and
        $scan.Problems.Count -gt 0 -and ($scan.Problems -join ' ') -match 'Excluded\.txt') 'Duplicates ignored and unsupported file reported'
    $row = $scan.Rows[0]
    Assert-Integration ($row.Status -eq 'NotSigned' -and $row.Choice -eq 'Hash' -and
        $row.Eligible -and -not $row.Included) 'Unsigned script requires explicit selection'
    $row.Included = $true

    # Use a new test ID, unrelated to any installed policy. Only the import fields are needed here.
    $baseId = [guid]::NewGuid()
    $fixture = @"
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <PolicyID>{$baseId}</PolicyID><BasePolicyID>{$baseId}</BasePolicyID>
  <Rules>
    <Rule><Option>Enabled:Allow Supplemental Policies</Option></Rule>
    <Rule><Option>Enabled:UMCI</Option></Rule>
    <Rule><Option>Enabled:Audit Mode</Option></Rule>
    <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
  </Rules>
</SiPolicy>
"@
    [IO.File]::WriteAllText($basePath, $fixture)
    $stage = 'Combined application and base XML scan'
    $drop = Invoke-StudioWorker Scan @($sample,$basePath)
    Assert-Integration ($drop.Rows.Count -eq 1 -and $drop.Rows[0].Path -eq $sample -and
        -not $drop.Rows[0].Included -and $drop.Problems.Count -eq 0) 'Mixed drop keeps the unsigned file unchecked'
    $info = $drop.BaseInfo
    Assert-Integration ($info.Id -eq $baseId -and $info.Audit -and -not $info.NeedsSignature -and
        $info.SHA256 -eq (Get-FileHash -LiteralPath $basePath -Algorithm SHA256).Hash) 'Synthetic base XML imported'
    $stage = 'Cancellation, changed base and changed file rejection'
    $request = [pscustomobject]@{
        Mode='Supplemental'; Name='Studio hash supplemental'; BaseId=$baseId
        BaseInfo=$info; Folder=$folder; Items=@($row)
    }
    Assert-ExportBlocked $request 'cancel' $true
    [IO.File]::AppendAllText($basePath, ' ')
    Assert-ExportBlocked $request 'Base XML changed'
    $request.BaseInfo = $null
    [IO.File]::AppendAllText($sample, "`r`n# Changed after review")
    Assert-ExportBlocked $request 'File or trust changed'

    $stage = 'Hash-only supplemental export with two scripts and one identical copy'
    [IO.File]::WriteAllText($other, "Write-Output 'Second inert test fixture'")
    [IO.File]::Copy($sample,$copy)
    $inputs = Invoke-StudioWorker Scan @($sample, $other, $copy)
    Assert-Integration ($inputs.Rows.Count -eq 3 -and $inputs.Problems.Count -eq 0 -and
        @($inputs.Rows | Where-Object { $_.Choice -eq 'Hash' -and $_.Eligible -and -not $_.Included }).Count -eq 3 -and
        @($inputs.Rows.Fingerprint | Sort-Object -Unique).Count -eq 2) 'Three unchecked paths, two distinct review SHA-256 values'
    foreach ($inputRow in $inputs.Rows) { $inputRow.Included = $true }
    $request.Items = $inputs.Rows
    $hashDir = Invoke-StudioWorker Export $request
    $drafts += Get-CanonicalLocalPath $hashDir
    $hashId = Test-ExportFiles $request $hashDir

    $stage = 'Windows Authenticode and FilePublisher eligibility'
    $signed = $null
    foreach ($file in @('winver.exe','where.exe','cmd.exe')) {
        $path = Join-Path ([Environment]::SystemDirectory) $file
        if (-not [IO.File]::Exists($path)) { continue }
        $candidate = Get-ReviewItem $path
        Write-Host "Checked $file  $($candidate.Status)  $($candidate.Recommended)  $($candidate.Version)"
        if ($candidate.Status -eq 'Valid' -and $candidate.Recommended -eq 'FilePublisher') {
            $signed = $candidate
            break
        }
    }
    Assert-Integration ($null -ne $signed -and -not $signed.Included) 'Verified Windows binary eligible for FilePublisher'
    $signed.Included = $true
    $stage = 'Allow Microsoft audit template without additional files'
    $emptyRequest = [pscustomobject]@{
        Mode='Base'; Template='AllowMicrosoft'; Name='Studio template only'
        BaseId=$null; BaseInfo=$null; Items=@(); Folder=$folder
    }
    $saved = [hashtable]::Synchronized(@{Message=''; Cancel=$false})
    $templateDir = Invoke-StudioWorker Export $emptyRequest $saved
    $drafts += Get-CanonicalLocalPath $templateDir
    $templateId = Test-ExportFiles $emptyRequest $templateDir
    $stage = 'Link the verified new base to a supplemental draft'
    $target = [pscustomobject]@{Folder=$templateDir; PolicyId=$saved.SavedId; XmlSHA256=$saved.SavedHash}
    $linked = Invoke-StudioWorker Link $target
    Assert-Integration ($linked.Id -eq $templateId -and $linked.SHA256 -eq $saved.SavedHash) 'Linked the exact generated base'
    $request.BaseInfo = $linked
    $request.BaseId = $linked.Id
    $request.Name = 'Studio mixed supplemental'
    $request.Items = @($signed) + @($inputs.Rows | Where-Object { $_.Path -ne $copy })
    $stage = 'Mixed FilePublisher and Hash supplemental export with imported XML'
    $mixedDir = Invoke-StudioWorker Export $request
    $drafts += Get-CanonicalLocalPath $mixedDir
    $mixedId = Test-ExportFiles $request $mixedDir
    Assert-Integration ($mixedId -ne $hashId -and $mixedDir -ne $hashDir) 'Fresh identity and folder per export'

    $stage = 'DefaultWindows audit base export and verification'
    $baseRequest = [pscustomobject]@{
        Mode='Base'; Template='DefaultWindows'; Name='Studio audit base'
        BaseId=$null; BaseInfo=$null; Items=$request.Items; Folder=$folder
    }
    $baseDir = Invoke-StudioWorker Export $baseRequest
    $drafts += Get-CanonicalLocalPath $baseDir
    $newId = Test-ExportFiles $baseRequest $baseDir
    Assert-Integration ($newId -notin @($baseId,$hashId,$mixedId,$templateId)) 'Base has a fresh independent identity'
    $stage = 'Temporary test file cleanup'
    $completed = $true
} finally {
    # Do not recursively remove unexpected files, even inside our test directory.
    try {
        $null = Get-CanonicalLocalPath $folder
        foreach ($path in @($sample, $other, $copy, $excluded, $basePath)) { [IO.File]::Delete($path) }
        if ($KeepDrafts -and $completed) {
            Write-Host "Local test drafts retained for review in $folder"
        } else {
            foreach ($dir in $drafts) {
                if ([IO.Path]::GetDirectoryName((Get-CanonicalLocalPath $dir)) -ne $folder) { throw 'Unexpected test output path.' }
                foreach ($name in @('Supplemental.xml','Base.xml','Review.json')) { [IO.File]::Delete((Join-Path $dir $name)) }
                [IO.Directory]::Delete($dir)
            }
            [IO.Directory]::Delete($folder)
        }
    } catch {
        if ($completed) { throw }
        Write-Warning "Incomplete cleanup in $folder. $($_.Exception.Message)"
    }
}
if ($SkipUI) { Write-Host 'Engine integration passed. WPF was skipped.' }
else { Write-Host 'Windows integration and WPF smoke checks passed.' }
Write-Host 'Two base and two supplemental drafts compiled locally. Nothing was signed or installed.'
