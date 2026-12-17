#requires -Version 5.1
# On an isolated Windows 11 PC: powershell.exe -NoProfile -STA -File .\Test-Windows.ps1
# Reads Windows binary metadata and an inert test script. Never executes the inputs.
[CmdletBinding()]
param([switch]$SkipUI, [switch]$KeepDrafts)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
    -not [Environment]::Is64BitProcess) {
    throw 'Run in 64-bit Windows PowerShell 5.1 on an isolated Windows 11 test PC.'
}
$os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
if ($os.InstallationType -ne 'Client' -or [int]$os.CurrentBuildNumber -lt 22000) {
    throw 'This check targets a Windows 11 test PC.'
}
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use a standard, non-elevated Windows PowerShell session.'
}

& (Join-Path $PSScriptRoot 'Tests.ps1')
if ($SkipUI) { Write-Host 'WPF smoke check skipped by request.' }
else {
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        throw 'Start powershell.exe with -STA for the WPF smoke check.'
    }
    & (Join-Path $PSScriptRoot 'Studio.ps1') -SmokeTest
}
. (Join-Path $PSScriptRoot 'Engine.ps1')
Import-Module (Join-Path $PSHOME 'Modules\ConfigCI\ConfigCI.psd1') -ErrorAction Stop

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
    $xmlPath = Join-Path $Folder 'Supplemental.xml'
    $jsonPath = Join-Path $Folder 'Review.json'
    Assert-Integration ([IO.File]::Exists($xmlPath) -and [IO.File]::Exists($jsonPath) -and
        [IO.Directory]::GetFileSystemEntries($Folder).Length -eq 2) 'Exactly two files, no compiled policy retained'
    $verified = & (Join-Path $PSScriptRoot 'Test-DraftFolder.ps1') -Folder $Folder -ExpectedBaseId $Request.BaseId
    Assert-Integration ($verified.FileCount -eq $Request.Items.Count) 'Saved draft matches receipt'
    $xml = Read-PolicyXml $xmlPath
    $root = $xml.DocumentElement
    $receipt = [IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json
    $id = Get-PolicyGuid $root.PolicyID
    Assert-Integration ($root.GetAttribute('PolicyType') -eq 'Supplemental Policy' -and
        $id -ne $Request.BaseId -and (Get-PolicyGuid $root.BasePolicyID) -eq $Request.BaseId -and
        (Get-PolicyGuid $receipt.PolicyID) -eq $id -and (Get-PolicyGuid $receipt.BasePolicyID) -eq $Request.BaseId -and
        $receipt.Name -eq $Request.Name -and $receipt.XmlSHA256 -eq (Get-FileHash -LiteralPath $xmlPath -Algorithm SHA256).Hash
    ) 'Supplemental link, name, IDs and XML checksum agree'
    if ($null -eq $Request.BaseInfo) {
        Assert-Integration ($receipt.BaseSource.Kind -eq 'Manual') 'Manual base identified'
    } else {
        Assert-Integration ($receipt.BaseSource.Kind -eq 'XML' -and $receipt.BaseSource.SHA256 -eq $Request.BaseInfo.SHA256) 'Imported base identified'
    }

    $ns = [Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('c','urn:schemas-microsoft-com:sipolicy')
    $hashes = @($root.SelectNodes('c:FileRules/c:Allow',$ns) | ForEach-Object { $_.GetAttribute('Hash') } | Sort-Object -Unique)
    $userRules = "c:SigningScenarios/c:SigningScenario[@Value='12']/c:ProductSigners"
    $outsideUser = "c:SigningScenarios/c:SigningScenario[not(@Value='12')]"
    Assert-Integration ($hashes.Count -gt 0 -and $root.SelectNodes("$userRules/c:FileRulesRef/c:FileRuleRef",$ns).Count -gt 0 -and
        -not $root.SelectSingleNode("$outsideUser//c:AllowedSigner | $outsideUser//c:FileRuleRef",$ns) -and
        -not $root.SelectSingleNode('.//c:Deny | .//*[@FilePath] | .//c:DeniedSigner',$ns)) 'User-mode rules without driver, deny or path rules'
    if ($Request.Items.Count -eq 1) {
        Assert-Integration (-not $root.SelectSingleNode('.//c:AllowedSigner | .//c:Signer',$ns)) 'Hash-only draft has no signers'
    }
    Assert-Integration ($receipt.Files.Count -eq $Request.Items.Count) 'Only the selected entries appear in the receipt'
    foreach ($item in $Request.Items) {
        $match = @($receipt.Files | Where-Object { $_.Path -eq $item.Path })
        Assert-Integration ($match.Count -eq 1 -and $match[0].Rule -eq $item.Choice -and
            $match[0].Status -eq $item.Status -and $match[0].ReviewSHA256 -eq $item.Fingerprint -and
            $match[0].ReviewSHA256 -eq (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash) "Reviewed file $($item.Name)"
        if ($item.Choice -eq 'Hash') {
            # Both test cases have exactly one Hash selection.
            $expected = @($match[0].CodeIntegrityHashes | Sort-Object -Unique)
            Assert-Integration (-not (Compare-Object $hashes $expected)) 'Receipt CI hashes match the XML'
        } else {
            $attr = @($root.SelectNodes('c:FileRules/c:FileAttrib',$ns) | Where-Object {
                $_.GetAttribute('FileName') -eq $item.OriginalName -and $_.GetAttribute('MinimumFileVersion') -eq $item.Version
            })
            Assert-Integration ($attr.Count -gt 0 -and $root.SelectNodes("$userRules/c:AllowedSigners/c:AllowedSigner",$ns).Count -gt 0 -and
                $match[0].Signer -eq $item.Signer -and $match[0].CertificateThumbprint -eq $item.Thumbprint -and
                $match[0].CodeIntegrityHashes.Count -eq 0) 'FilePublisher identity, minimum version and signer'
        }
    }
    return $id
}

$temp = Get-CanonicalLocalPath ([IO.Path]::GetTempPath())
$folder = Join-Path $temp ('PolicyStudio-Test-' + [guid]::NewGuid().ToString('N'))
$sample = Join-Path $folder 'Unsigned.ps1'
$excluded = Join-Path $folder 'Excluded.txt'
$basePath = Join-Path $folder 'Base.xml'
$drafts = @()
$completed = $false
$null = New-Item -Path $folder -ItemType Directory
try {
    [IO.File]::WriteAllText($sample, "Write-Output 'Inert test fixture'")
    [IO.File]::WriteAllText($excluded, 'Unsupported fixture')
    $tracker = @{ Cancel=$false; Message='' }
    $scan = Read-Applications @($folder, $sample, $excluded) $tracker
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
    $drop = & (Join-Path $PSScriptRoot 'Worker.ps1') -Mode Scan -Payload @($sample,$basePath) -Tracker $tracker
    Assert-Integration ($drop.Rows.Count -eq 1 -and $drop.Rows[0].Path -eq $sample -and
        -not $drop.Rows[0].Included -and $drop.Problems.Count -eq 0) 'Mixed drop keeps the unsigned file unchecked'
    $info = $drop.BaseInfo
    Assert-Integration ($info.Id -eq $baseId -and $info.Audit -and -not $info.NeedsSignature -and
        $info.SHA256 -eq (Get-FileHash -LiteralPath $basePath -Algorithm SHA256).Hash) 'Synthetic base XML imported'
    $request = [pscustomobject]@{ Name='Studio integration'; BaseId=$baseId; BaseInfo=$info; Folder=$folder; Items=@($row) }
    Assert-ExportBlocked $request 'cancel' $true
    [IO.File]::AppendAllText($basePath, ' ')
    Assert-ExportBlocked $request 'Base XML changed'
    $request.BaseInfo = $null
    [IO.File]::AppendAllText($sample, "`r`n# Changed after review")
    Assert-ExportBlocked $request 'File or trust changed'

    $row = Get-ReviewItem $sample
    $row.Included = $true
    $request.Items = @($row)
    $hashDir = Export-PolicyDraft $request $tracker
    $drafts += Get-CanonicalLocalPath $hashDir
    $hashId = Test-ExportFiles $request $hashDir

    $signed = $null
    foreach ($file in @('winver.exe','where.exe','cmd.exe')) {
        $path = Join-Path ([Environment]::SystemDirectory) $file
        if (-not [IO.File]::Exists($path)) { continue }
        $candidate = Get-ReviewItem $path
        if ($candidate.Status -eq 'Valid' -and $candidate.Recommended -eq 'FilePublisher') {
            $signed = $candidate
            break
        }
    }
    Assert-Integration ($null -ne $signed -and -not $signed.Included) 'Verified Windows binary eligible for FilePublisher'
    $signed.Included = $true
    $request.BaseInfo = Read-BasePolicy $basePath
    $request.Items = @($signed, $row)
    $mixedDir = Export-PolicyDraft $request $tracker
    $drafts += Get-CanonicalLocalPath $mixedDir
    $mixedId = Test-ExportFiles $request $mixedDir
    Assert-Integration ($mixedId -ne $hashId -and $mixedDir -ne $hashDir) 'Fresh identity and folder per export'
    $completed = $true
} finally {
    # Do not recursively remove unexpected files, even inside our test directory.
    try {
        $null = Get-CanonicalLocalPath $folder
        foreach ($path in @($sample, $excluded, $basePath)) { [IO.File]::Delete($path) }
        if ($KeepDrafts -and $completed) {
            Write-Host "Local test drafts retained for review in $folder"
        } else {
            foreach ($dir in $drafts) {
                if ([IO.Path]::GetDirectoryName((Get-CanonicalLocalPath $dir)) -ne $folder) { throw 'Unexpected test output path.' }
                foreach ($name in @('Supplemental.xml','Review.json')) { [IO.File]::Delete((Join-Path $dir $name)) }
                [IO.Directory]::Delete($dir)
            }
            [IO.Directory]::Delete($folder)
        }
    } catch {
        if ($completed) { throw }
        Write-Warning "Incomplete cleanup in $folder. $($_.Exception.Message)"
    }
}
Write-Host 'Windows integration checks passed. Nothing was signed or installed.'
