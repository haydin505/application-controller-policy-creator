# Windows PowerShell 5.1 or PowerShell 7. These tests use only synthetic data.
# No Windows features, tenant access, admin rights or external test runners required.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')
$script:passed = 0

function Check([string]$Name, [bool]$OK) {
    if (-not $OK) { throw "Failed test - $Name" }
    $script:passed++
}
function Reject([string]$Name, [scriptblock]$Action, [string]$Reason = '.') {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -notmatch $Reason) { throw }
        $script:passed++
        return
    }
    throw "Accepted an invalid input - $Name"
}

function Invoke-TestWorker([string]$Mode,$Payload) {
    $tracker=[hashtable]::Synchronized(@{Message='';Cancel=$false})
    $ps=[PowerShell]::Create()
    try {
        $null=$ps.AddCommand((Join-Path $PSScriptRoot 'Worker.ps1')).AddArgument($Mode).AddArgument($Payload).AddArgument($tracker)
        $handle=$ps.BeginInvoke()
        $results=$ps.EndInvoke($handle)
        if ($ps.HadErrors -or $results.Count -ne 1) { throw 'Unexpected worker response.' }
        return $results[0]
    } finally { $ps.Dispose() }
}
$scan=Invoke-TestWorker 'Scan' @('invalid','also relative')
Check 'Scan worker reports skipped paths' ($scan.Problems.Count -eq 2 -and $scan.Rows.Count -eq 0)

$refresh=Invoke-TestWorker 'Refresh' @('invalid')
Check 'Worker rescan reports unavailable paths' ($refresh.Rows.Count -eq 0 -and $refresh.Problems.Count -eq 1)
Reject 'Rescan cancellation' { Update-ReviewFiles @('unused') @{Cancel=$true} } 'canceled'

$base = [guid]'11111111-1111-1111-1111-111111111111'
$policy = [guid]'22222222-2222-2222-2222-222222222222'
$ns = 'urn:schemas-microsoft-com:sipolicy'
Check 'Braced GUID' ((Get-PolicyGuid "{$base}") -eq $base)
Reject 'Zero ID' { Get-PolicyGuid ([guid]::Empty) } 'PolicyID'
Reject 'Missing ID' { Get-PolicyGuid '' } 'PolicyID'
Reject 'Invalid ID' { Get-PolicyGuid 'invalid' } 'PolicyID'
Reject 'UNC path' { Get-CanonicalLocalPath '\\server\share\app.exe' }
Reject 'Relative path' { Get-CanonicalLocalPath '..\app.exe' }
Reject 'Alternate stream' { Get-CanonicalLocalPath 'C:\Demo.exe:stream' }
Reject 'Wildcard' { Get-CanonicalLocalPath 'C:\*.exe' }
Reject 'Cancelled scan' { Read-Applications @('unused') @{Cancel=$true} } 'canceled'

Check 'Qualified binary' ((Get-ReviewRule Valid .exe Demo.exe 1.2.3.4 $true) -eq 'FilePublisher')
Check 'Qualified library' ((Get-ReviewRule Valid .dll Demo.dll 1.2.3.4 $true) -eq 'FilePublisher')
Check 'Unsigned' ((Get-ReviewRule NotSigned .exe Demo.exe 1.2.3.4 $true) -eq 'Hash')
Check 'Failed verification' ((Get-ReviewRule HashMismatch .exe Demo.exe 1.2.3.4 $true) -eq 'Blocked')
Check 'Unknown status' ((Get-ReviewRule UnknownError .exe Demo.exe 1.2.3.4 $true) -eq 'Blocked')
Check 'Script' ((Get-ReviewRule Valid .ps1 Demo.ps1 1.2.3.4 $true) -eq 'Hash')
Check 'Unsupported key' ((Get-ReviewRule Valid .exe Demo.exe 1.2.3.4 $false) -eq 'Hash')
Check 'Missing metadata' ((Get-ReviewRule Valid .exe '' '' $true) -eq 'Hash')
Check 'Zero version' ((Get-ReviewRule Valid .exe Demo.exe 0.0.0.0 $true) -eq 'Hash')
Check 'Wildcard filename' ((Get-ReviewRule Valid .exe '*.exe' 1.2.3.4 $true) -eq 'Hash')

$baseText = @"
<SiPolicy xmlns="$ns" PolicyType="Base Policy">
  <PolicyID>{$base}</PolicyID><BasePolicyID>{$base}</BasePolicyID>
  <Rules>
    <Rule><Option>Enabled:Allow Supplemental Policies</Option></Rule>
    <Rule><Option>Enabled:UMCI</Option></Rule>
    <Rule><Option>Enabled:Audit Mode</Option></Rule>
    <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
  </Rules>
</SiPolicy>
"@
$path = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($path, $baseText)
    $b = Read-BasePolicy $path
    Check 'Unsigned audit base' ($b.Id -eq $base -and $b.Audit -and -not $b.NeedsSignature)
    [IO.File]::WriteAllText($path, $baseText.Replace('Enabled:Unsigned System Integrity Policy','').Replace('Enabled:Audit Mode',''))
    $b = Read-BasePolicy $path
    Check 'Signed base' ($b.NeedsSignature -and -not $b.Audit)
    [IO.File]::WriteAllText($path, $baseText.Replace('Enabled:UMCI',''))
    Reject 'Kernel only' { Read-BasePolicy $path } 'user-mode'
    [IO.File]::WriteAllText($path, $baseText.Replace('Enabled:Allow Supplemental Policies',''))
    Reject 'Supplementals disabled' { Read-BasePolicy $path } 'does not allow'
    [IO.File]::WriteAllText($path, $baseText.Replace($ns,'urn:unrelated'))
    Reject 'Wrong namespace' { Read-PolicyXml $path } 'policy XML'
    [IO.File]::WriteAllText($path, '<!DOCTYPE SiPolicy>' + $baseText)
    Reject 'DTD denied' { Read-PolicyXml $path }
    [IO.File]::WriteAllText($path, '<SiPolicy>')
    Reject 'Malformed XML' { Read-PolicyXml $path }
    [IO.File]::WriteAllText($path, '')
    Reject 'Empty XML' { Read-PolicyXml $path }
    [IO.File]::WriteAllText($path, 'abc')
    $stream = [IO.File]::OpenRead($path)
    try {
        $stream.Position=2
        Check 'Full review fingerprint' ((Get-StreamFingerprint $stream) -eq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD')
    } finally { $stream.Dispose() }
} finally { [IO.File]::Delete($path) }

# Partial XML fixtures for the scope checker. Windows must validate complete generated policies.
$items = @([pscustomobject]@{ Rule='FilePublisher'; OriginalName='Demo.exe'; Version='1.2.3.4'; Signer='Demo'; CertificateRoots=@('B'*64) },
           [pscustomobject]@{ Rule='Hash'; CodeIntegrityHashes=@('A'*64) })
$draft = @"
<SiPolicy xmlns="$ns" PolicyType="Supplemental Policy">
  <PolicyID>{$policy}</PolicyID><BasePolicyID>{$base}</BasePolicyID>
  <Rules><Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule></Rules>
  <FileRules>
    <Allow ID="H" Hash="$('A'*64)" />
    <FileAttrib ID="F" FileName="Demo.exe" MinimumFileVersion="1.2.3.4" />
  </FileRules>
  <Signers><Signer ID="S"><CertRoot Type="TBS" Value="$('B'*64)" /><CertPublisher Value="Demo"/><FileAttribRef RuleID="F"/></Signer></Signers>
  <SigningScenarios><SigningScenario Value="12"><ProductSigners>
    <AllowedSigners><AllowedSigner SignerId="S"/></AllowedSigners>
    <FileRulesRef><FileRuleRef RuleID="H"/></FileRulesRef>
  </ProductSigners></SigningScenario></SigningScenarios>
</SiPolicy>
"@
Check 'Bound user-mode draft' ((Test-Draft ([xml]$draft) $base $items) -eq $policy)
Reject 'Wrong target ID' { Test-Draft ([xml]$draft) ([guid]::NewGuid()) $items } 'link'
Reject 'Reused base ID' { Test-Draft ([xml]$draft.Replace("$policy","$base")) $base $items } 'link'
Reject 'Base policy output' { Test-Draft ([xml]$draft.Replace('Supplemental Policy','Base Policy')) $base $items } 'link'
Reject 'Empty selection' { Test-Draft ([xml]$draft) $base @() }
foreach ($option in 'Enabled:Managed Installer','Enabled:Intelligent Security Graph Authorization','Disabled:Runtime FilePath Rule Protection') {
    Reject "Extra trust $option" { Test-Draft ([xml]$draft.Replace('Enabled:Unsigned System Integrity Policy',$option)) $base $items } 'options'
}
Reject 'Unapproved signer' { Test-Draft ([xml]$draft) $base @($items[1]) }
Reject 'Unapproved hash' { Test-Draft ([xml]$draft) $base @($items[0]) }
Reject 'Missing hash binding' { Test-Draft ([xml]$draft.Replace('<FileRuleRef RuleID="H"/>','')) $base $items }
Reject 'Driver rule' { Test-Draft ([xml]$draft.Replace('Value="12"','Value="131"')) $base $items } 'driver'
Reject 'Missing hash' { Test-Draft ([xml]$draft.Replace('A'*64,'')) $base $items } 'unrestricted'
Reject 'Wildcard path' { Test-Draft ([xml]$draft.Replace('ID="H" Hash','ID="H" FilePath="*" Hash')) $base $items } 'path'
Reject 'Blanket signer' { Test-Draft ([xml]$draft.Replace('<FileAttribRef RuleID="F"/>','')) $base $items } 'broad'
Reject 'Publisher removed' { Test-Draft ([xml]$draft.Replace('<CertPublisher Value="Demo"/>','')) $base $items } 'broad'
Reject 'Unrelated file' { Test-Draft ([xml]$draft.Replace('Demo.exe','Other.exe')) $base $items } 'identity'
Reject 'Lower minimum version' { Test-Draft ([xml]$draft.Replace('1.2.3.4','1.2.3.3')) $base $items } 'identity'
Reject 'Missing signer' { Test-Draft ([xml]$draft.Replace('SignerId="S"','SignerId="N"')) $base $items } 'signer'
Reject 'Wrong publisher' { Test-Draft ([xml]$draft.Replace('Value="Demo"','Value="Other"')) $base $items } 'signer'
Reject 'Missing file identity' { Test-Draft ([xml]$draft.Replace('RuleID="F"','RuleID="N"')) $base $items } 'identity'
Reject 'Deny rule' { Test-Draft ([xml]$draft.Replace('<FileRules>','<FileRules><Deny ID="D"/>')) $base $items } 'deny'
Check 'Trim name' ((Get-PolicyName '  Design 01  ') -eq 'Design 01')
Reject 'Policy name with path separator' { Get-PolicyName 'bad/name' }
Reject 'Overlong name' { Get-PolicyName ('x'*81) }
Reject 'Blank policy name' { Get-PolicyName ' ' }
Check 'Version component overflow' ((Get-ReviewRule Valid .dll Demo.dll 65536.0.0.0 $true) -eq 'Hash')
Check 'Blank original name' ((Get-ReviewRule Valid .exe '  ' 1.2.3.4 $true) -eq 'Hash')
Check 'Invalid filename delimiter' ((Get-ReviewRule Valid .exe 'foo|bar' 1.2.3.4 $true) -eq 'Hash')
$second = [pscustomobject]@{Rule='Hash'; CodeIntegrityHashes=@('C'*64)}
Reject 'Missing second file' { Test-Draft ([xml]$draft) $base ($items + $second) } 'coverage'
Check 'Identical builds can share a rule' ((Test-Draft ([xml]$draft) $base ($items + $items[1])) -eq $policy)
Reject 'Unrelated hash' { Test-Draft ([xml]$draft.Replace('A'*64,'B'*64)) $base $items } 'allow'
Reject 'Empty CI list' { Test-Draft ([xml]$draft) $base @([pscustomobject]@{Rule='Hash'; CodeIntegrityHashes=@()}) } 'missing'
Reject 'Invalid rule choice' { Test-Draft ([xml]$draft) $base @([pscustomobject]@{Rule='Blocked'}) } 'choice'
Reject 'Repeated PolicyID' { Test-Draft ([xml]$draft.Replace('<PolicyID>',"<PolicyID>{$policy}</PolicyID><PolicyID>")) $base $items } 'exactly'
Reject 'Repeated rule ID' { Test-Draft ([xml]$draft.Replace('ID="F"','ID="H"')) $base $items } 'duplicate'
Reject 'Empty rule ID' { Test-Draft ([xml]$draft.Replace('ID="H"','ID=""')) $base $items } 'empty'
Reject 'Missing signer root' { Test-Draft ([xml]$draft.Replace('B'*64,'')) $base $items } 'broad'
Reject 'Different root, same publisher' { Test-Draft ([xml]$draft.Replace('B'*64,'D'*64)) $base $items } 'signer'
Reject 'Well-known root' { Test-Draft ([xml]$draft.Replace('"TBS"','"Wellknown"')) $base $items } 'broad'
Reject 'Unrecognized CI signer' { Test-Draft ([xml]$draft.Replace('</SiPolicy>','<CiSigners><CiSigner SignerId="Q"/></CiSigners></SiPolicy>')) $base $items } 'signer'
Reject 'Wrong scenario' { Test-Draft ([xml]$draft.Replace('Value="12"','')) $base $items } 'driver'
Reject 'Package rule' { Test-Draft ([xml]$draft.Replace('ID="H"','ID="H" PackageFamilyName="*"')) $base $items } 'package'
Reject 'Invalid namespace' { Test-Draft ([xml]$draft.Replace('<Allow ','<Allow xmlns="other" ')) $base $items } 'namespace'
$two=$draft.Replace('</FileRules>',('<Allow ID="H2" Hash="'+('C'*64)+'"/></FileRules>'))
Reject 'Unused rule' { Test-Draft ([xml]$two) $base ($items + $second) } 'coverage'
$two=$two.Replace('</FileRulesRef>','<FileRuleRef RuleID="H2"/></FileRulesRef>')
Check 'Both hashes present' ((Test-Draft ([xml]$two) $base ($items + $second)) -eq $policy)
Reject 'Duplicated reference hides omission' { Test-Draft ([xml]$two.Replace('RuleID="H2"','RuleID="H"')) $base ($items + $second) } 'coverage'

$hashOnly=[xml]$draft
foreach ($node in $hashOnly.SelectNodes("//*[local-name()='FileAttrib' or local-name()='Signers' or local-name()='AllowedSigners']")) {
    $null=$node.ParentNode.RemoveChild($node)
}
Check 'Hash only' ((Test-Draft $hashOnly $base @($items[1])) -eq $policy)
$publisherOnly=[xml]$draft
foreach ($node in $publisherOnly.SelectNodes("//*[local-name()='Allow' or local-name()='FileRulesRef']")) {
    $null=$node.ParentNode.RemoveChild($node)
}
Check 'Publisher only' ((Test-Draft $publisherOnly $base @($items[0])) -eq $policy)
Check 'Manual ID recorded' ((Get-BaseSource ([pscustomobject]@{BaseInfo=$null}) $base).Kind -eq 'Manual')

Reject 'Legacy policy identifier' { Test-Draft ([xml]$draft.Replace('<FileRules>','<PolicyTypeID/><FileRules>')) $base $items } 'legacy'
Reject 'Base policy option 17' { Test-Draft ([xml]$draft.Replace('<FileRules>','<Rules><Rule><Option>Enabled:Allow Supplemental Policies</Option></Rule></Rules><FileRules>')) $base $items } 'base-only'
Reject 'Alternative identity' { Test-Draft ([xml]$draft.Replace('ID="F" FileName','ID="F" InternalName="*" FileName')) $base $items } 'identity'

& {
    $calls=[Collections.Generic.List[string]]::new()
    function Invoke-RuleCreation($Path,$Choice) {
        $calls.Add($Choice)
        if ($Path -eq 'fail') { throw 'unrelated error' }
        if ($calls.Count -eq 1 -or $Path -eq 'repeat') {
            'Incomplete result'
            throw [Collections.Generic.KeyNotFoundException]::new('missing key')
        }
        [pscustomobject]@{UserMode=$false}
        [pscustomobject]@{UserMode=$true}
    }
    $rules=@(Get-FileRules 'synthetic' 'Hash')
    Check 'One clean retry, same level and no kernel rules' ($rules.Count -eq 1 -and $rules[0].UserMode -and ($calls -join ',') -eq 'Hash,Hash')
    Reject 'Second missing-key error stops' { Get-FileRules 'repeat' 'Hash' } 'missing key'
    Reject 'Other errors stop immediately' { Get-FileRules 'fail' 'FilePublisher' } 'unrelated'
    Check 'Retries limited to missing key' ($calls.Count -eq 5)
}

# Simulate the platform boundary in a child scope. Everything from digest generation
# through staging, XML and receipt checks, file moves and cleanup uses real local IO.
& {
    function Get-CanonicalLocalPath([string]$Path) { [IO.Path]::GetFullPath($Path) }
    function Initialize-ConfigCI {}
    function Get-ReviewItem([string]$Path) {
        $signed=$Path.EndsWith('.exe')
        $status=if ($signed) { 'Valid' } else { 'NotSigned' }
        $choice=if ($signed) { 'FilePublisher' } else { 'Hash' }
        $name=[IO.Path]::GetFileName($Path)
        [pscustomobject]@{
            Name=$name; Path=$Path; Fingerprint=(Get-FileHash -LiteralPath $Path).Hash
            Included=$true; Eligible=$true; Signer=$(if ($signed) { 'Demo' } else { 'Unsigned' })
            Status=$status; Thumbprint=$(if ($signed) { 'D'*40 } else { '' })
            OriginalName=$(if ($signed) { $name } else { '' })
            Version=$(if ($signed) { '1.2.3.4' } else { '' }); Choices=@($choice); Choice=$choice
        }
    }
    function Get-FileRules([string]$Path,[string]$Choice) { $Choice }
    function Write-RulePolicy([string]$Xml,[object[]]$Rules) {
        if ($Rules.Count -eq 1 -and $Rules[0] -eq 'Hash') {
            [IO.File]::WriteAllText($Xml,"<SiPolicy xmlns='$ns'><FileRules><Allow Hash='$('A'*64)'/></FileRules></SiPolicy>")
        } elseif ($Rules.Count -eq 1 -and $Rules[0] -eq 'FilePublisher') {
            [IO.File]::WriteAllText($Xml,"<SiPolicy xmlns='$ns'><Signers><Signer><CertRoot Type='TBS' Value='$('B'*64)'/></Signer></Signers></SiPolicy>")
        } else { [IO.File]::WriteAllText($Xml,$draft) }
    }
    function Set-DraftIdentity([string]$Xml,[guid]$BaseId,[string]$Name) {
        if ($mode -eq 'wrongName') { $Name='Unexpected name' }
        $setting='  <Settings><Setting Provider="PolicyInfo" Key="Information" ValueName="Name"><Value><String>' + $Name + '</String></Value></Setting></Settings>'
        $updated=[IO.File]::ReadAllText($Xml).Replace('</SiPolicy>',$setting+'</SiPolicy>')
        $sample=[xml]$updated.Replace('Enabled:Unsigned System Integrity Policy','Enabled:Managed Installer')
        $sample.SiPolicy.BasePolicyID=$BaseId.ToString('B')
        $sample.Save($Xml)
    }
    function Invoke-DraftCompilation([string]$Xml,[string]$Binary) {
        if ($mode -eq 'empty') { return }
        if ($mode -eq 'cancel') { $tracker.Cancel=$true }
        if ($mode -eq 'changeBase') { [IO.File]::AppendAllText($baseFile,' ') }
        [IO.File]::WriteAllText($Binary,'Synthetic compilation result')
    }
    $folder=Join-Path ([IO.Path]::GetTempPath()) ('StudioFixtures-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($folder)
    $baseFile=Join-Path $folder 'Base.xml'
    $signedFile=Join-Path $folder 'Demo.exe'
    $scriptFile=Join-Path $folder 'Test.ps1'
    $tracker=@{Cancel=$false; Message=''}
    $dest=$null
    try {
        [IO.File]::WriteAllText($baseFile,$baseText.Replace('<Rules>',"<PolicyID>{$base}</PolicyID><Rules>"))
        Reject 'Repeated base ID' { Read-BasePolicy $baseFile } 'exactly'
        [IO.File]::WriteAllText($baseFile,$baseText.Replace('<Option>Enabled:UMCI','<Option xmlns="other">Enabled:UMCI'))
        Reject 'Foreign namespace option' { Read-BasePolicy $baseFile } 'user-mode'
        [IO.File]::WriteAllText($baseFile,$baseText.Replace('<Option>Enabled:UMCI</Option>','<Other><Option>Enabled:UMCI</Option></Other>'))
        Reject 'Nested option' { Read-BasePolicy $baseFile } 'user-mode'
        [IO.File]::WriteAllText($baseFile,$baseText)
        [IO.File]::WriteAllText($signedFile,'Not a real executable')
        [IO.File]::WriteAllText($scriptFile,'# inert test fixture')
        $drop=Read-PolicyInputs @($signedFile,$baseFile,$scriptFile) $tracker
        Check 'Mixed drop imports exactly one base' ($drop.BaseInfo.Id -eq $base -and $drop.BaseInfo.Path -eq $baseFile)
        Check 'Mixed drop only scans application inputs' ($drop.Rows.Count -eq 2 -and $drop.Problems.Count -eq 0)
        $onlyBase=Read-PolicyInputs @($baseFile) $tracker
        Check 'Drop base before files' ($onlyBase.Rows.Count -eq 0 -and $onlyBase.BaseInfo.Id -eq $base)
        $folderScan=Read-PolicyInputs @($folder) $tracker
        Check 'Folder scan ignores contained XML' ($null -eq $folderScan.BaseInfo -and $folderScan.Rows.Count -eq 2)
        $overlap=Read-PolicyInputs @($signedFile,$folder,$scriptFile) $tracker
        Check 'Unique candidate progress' ($overlap.Rows.Count -eq 2 -and $tracker.Message -match 'Checking 2 of 2')
        $refreshed=Update-ReviewFiles @($folder,$signedFile,(Join-Path $folder 'missing.exe')) $tracker
        Check 'Rescan never expands replacement folders' ($refreshed.Rows.Count -eq 1 -and $refreshed.Problems.Count -eq 2)
        $other=Join-Path $folder 'Other.XML'
        try {
            [IO.File]::WriteAllText($other,'<unrelated/>')
            Reject 'Ambiguous drop' { Read-PolicyInputs @($baseFile,$signedFile,$other) $tracker } 'just one'
            Reject 'Invalid XML prevents partial import' { Read-PolicyInputs @($signedFile,$other) $tracker } 'Cannot use'
            Reject 'Cancel mixed drop' { Read-PolicyInputs @($signedFile,$baseFile) @{Cancel=$true} } 'canceled'
        } finally { [IO.File]::Delete($other) }
        $req=[pscustomobject]@{ BaseId=$base; Name='Fixtures'; Folder=$folder; BaseInfo=(Read-BasePolicy $baseFile)
            Items=@((Get-ReviewItem $signedFile),(Get-ReviewItem $scriptFile)) }
        Check 'Base digest' ($req.BaseInfo.SHA256 -eq (Get-FileHash -LiteralPath $baseFile).Hash)
        $req.Items[0].Thumbprint='changed'
        Reject 'Changed signer' { Export-PolicyDraft $req $tracker } 'trust changed'
        $req.Items[0].Thumbprint='D'*40
        $req.Items[0].Included=$false
        Reject 'Unchecked file' { Export-PolicyDraft $req $tracker } 'checked'
        $req.Items[0].Included=$true
        [IO.File]::AppendAllText($scriptFile,' ')
        Reject 'Changed input' { Export-PolicyDraft $req $tracker } 'File or trust changed'
        $req.Items[1]=Get-ReviewItem $scriptFile
        $mode='empty'
        Reject 'Missing compile result' { Export-PolicyDraft $req $tracker } 'compiled'
        $mode='cancel'
        Reject 'Cancel before publication' { Export-PolicyDraft $req $tracker } 'canceled'
        $tracker.Cancel=$false
        $mode='changeBase'
        Reject 'Base changed during export' { Export-PolicyDraft $req $tracker } 'Base XML changed'
        Check 'No incomplete output' ([IO.Directory]::GetDirectories($folder).Length -eq 0)
        $req.BaseInfo=Read-BasePolicy $baseFile
        $mode='wrongName'
        Reject 'No publication of a mismatched receipt' { Export-PolicyDraft $req $tracker } 'policy name'
        Check 'Discarded mismatched pair' ([IO.Directory]::GetDirectories($folder).Length -eq 0)
        $mode='success'
        $dest=Export-PolicyDraft $req $tracker
        Check 'Exactly two outputs' ([IO.Directory]::GetFileSystemEntries($dest).Length -eq 2)
        $newRequest=[pscustomobject]@{Mode='Base';Template='DefaultWindows';Name='Base under review'
            BaseId=$base;BaseInfo=$null;Items=@();Folder=$folder}
        Reject 'No stale target on a base' { Export-PolicyDraft $newRequest $tracker } 'existing base'
        $newRequest.BaseId=$null
        $verify=Join-Path $PSScriptRoot 'Test-DraftFolder.ps1'
        $lastId=$null
        foreach ($templateKey in 'DefaultWindows','AllowMicrosoft') {
            $newRequest.Template=$templateKey
            if ($templateKey -eq 'AllowMicrosoft') { $newRequest.Items=$req.Items }
            $saved=Export-PolicyDraft $newRequest $tracker
            try {
                $proof=Invoke-TestWorker 'Verify' $saved
                Check 'Base receipt matches XML' ($proof.PolicyType -eq 'Base Policy' -and $proof.Name -eq $newRequest.Name -and
                    $proof.FileCount -eq $newRequest.Items.Count -and $proof.PolicyID -eq $proof.BasePolicyID -and $proof.PolicyID -ne $lastId)
                $lastId=$proof.PolicyID
                $link=[pscustomobject]@{Folder=$saved; PolicyId=$tracker.SavedId; XmlSHA256=$tracker.SavedHash}
                $tested=Invoke-TestWorker 'Link' $link
                Check 'Independent base ID and checksum' ($tested.SHA256 -eq $link.XmlSHA256 -and $link.PolicyId -eq $proof.PolicyID)
                $childRequest=[pscustomobject]@{Mode='Supplemental'; Name='Linked apps'; Folder=$folder
                    BaseId=$tested.Id; BaseInfo=$tested; Items=$req.Items}
                $child=Export-PolicyDraft $childRequest $tracker
                try {
                    $extended=Invoke-TestWorker 'Verify' $child
                    Check 'Linked pair keeps the generated base ID' ($extended.BasePolicyID -eq $proof.PolicyID -and
                        $extended.PolicyID -ne $tested.Id -and $extended.FileCount -eq $req.Items.Count)
                    $childReceipt=[IO.File]::ReadAllText((Join-Path $child 'Review.json')) | ConvertFrom-Json
                    Check 'Linked receipt pins the generated XML' ($childReceipt.BaseSource.SHA256 -eq $proof.XmlSHA256)
                } finally {
                    foreach ($f in 'Supplemental.xml','Review.json') { [IO.File]::Delete((Join-Path $child $f)) }
                    [IO.Directory]::Delete($child)
                }
                $link.XmlSHA256='0'*64
                Reject 'Link refuses replacement after export' { Invoke-TestWorker 'Link' $link } 'checksum'
                Check 'Generated XML imports for supplemental draft' ($tested.Id -eq $proof.PolicyID -and $tested.Audit)
                [IO.File]::WriteAllText((Join-Path $saved 'Supplemental.xml'),'invalid')
                Reject 'Ambiguous draft folder' { & $verify $saved } 'Ambiguous'
                [IO.File]::Delete((Join-Path $saved 'Supplemental.xml'))
                $json=Join-Path $saved 'Review.json'
                $text=[IO.File]::ReadAllText($json)
                [IO.File]::WriteAllText($json,$text.Replace((Get-BaseTemplate $templateKey).SHA256,'0'*64))
                Reject 'Tampered template fingerprint' { & $verify $saved } 'provenance'
            } finally {
                foreach ($f in 'Base.xml','Supplemental.xml','Review.json') { [IO.File]::Delete((Join-Path $saved $f)) }
                [IO.Directory]::Delete($saved)
            }
        }
        $xmlFile=Join-Path $dest 'Supplemental.xml'
        $receiptFile=Join-Path $dest 'Review.json'
        Check 'Only the unsigned supplemental option remains' ((Read-PolicyXml $xmlFile).SiPolicy.Rules.Rule.Option -ceq 'Enabled:Unsigned System Integrity Policy')
        $record=[IO.File]::ReadAllText($receiptFile) | ConvertFrom-Json
        Check 'Receipt preserves source' ($record.BaseSource.Kind -eq 'XML' -and $record.BaseSource.SHA256 -eq $req.BaseInfo.SHA256)
        Check 'Receipt binds signer root' ($record.Files[0].CertificateRoots[0] -eq ('B'*64))
        Check 'Different review and CI hashes' ($record.Files[1].CodeIntegrityHashes[0] -eq ('A'*64) -and
            $record.Files[1].ReviewSHA256 -eq $req.Items[1].Fingerprint -and $record.Files[1].ReviewSHA256 -ne ('A'*64))
        $verify=Join-Path $PSScriptRoot 'Test-DraftFolder.ps1'
        $verified=& $verify $dest -ExpectedBaseId $base -ExpectedXmlSHA256 (Get-FileHash -LiteralPath $xmlFile).Hash
        $workerResult=Invoke-TestWorker 'Verify' $dest
        $link=[pscustomobject]@{Folder=$dest;PolicyId=$base;XmlSHA256=$record.XmlSHA256}
        Reject 'Cannot start a supplemental from a supplemental' { Invoke-TestWorker 'Link' $link } 'saved base'
        Check 'Background receipt verification' ($workerResult.XmlSHA256 -eq $record.XmlSHA256)
        Check 'Verify exported draft' ($verified.FileCount -eq 2 -and $verified.PolicyID -eq $policy)
        Reject 'Independent target mismatch' { & $verify $dest -ExpectedBaseId $policy } 'target'
        Reject 'Independent digest mismatch' { & $verify $dest -ExpectedXmlSHA256 ('B'*64) } 'checksum'
        [IO.File]::AppendAllText($xmlFile,' ')
        Reject 'Modified XML' { & $verify $dest } 'checksum'
    } finally {
        if ($dest) {
            foreach ($file in 'Review.json','Supplemental.xml') { [IO.File]::Delete((Join-Path $dest $file)) }
            [IO.Directory]::Delete($dest)
        }
        foreach ($file in $scriptFile,$signedFile,$baseFile) { [IO.File]::Delete($file) }
        [IO.Directory]::Delete($folder)
    }
}

. (Join-Path $PSScriptRoot 'Tests-Base.ps1')

$script:passed += & (Join-Path $PSScriptRoot 'Tests-Receipt.ps1')
Write-Host "$script:passed local checks passed. Windows integration still requires a separate test."
