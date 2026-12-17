#requires -Version 5.1
# Portable verification tests. Only the two test output files exist. Paths in
# the receipt are fictional and must never be resolved or opened by the reader.
$ErrorActionPreference='Stop'
$script:checks=0
$verify=Join-Path $PSScriptRoot 'Test-DraftFolder.ps1'
$dir=Join-Path ([IO.Path]::GetTempPath()) ('ReceiptTest-'+[guid]::NewGuid().ToString('N'))
$xmlFile=Join-Path $dir 'Supplemental.xml'
$jsonFile=Join-Path $dir 'Review.json'
$baseId='11111111-1111-1111-1111-111111111111'
$policyId='22222222-2222-2222-2222-222222222222'
$xml=@"
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Supplemental Policy">
  <PolicyID>{$policyId}</PolicyID><BasePolicyID>{$baseId}</BasePolicyID>
  <Rules><Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule></Rules>
  <FileRules><Allow ID="H" Hash="$('A'*64)" />
    <FileAttrib ID="F" FileName="Example.exe" MinimumFileVersion="1.0.0.0"/></FileRules>
  <Signers><Signer ID="S"><CertRoot Type="TBS" Value="$('B'*64)"/>
    <CertPublisher Value="Example"/><FileAttribRef RuleID="F"/></Signer></Signers>
  <SigningScenarios><SigningScenario Value="12"><ProductSigners>
    <AllowedSigners><AllowedSigner SignerId="S"/></AllowedSigners>
    <FileRulesRef><FileRuleRef RuleID="H"/></FileRulesRef>
  </ProductSigners></SigningScenario></SigningScenarios>
  <CiSigners><CiSigner SignerId="S"/></CiSigners>
  <Settings><Setting Provider="PolicyInfo" Key="Information" ValueName="Name"><Value><String>Example</String></Value></Setting></Settings>
</SiPolicy>
"@
function New-ReceiptFixture {
    [ordered]@{
        FormatVersion=1; Name='Example'; Scope='Unsigned user-mode draft. Review before use.'
        BasePolicyID=$baseId; PolicyID=$policyId; BaseSource=@{Kind='Manual'}
        CreatedUTC='2025-02-18T12:30:00.1234567Z'; XmlSHA256=$digest
        Files=@(
            @{Path='C:\Example\Tool.ps1'; Rule='Hash'; Signer='Unsigned'; Status='NotSigned'
              OriginalName=''; Version=''; CertificateThumbprint=''; ReviewSHA256=('D'*64)
              CodeIntegrityHashes=@('A'*64); CertificateRoots=@()}
            @{Path='D:\Fictional\Example.exe'; Rule='FilePublisher'; Signer='Example'; Status='Valid'
              OriginalName='Example.exe'; Version='1.0.0.0'; CertificateThumbprint=('C'*40)
              ReviewSHA256=('E'*64); CodeIntegrityHashes=@(); CertificateRoots=@('B'*64)}
        )
    }
}
function Test-ReceiptJson([string]$Label,[string]$Text,[string]$ErrorPattern='') {
    [IO.File]::WriteAllText($jsonFile,$Text,[Text.UTF8Encoding]::new($true))
    try { $result=& $verify $dir -ExpectedBaseId $baseId -ExpectedXmlSHA256 $digest }
    catch {
        if (-not $ErrorPattern -or $_.Exception.Message -notmatch $ErrorPattern) {
            throw "Unexpected failure in $Label. $($_.Exception.Message)"
        }
        $script:checks++
        return
    }
    if ($ErrorPattern) { throw "Invalid receipt accepted in $Label." }
    if ($result.FileCount -ne 2 -or $result.PolicyID -ne [guid]$policyId) { throw "Wrong result in $Label." }
    $script:checks++
}
function Test-ReceiptCase([string]$Label,[scriptblock]$Change,[string]$ErrorPattern='') {
    $r=New-ReceiptFixture
    & $Change
    Test-ReceiptJson $Label ($r | ConvertTo-Json -Depth 6) $ErrorPattern
}

$null=[IO.Directory]::CreateDirectory($dir)
try {
    [IO.File]::WriteAllText($xmlFile,$xml)
    $digest=(Get-FileHash -LiteralPath $xmlFile -Algorithm SHA256).Hash
    Test-ReceiptCase 'Mixed draft with BOM' {}
    Test-ReceiptCase 'Substituted name' { $r.Name='Example 2' } 'policy name'
    Test-ReceiptCase 'Base XML unavailable locally' {
        $r.BaseSource=@{Kind='XML';Path='D:\Fictional\Base.xml';Audit=$true;NeedsSignature=$false;SHA256=('F'*64)}
    }
    Test-ReceiptCase 'Hash without version resources' { $r.Files[0].Path='C:\Example\Tool.dll'; $r.Files[0].Version='0.0.0.0' }
    Test-ReceiptCase 'Valid signature pinned by hash' {
        $r.Files[0].Status='Valid'; $r.Files[0].Signer='Example'; $r.Files[0].CertificateThumbprint='C'*40
    }
    Test-ReceiptCase 'Invalid time' { $r.CreatedUTC='2025-02-30T00:00:00.0000000Z' } 'timestamp'
    Test-ReceiptCase 'Format number as text' { $r.FormatVersion='1' } 'version'
    Test-ReceiptCase 'Extra provenance field' { $r.BaseSource.Audit=$true } 'structure'
    Test-ReceiptCase 'Invalid signing flag' {
        $r.BaseSource=@{Kind='XML';Path='C:\Base.xml';Audit=$true;NeedsSignature='false';SHA256=('F'*64)}
    } 'provenance'
    Test-ReceiptCase 'Invalid source digest' {
        $r.BaseSource=@{Kind='XML';Path='C:\Base.xml';Audit=$true;NeedsSignature=$false;SHA256='123'}
    } 'provenance'
    Test-ReceiptCase 'Empty file list' { $r.Files=@() } 'file list'
    Test-ReceiptCase 'Path collision' { $r.Files[1].Path='c:\EXAMPLE\tool.PS1' } 'duplicate file'
    Test-ReceiptCase 'Relative path' { $r.Files[0].Path='..\Tool.ps1' } 'source path'
    Test-ReceiptCase 'Remote path' { $r.Files[0].Path='\\server\share\Tool.ps1' } 'source path'
    Test-ReceiptCase 'Malformed review digest' { $r.Files[0].ReviewSHA256='A'*40 } 'fingerprint'
    Test-ReceiptCase 'Failed signature' { $r.Files[0].Status='HashMismatch' } 'signature'
    Test-ReceiptCase 'Unsigned signer mismatch' { $r.Files[0].Signer='Example' } 'signature'
    Test-ReceiptCase 'Invalid certificate thumbprint' { $r.Files[1].CertificateThumbprint='' } 'thumbprint'
    Test-ReceiptCase 'Signer without signature' {
        $r.Files[1].Status='NotSigned'; $r.Files[1].Signer='Unsigned'; $r.Files[1].CertificateThumbprint=''
    } 'FilePublisher'
    Test-ReceiptCase 'Script given publisher identity' { $r.Files[1].Path='C:\Test.ps1' } 'binary metadata'
    Test-ReceiptCase 'Missing field' { $r.Files[0].Remove('ReviewSHA256') } 'structure'
    Test-ReceiptCase 'Invalid status type' { $r.Files[0].Status=@('NotSigned') } 'text field'
    Test-ReceiptCase 'Wrong evidence type' { $r.Files[0].CodeIntegrityHashes='A'*64 } 'list'
    Test-ReceiptCase 'Nested evidence array' { $r.Files[1].CertificateRoots=,@('B'*64) } 'text values'
    Test-ReceiptCase 'Unexpected signer evidence' { $r.Files[0].CertificateRoots=@('B'*64) } 'Hash evidence'
    Test-ReceiptCase 'Unexpected hash evidence' { $r.Files[1].CodeIntegrityHashes=@('A'*64) } 'FilePublisher'
    Test-ReceiptCase 'Different CI hash' { $r.Files[0].CodeIntegrityHashes=@('D'*64) } 'allow'
    Test-ReceiptCase 'Different TBS root' { $r.Files[1].CertificateRoots=@('D'*64) } 'signer'
    $json=New-ReceiptFixture | ConvertTo-Json -Depth 6 -Compress
    Test-ReceiptJson 'Top-level array' "[$json]" 'structure'
    Test-ReceiptJson 'Duplicate property' ('{"FormatVersion":1,'+$json.Substring(1)) 'duplicate'
    Test-ReceiptJson 'Unexpected JSON metadata' ('{"__type":"Unexpected",'+$json.Substring(1)) 'metadata'
    $script:checks
} finally {
    [IO.File]::Delete($jsonFile)
    [IO.File]::Delete($xmlFile)
    [IO.Directory]::Delete($dir)
}
