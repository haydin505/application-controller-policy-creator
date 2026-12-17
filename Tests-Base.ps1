# Synthetic Windows rule objects are represented by schema-shaped XML in this test.
# Tests.ps1 supplies Check, Reject and the real export helpers.
$schema=[Xml.Schema.XmlSchemaSet]::new()
$schema.XmlResolver=$null
$null=$schema.Add('urn:schemas-microsoft-com:sipolicy',(Join-Path $PSScriptRoot 'Templates/cipolicy.xsd'))
$schema.Compile()
$policyName='Design PC (audit)'
$target=[guid]::NewGuid()
$ruleXml=@"
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" Hash="$('A'*64)" />
    <FileAttrib ID="ID_FILEATTRIB_A_2" FileName="Demo.exe" MinimumFileVersion="1.2.3.4"/>
  </FileRules>
  <Signers><Signer ID="ID_SIGNER_A_1" Name="Test CA">
    <CertRoot Type="TBS" Value="$('B'*64)" /><CertPublisher Value="Demo"/>
    <FileAttribRef RuleID="ID_FILEATTRIB_A_2"/>
  </Signer></Signers>
  <SigningScenarios><SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_UMCI"><ProductSigners>
    <AllowedSigners><AllowedSigner SignerId="ID_SIGNER_A_1"/></AllowedSigners>
    <FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_1"/></FileRulesRef>
  </ProductSigners></SigningScenario></SigningScenarios>
  <CiSigners><CiSigner SignerId="ID_SIGNER_A_1"/></CiSigners>
</SiPolicy>
"@
$entries=@(
    [pscustomobject]@{Rule='FilePublisher'; Signer='Demo'; CertificateRoots=@('B'*64); OriginalName='Demo.exe'; Version='1.2.3.4'}
    [pscustomobject]@{Rule='Hash'; CodeIntegrityHashes=@('A'*64)}
)
Reject 'Unknown template' { New-BaseDocument '../custom' $policyName $target } 'Choose'
Reject 'Empty base identity' { New-BaseDocument DefaultWindows $policyName ([guid]::Empty) } 'fresh'
foreach ($key in 'DefaultWindows','AllowMicrosoft') {
    $template=Get-BaseTemplate $key
    $source=Read-BasePolicy $template.Path
    Check "$key pinned digest and audit mode" ($source.SHA256 -eq $template.SHA256 -and $source.Audit)
    Reject 'Template identity must be replaced' { New-BaseDocument $key $policyName $source.Id } 'fresh'
    $doc=New-BaseDocument $key $policyName $target
    Check "$key baseline alone" ((Test-BaseDraft $doc $key $policyName @()) -eq $target)
    $doc.Schemas=$schema
    $doc.Validate($null)
    Check "$key schema validated" ($doc.SchemaInfo.Validity -eq 'Valid' -or $doc.DocumentElement.SchemaInfo.Validity -eq 'Valid')
    Add-ReviewedRules $doc ([xml]$ruleXml) $entries
    $doc.Validate($null)
    Check "$key additions conform to the Wizard schema" ($doc.DocumentElement.SchemaInfo.Validity -eq 'Valid')
    Check "$key reviewed additions" ((Test-BaseDraft $doc $key $policyName $entries) -eq $target)
    $text=$doc.OuterXml
    Reject 'Lost audit mode' { Test-BaseDraft ([xml]$text.Replace('Enabled:Audit Mode','Enabled:Test Mode')) $key $policyName $entries } 'template'
    Reject 'Altered kernel scope' { Test-BaseDraft ([xml]$text.Replace('Value="131"','Value="130"')) $key $policyName $entries } 'template'
    Reject 'Tampered addition' { Test-BaseDraft ([xml]$text.Replace('A'*64,'D'*64)) $key $policyName $entries } 'allow rule'
    Reject 'Unreviewed additions' { Test-BaseDraft $doc $key $policyName @() } 'template'
    Reject 'Unexpected name' { Test-BaseDraft $doc $key 'Other' $entries } 'template'
    Reject 'Conflict with built-in identity' {
        Add-ReviewedRules (New-BaseDocument $key $policyName $target) ([xml]$ruleXml.Replace('ID_FILEATTRIB_A_2','ID_FILEATTRIB_REFRESH_POLICY')) $entries
    } 'collides'
    $tempPath=[IO.Path]::GetTempFileName()
    try {
        $doc.Save($tempPath)
        $info=Read-BasePolicy $tempPath
        Check "$key output can seed a supplemental draft" ($info.Id -eq $target -and $info.Audit -and -not $info.NeedsSignature)
        Check "$key saved output passes independent reconstruction" ((Test-BaseDraft (Read-PolicyXml $tempPath) $key $policyName $entries) -eq $target)
    } finally { [IO.File]::Delete($tempPath) }
}

# Check a schema-complete supplemental with the same reviewed additions.
$supplementalHeader=@"
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Supplemental Policy">
  <VersionEx>1.0.0.0</VersionEx>
  <PolicyID>{22222222-2222-2222-2222-222222222222}</PolicyID>
  <BasePolicyID>{$($target.ToString().ToUpperInvariant())}</BasePolicyID>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>
  <Settings><Setting Provider="PolicyInfo" Key="Information" ValueName="Name">
    <Value><String>Linked applications</String></Value>
  </Setting></Settings>
"@
$tempPath=[IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($tempPath,$ruleXml.Replace('<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">',$supplementalHeader))
    Set-SupplementalOptions $tempPath
    $doc=Read-PolicyXml $tempPath
    $doc.Schemas=$schema
    $doc.Validate($null)
    Check 'Supplemental conforms to the Wizard schema' ($doc.DocumentElement.SchemaInfo.Validity -eq 'Valid')
    Check 'Supplemental references only reviewed application rules' ((Test-Draft $doc $target $entries) -eq [guid]'22222222-2222-2222-2222-222222222222')
} finally { [IO.File]::Delete($tempPath) }
