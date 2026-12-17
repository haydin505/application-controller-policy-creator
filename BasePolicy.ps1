# New base drafts start with a pinned Microsoft Wizard template. The application
# never uses an arbitrary dropped XML as a template or modifies the original.

function Get-BaseTemplate([string]$Template) {
    switch -CaseSensitive ($Template) {
        'DefaultWindows' {
            $file='DefaultWindows_Audit.xml'
            $digest='08BEFFD60B4FB187FF3B727B80BD0B3D0575C14A27F0468560825ED43C0EFC2D'
            $label='Default Windows'
            $scope='Includes Windows components, Store apps and WHQL drivers.'
        }
        'AllowMicrosoft' {
            $file='AllowMicrosoft.xml'
            $digest='BB53E532E811E83E646A92B3E883D8A18B29CE419FD49D2119F61CCBA40CC0E7'
            $label='Allow Microsoft'
            $scope='Broader trust. Also includes all Microsoft-signed software.'
        }
        default { throw 'Choose Default Windows or Allow Microsoft.' }
    }
    return [pscustomobject]@{
        Key=$Template; Name=$label; Scope=$scope; SHA256=$digest
        Path=(Join-Path (Join-Path $PSScriptRoot 'Templates') $file)
    }
}

function New-BaseDocument([string]$Template,[string]$Name,[guid]$Id) {
    $settings=Get-BaseTemplate $Template
    $stream=[IO.File]::OpenRead($settings.Path)
    try {
        if ((Get-StreamFingerprint $stream) -ne $settings.SHA256) {
            throw "The $($settings.Name) template has changed. Restore it from the original package."
        }
        $doc=Read-PolicyXml $settings.Path
    } finally { $stream.Dispose() }
    $ns=Get-PolicyNamespace $doc
    $root=$doc.DocumentElement
    $ids=Get-LinkedIds $doc $ns
    if ($Id -eq [guid]::Empty -or $Id -eq $ids.PolicyID) { throw 'Use a fresh base PolicyID.' }
    $value=$Id.ToString('B').ToUpperInvariant()
    foreach ($field in 'PolicyID','BasePolicyID') { $root.SelectSingleNode("c:$field",$ns).InnerText=$value }
    $namePath="c:Settings/c:Setting[@Provider='PolicyInfo' and @Key='Information' and @ValueName='Name']/c:Value/c:String"
    $root.SelectSingleNode($namePath,$ns).InnerText=Get-PolicyName $Name
    return $doc
}

# Only these collections may grow. No changes to policy options, kernel-mode
# references, update signers, template EKUs or existing rules are permitted.
function Get-AdditionPaths {
    $user="c:SigningScenarios/c:SigningScenario[@Value='12']/c:ProductSigners"
    [ordered]@{
        'c:FileRules'='c:Allow | c:FileAttrib'
        'c:Signers'='c:Signer'
        'c:CiSigners'='c:CiSigner'
        "$user/c:AllowedSigners"='c:AllowedSigner'
        "$user/c:FileRulesRef"='c:FileRuleRef'
    }
}

function Add-ReviewedRules([xml]$Base,[xml]$Rules,[object[]]$Items) {
    Assert-RuleCoverage $Rules $Items
    $ns=Get-PolicyNamespace $Base
    $source=Get-PolicyNamespace $Rules
    $reserved=@{}
    foreach ($node in $Base.SelectNodes('//*[@ID]')) { $reserved[$node.GetAttribute('ID')]=$true }
    foreach ($node in $Rules.DocumentElement.SelectNodes('c:FileRules/* | c:Signers/c:Signer',$source)) {
        if ($reserved.ContainsKey($node.GetAttribute('ID'))) { throw 'Rule ID collides with the base template.' }
    }
    # Never silently drop a condition on a signer when copying its rule.
    if ($Rules.DocumentElement.SelectSingleNode('c:Signers/c:Signer/*[not(self::c:CertRoot or self::c:CertPublisher or self::c:FileAttribRef)]',$source)) {
        throw 'Unsupported certificate constraint in a custom base rule. Review the file or choose Hash.'
    }
    foreach ($entry in (Get-AdditionPaths).GetEnumerator()) {
        $from=$Rules.DocumentElement.SelectSingleNode($entry.Key,$source)
        if (-not $from) { continue }
        $nodes=$from.SelectNodes($entry.Value,$source)
        if (-not $nodes.Count) { continue }
        $to=$Base.DocumentElement.SelectSingleNode($entry.Key,$ns)
        if (-not $to) {
            # Both known templates omit the optional FileRulesRef collection.
            if ($from.LocalName -cne 'FileRulesRef') { throw 'Missing template rule collection.' }
            $user=$Base.DocumentElement.SelectSingleNode("c:SigningScenarios/c:SigningScenario[@Value='12']/c:ProductSigners",$ns)
            $to=$user.AppendChild($Base.CreateElement('FileRulesRef',$ns.LookupNamespace('c')))
        }
        foreach ($node in $nodes) { $null=$to.AppendChild($Base.ImportNode($node,$true)) }
    }
}

function Test-BaseDraft([xml]$Doc,[string]$Template,[string]$Name,[object[]]$Items) {
    $ns=Get-PolicyNamespace $Doc
    $ids=Get-LinkedIds $Doc $ns
    if ($ids.PolicyID -ne $ids.BasePolicyID) { throw 'Base policy IDs do not match.' }
    $expected=New-BaseDocument $Template $Name $ids.PolicyID
    $templateNs=Get-PolicyNamespace $expected
    if ($Items.Count) {
        # Extract only the appended rules, then independently rebuild the policy.
        # An addition cannot satisfy a reference by using a built-in template ID.
        $additional=[xml]@'
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
  <FileRules/><Signers/><CiSigners/>
  <SigningScenarios><SigningScenario Value="12"><ProductSigners>
    <AllowedSigners/><FileRulesRef/>
  </ProductSigners></SigningScenario></SigningScenarios>
</SiPolicy>
'@
        $extraNs=Get-PolicyNamespace $additional
        foreach ($entry in (Get-AdditionPaths).GetEnumerator()) {
            $from=$Doc.DocumentElement.SelectSingleNode($entry.Key,$ns)
            if (-not $from) { continue }
            $nodes=$from.SelectNodes($entry.Value,$ns)
            $baseline=$expected.DocumentElement.SelectSingleNode($entry.Key,$templateNs)
            $skip=if ($baseline) { $baseline.SelectNodes($entry.Value,$templateNs).Count } else { 0 }
            $to=$additional.DocumentElement.SelectSingleNode($entry.Key,$extraNs)
            for ($i=$skip; $i -lt $nodes.Count; $i++) {
                $null=$to.AppendChild($additional.ImportNode($nodes[$i],$true))
            }
        }
        Add-ReviewedRules $expected $additional $Items
    }
    if (-not [string]::Equals($expected.DocumentElement.OuterXml,$Doc.DocumentElement.OuterXml,[StringComparison]::Ordinal)) {
        throw 'Base XML differs from the trusted audit template and reviewed additions.'
    }
    return $ids.PolicyID
}
