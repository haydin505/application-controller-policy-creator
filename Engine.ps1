# Vahdet Policy Studio | Windows PowerShell 5.1
# Local review and policy construction only. This file contains no deployment operations.
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'BasePolicy.ps1')

function Get-CanonicalLocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or
        $Path -match '[\*\?\[\]]|[\x00-\x1f]') { throw 'Choose a local path without wildcard characters or alternate streams.' }
    $full = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Review files from a trusted local fixed drive.' }
    $p = $full
    while ($p) {
        $attr = [IO.File]::GetAttributes($p)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Links, junctions and cloud placeholders are excluded.' }
        $p = [IO.Path]::GetDirectoryName($p)
    }
    return $full
}

function Read-PolicyXml([string]$Path) {
    # Open the literal file ourselves. The XML API's string overload also accepts URLs.
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.XmlResolver = $null
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.MaxCharactersInDocument = 33554432
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [Xml.XmlReader]::Create($stream, $settings)
        try {
            $doc = [xml]::new()
            $doc.XmlResolver = $null
            $doc.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $null = Get-PolicyNamespace $doc
    return $doc
}

function Get-PolicyNamespace([xml]$Doc) {
    $uri = 'urn:schemas-microsoft-com:sipolicy'
    $root = $Doc.DocumentElement
    if (-not $root -or $root.LocalName -cne 'SiPolicy' -or $root.NamespaceURI -cne $uri) {
        throw 'Expected a Microsoft App Control policy XML file.'
    }
    $ns = [Xml.XmlNamespaceManager]::new($Doc.NameTable)
    $ns.AddNamespace('c',$uri)
    return ,$ns
}

function Get-LinkedIds([xml]$Doc, $Namespace) {
    $ids = @{}
    foreach ($field in 'PolicyID','BasePolicyID') {
        $nodes = $Doc.DocumentElement.SelectNodes("*[local-name()='$field']")
        if ($nodes.Count -ne 1 -or $nodes[0].NamespaceURI -cne $Namespace.LookupNamespace('c') -or
            $nodes[0].SelectSingleNode('*')) { throw "Expected exactly one $field in the policy." }
        $ids[$field] = Get-PolicyGuid $nodes[0].InnerText
    }
    return $ids
}

function Get-PolicyName([string]$Name) {
    $name = $name.Trim()
    if ($name -notmatch '^[\p{L}\p{Nd}][\p{L}\p{Nd} ._()-]{0,79}$') {
        throw 'Use 1 to 80 characters. Begin with a letter or digit. Spaces, dots, underscores, parentheses and hyphens are allowed.'
    }
    return $name
}

function Get-PolicyGuid([string]$Text) {
    $id = [guid]::Empty
    if (-not [guid]::TryParse($Text,[ref]$id) -or $id -eq [guid]::Empty) {
        throw 'Enter the exact base PolicyID, or browse for its XML.'
    }
    return $id
}

function Read-BasePolicy([string]$Path) {
    $lock = [IO.File]::OpenRead($Path)
    try {
        $doc = Read-PolicyXml $Path
        $digest = Get-StreamFingerprint $lock
    } finally { $lock.Dispose() }
    $ns = Get-PolicyNamespace $doc
    $ids = Get-LinkedIds $doc $ns
    $root = $doc.DocumentElement
    if ($root.GetAttribute('PolicyType') -cne 'Base Policy' -or $ids.PolicyID -ne $ids.BasePolicyID) {
        throw 'Choose a multiple-policy format base policy XML.'
    }
    if ($root.SelectNodes('c:Rules',$ns).Count -ne 1) { throw 'Expected one Rules section in the base policy.' }
    $options = @($root.SelectNodes('c:Rules/c:Rule/c:Option[not(*)]',$ns) | ForEach-Object { $_.InnerText.Trim() })
    if ($options -cnotcontains 'Enabled:Allow Supplemental Policies') { throw 'This base does not allow supplemental policies.' }
    if ($options -cnotcontains 'Enabled:UMCI') { throw 'This base does not enable user-mode code integrity.' }
    [pscustomobject]@{
        Id=$ids.PolicyID; Path=$Path; SHA256=$digest
        NeedsSignature=($options -cnotcontains 'Enabled:Unsigned System Integrity Policy')
        Audit=($options -ccontains 'Enabled:Audit Mode')
    }
}

function Get-ReviewRule([string]$Status, [string]$Extension, [string]$OriginalName,
                        [string]$Version, [bool]$RsaOk) {
    if ($Status -notin @('Valid','NotSigned')) { return 'Blocked' }
    if ($Status -eq 'Valid' -and $Extension -in @('.exe','.dll') -and $RsaOk -and
        $OriginalName.Trim() -and $OriginalName -notmatch '[?*\\/|:"<>\x00-\x1f]' -and
        $Version -match '\A[0-9]{1,5}(\.[0-9]{1,5}){3}\z' -and [version]$Version -gt [version]'0.0.0.0' -and
        -not ($Version.Split('.') | Where-Object { [int]$_ -gt 65535 })) { return 'FilePublisher' }
    return 'Hash'
}

function Get-StreamFingerprint([IO.FileStream]$Stream) {
    $alg = [Security.Cryptography.SHA256]::Create()
    try {
        $Stream.Position=0
        return [BitConverter]::ToString($alg.ComputeHash($Stream)).Replace('-','')
    } finally { $alg.Dispose() }
}

function Get-ReviewItem([string]$Path) {
    $full = Get-CanonicalLocalPath $Path
    $ext = [IO.Path]::GetExtension($full).ToLowerInvariant()
    if ($ext -notin @('.exe','.dll','.msi','.ps1','.vbs','.js')) { throw 'Unsupported file type.' }
    $handle = [IO.File]::Open($full,'Open','Read','Read')
    try {
        if ($handle.Length -eq 0) { throw 'Empty file.' }
        $digest = Get-StreamFingerprint $handle
        $sig = Get-AuthenticodeSignature -LiteralPath $full -ErrorAction Stop
        $status = [string]$sig.Status
        $publisher = 'Unsigned'
        $thumb = ''
        $version = ''
        $original = ''
        $rsa = $false
        if ($status -eq 'Valid' -and $null -eq $sig.SignerCertificate) { $status='MissingCertificate' }
        if ($status -eq 'Valid') {
            $cert = $sig.SignerCertificate
            $publisher = $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
            $thumb = [string]$cert.Thumbprint
            if ($cert.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
                try { $rsa = $publisher.Trim().Length -gt 0 -and $cert.PublicKey.Key.KeySize -le 4096 } catch { $rsa = $false }
            }
        } elseif ($status -ne 'NotSigned') { $publisher = 'Check failed' }
        if ($ext -in @('.exe','.dll')) {
            $meta = [Diagnostics.FileVersionInfo]::GetVersionInfo($full)
            $original = [string]$meta.OriginalFilename
            $version = '{0}.{1}.{2}.{3}' -f $meta.FileMajorPart,$meta.FileMinorPart,$meta.FileBuildPart,$meta.FilePrivatePart
        }
        $rule = Get-ReviewRule $status $ext $original $version $rsa
        $choices = @($rule)
        if ($rule -eq 'FilePublisher') { $choices = @('FilePublisher','Hash') }
        $note = switch ($rule) {
            'FilePublisher' { "Verified  /  v$version" }
            'Hash' { if ($status -eq 'Valid') { 'Verified  /  exact file' } else { 'Manual review required' } }
            default { "Excluded  /  $status" }
        }
        [pscustomobject]@{
            Name=[IO.Path]::GetFileName($full); Path=$full; Fingerprint=$digest; Signer=$publisher
            Status=$status; Thumbprint=$thumb; Version=$version; OriginalName=$original
            Eligible=($rule -ne 'Blocked'); Included=$false; Choices=$choices
            Recommended=$rule; Choice=$rule; Note=$note
            Detail="File  $full`nOriginal name  $original`nStatus  $status`nSigner thumbprint  $thumb`nSHA-256 for review  $digest"
        }
    } finally { $handle.Dispose() }
}

function Read-PolicyInputs([string[]]$Paths, $ProgressState) {
    # Only an explicitly provided XML can select the target. Never discover a
    # base by searching the application directory or by guessing from its name.
    $applications=[Collections.Generic.List[string]]::new()
    $basePath=$null
    foreach ($path in $Paths) {
        if ($ProgressState.Cancel) { throw 'Scan canceled. No files were added.' }
        if ($path -match '\.xml$') {
            $full=Get-CanonicalLocalPath $path
            if ([IO.File]::Exists($full)) {
                if ($basePath -and $basePath -ne $full) {
                    throw 'Choose just one base policy XML. No files or policy IDs were changed.'
                }
                $basePath=$full
                continue
            }
        }
        $applications.Add($path)
    }
    $info=$null
    if ($basePath) {
        $ProgressState.Message='Checking the base policy XML'
        try { $info=Read-BasePolicy $basePath }
        catch { throw "Cannot use $basePath as a base policy. $($_.Exception.Message)" }
    }
    $scan=Read-Applications ($applications.ToArray()) $ProgressState
    if ($ProgressState.Cancel) { throw 'Scan canceled. No files were added.' }
    [pscustomobject]@{ Rows=$scan.Rows; Problems=$scan.Problems; BaseInfo=$info; HasApplications=($applications.Count -gt 0) }
}

# Refresh only the original files. Do not expand a directory that replaced a file.
function Update-ReviewFiles([string[]]$Paths,$ProgressState) {
    $rows=[Collections.Generic.List[object]]::new()
    $problems=[Collections.Generic.List[string]]::new()
    for ($i=0; $i -lt $Paths.Count; $i++) {
        if ($ProgressState.Cancel) { throw 'Rescan canceled. No changes applied.' }
        $path=$Paths[$i]
        $ProgressState.Message="Rechecking $($i+1) of $($Paths.Count)"
        try {
            $full=Get-CanonicalLocalPath $path
            if (-not [IO.File]::Exists($full)) { throw 'Expected an existing file.' }
            $rows.Add((Get-ReviewItem $full))
        } catch { $problems.Add("$path  -  $($_.Exception.Message)") }
    }
    if ($ProgressState.Cancel) { throw 'Rescan canceled. No changes applied.' }
    [pscustomobject]@{Rows=$rows.ToArray(); Problems=$problems.ToArray(); BaseInfo=$null; HasApplications=$true}
}

function Read-Applications([string[]]$Paths, $ProgressState) {
    # AppControl Manager's two-phase scan (see THIRD-PARTY-NOTICES.md).
    # Count unique candidates before checking signatures. Revalidate each path at use.
    $candidates = [Collections.Generic.List[string]]::new()
    $found = [Collections.Generic.List[object]]::new()
    $problems = [Collections.Generic.List[string]]::new()
    $queue = [Collections.Generic.Queue[string]]::new()
    $seen = @{}
    foreach ($p in $Paths) { $queue.Enqueue($p) }
    $count=0
    $visited=0
    while ($queue.Count -gt 0) {
        $p = $queue.Dequeue()
        if ($ProgressState.Cancel) { throw 'Scan canceled. No files were added.' }
        if (++$count -gt 50000) { throw 'This scan is too large. Choose a smaller application folder.' }
        try {
            $p = Get-CanonicalLocalPath $p
            if ($seen.ContainsKey($p)) { continue }
            $seen[$p]=$true
            if ([IO.Directory]::Exists($p)) {
                if ($p.TrimEnd('\') -eq [IO.Path]::GetPathRoot($p).TrimEnd('\')) { throw 'Select an application folder, not a drive.' }
                $ProgressState.Message = 'Reading ' + [IO.Path]::GetFileName($p)
                foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($p)) {
                    if ($ProgressState.Cancel -or (++$visited) -gt 50000) { break }
                    try { $a=[IO.File]::GetAttributes($child) }
                    catch { $problems.Add("$child  -  $($_.Exception.Message)"); continue }
                    if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $problems.Add("Skipped link  $child")
                    } elseif (($a -band [IO.FileAttributes]::Directory) -or $child -match '\.(exe|dll|msi|ps1|vbs|js)$') {
                        $queue.Enqueue($child)
                    }
                }
            } elseif ($p -match '\.(exe|dll|msi|ps1|vbs|js)$') {
                $candidates.Add($p)
            } else {
                $problems.Add("$p  -  Unsupported file type.")
            }
        } catch { $problems.Add("$p  -  $($_.Exception.Message)") }
        if ($ProgressState.Cancel) { throw 'Scan canceled. No files were added.' }
        if ($visited -gt 50000) { throw 'This scan is too large. Choose a folder with at most 50,000 entries.' }
        if ($candidates.Count -gt 5000) { throw 'Choose a smaller group of up to 5,000 application files.' }
    }
    for ($i=0; $i -lt $candidates.Count; $i++) {
        if ($ProgressState.Cancel) { throw 'Scan canceled. No files were added.' }
        $p=$candidates[$i]
        $ProgressState.Message="Checking $($i+1) of $($candidates.Count)   /   $([IO.Path]::GetFileName($p))"
        try { $found.Add((Get-ReviewItem $p)) }
        catch { $problems.Add("$p  -  $($_.Exception.Message)") }
    }
    [pscustomobject]@{ Rows=$found.ToArray(); Problems=$problems.ToArray() }
}

function Test-Draft([xml]$Doc,[guid]$BaseId,[object[]]$Items) {
    $ns=Get-PolicyNamespace $Doc
    $r=$Doc.DocumentElement
    $ids=Get-LinkedIds $Doc $ns
    if ($r.GetAttribute('PolicyType') -cne 'Supplemental Policy' -or $ids.PolicyID -eq $BaseId -or
        $ids.BasePolicyID -ne $BaseId) { throw 'The supplemental policy link could not be verified.' }
    # The Wizard excludes the legacy PolicyTypeID and base-only option 17.
    if ($r.SelectSingleNode("c:PolicyTypeID | c:Rules/c:Rule/c:Option[normalize-space(.)='Enabled:Allow Supplemental Policies']",$ns)) {
        throw 'Unexpected legacy ID or base-only option in a supplemental policy.'
    }
    $options=$r.SelectNodes('c:Rules/c:Rule/c:Option',$ns)
    if ($r.SelectNodes('c:Rules',$ns).Count -ne 1 -or $r.SelectNodes('c:Rules/*',$ns).Count -ne 1 -or
        $r.SelectNodes('c:Rules/c:Rule/*',$ns).Count -ne 1 -or $options.Count -ne 1 -or
        $options[0].SelectSingleNode('*') -or $options[0].InnerText -cne 'Enabled:Unsigned System Integrity Policy') {
        throw 'Unexpected supplemental policy options. Only the unsigned draft option is permitted.'
    }
    Assert-RuleCoverage $Doc $Items
    return $ids.PolicyID
}

function Assert-RuleCoverage([xml]$Doc,[object[]]$Items) {
    $ns=Get-PolicyNamespace $Doc
    $r=$Doc.DocumentElement
    if (-not $Items.Count) { throw 'The draft has no selected files.' }
    if ($r.SelectSingleNode('.//c:Deny | .//*[@FilePath] | .//c:DeniedSigner | .//c:FileRule | .//c:FileRuleReference | .//*[@PackageFamilyName]',$ns)) {
        throw 'Unexpected deny, generic, package or path rule. Review the source files.'
    }
    if ($r.SelectSingleNode(".//*[namespace-uri()!='urn:schemas-microsoft-com:sipolicy']") -or
        $r.SelectSingleNode('c:FileRules/*[not(self::c:Allow or self::c:FileAttrib)] | .//*[@InheritedScenarios] | .//c:TestSigners/* | .//c:TestSigningSigners/*',$ns)) {
        throw 'Unexpected rule structure or namespace.'
    }
    foreach ($section in 'FileRules','SigningScenarios','Signers','CiSigners') {
        if ($r.SelectNodes("c:$section",$ns).Count -gt 1) { throw "Duplicate $section section." }
    }
    $user="c:SigningScenarios/c:SigningScenario[@Value='12']/c:ProductSigners"
    $fileRefs=$r.SelectNodes("$user/c:FileRulesRef/c:FileRuleRef",$ns)
    $signerRefs=$r.SelectNodes("$user/c:AllowedSigners/c:AllowedSigner",$ns)
    if (($fileRefs.Count+$signerRefs.Count) -ne $r.SelectNodes('.//c:FileRuleRef | .//c:AllowedSigner',$ns).Count) {
        throw 'Unexpected driver or misplaced rule. Only user-mode product rules are allowed.'
    }
    if ($r.SelectNodes($user,$ns).Count -ne 1) { throw 'Expected one user-mode product scenario.' }

    # Compare distinct CI values, not the number of hashes. One file can produce
    # several rules, and identical builds can share a rule after ConfigCI merges them.
    $approvedNames=@{}
    $approvedSigners=@{}
    $expectedHashes=@{}
    $tbsPattern='\A(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{96}|[A-Fa-f0-9]{128})\z'
    $digestPattern='\A(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\z'
    foreach ($item in $Items) {
        if ($item.Rule -ceq 'FilePublisher') {
            if ([string]::IsNullOrWhiteSpace($item.Signer) -or $item.Signer.Contains('|') -or
                (Get-ReviewRule Valid .exe $item.OriginalName $item.Version $true) -ne 'FilePublisher') {
                throw 'Invalid reviewed signer or file identity.'
            }
            $identity=$item.OriginalName + '|' + $item.Version
            $approvedNames[$identity]=$true
            if (-not $item.CertificateRoots.Count) { throw 'Missing certificate root for a reviewed signer.' }
            foreach ($tbs in $item.CertificateRoots) {
                if ($tbs -notmatch $tbsPattern) { throw 'Invalid certificate root for a reviewed signer.' }
                $approvedSigners[$tbs + '|' + $item.Signer + '|' + $identity]=$true
            }
        } elseif ($item.Rule -ceq 'Hash') {
            if (-not $item.CodeIntegrityHashes.Count) { throw 'Missing code integrity hashes for a selected file.' }
            foreach ($value in $item.CodeIntegrityHashes) {
                if ($value -notmatch $digestPattern) { throw 'Invalid reviewed code integrity hash.' }
                $expectedHashes[$value]=$true
            }
        } else { throw 'Unexpected rule choice.' }
    }

    $ruleIds=@{}
    foreach ($node in $r.SelectNodes('c:FileRules/* | c:Signers/c:Signer',$ns)) {
        $id=$node.GetAttribute('ID')
        if (-not $id.Trim() -or $ruleIds.ContainsKey($id)) { throw 'Duplicate or empty rule ID.' }
        $ruleIds[$id]=$true
    }
    $hashes=@{}
    foreach ($allow in $r.SelectNodes('c:FileRules/c:Allow',$ns)) {
        $hash=$allow.GetAttribute('Hash')
        if (-not $expectedHashes.ContainsKey($hash) -or
            $allow.SelectSingleNode("@*[name()!='Hash' and name()!='FriendlyName' and name()!='ID'] | *")) {
            throw 'An unexpected or unrestricted allow rule was produced.'
        }
        $hashes[$allow.GetAttribute('ID')]=$hash
    }
    $attrs=@{}
    foreach ($attr in $r.SelectNodes('c:FileRules/c:FileAttrib',$ns)) {
        $key=$attr.GetAttribute('FileName')+'|'+$attr.GetAttribute('MinimumFileVersion')
        if ($attr.SelectSingleNode("@*[name()!='ID' and name()!='FriendlyName' and name()!='FileName' and name()!='MinimumFileVersion'] | *")) {
            throw 'Unexpected file identity attributes. Choose Hash to limit the rule to this build.'
        }
        if (-not $approvedNames.ContainsKey($key)) { throw "Unexpected file identity $key. Check metadata or choose Hash." }
        $attrs[$attr.GetAttribute('ID')]=$key
    }
    $signers=@{}
    foreach ($signer in $r.SelectNodes('c:Signers/c:Signer',$ns)) {
        $refs=$signer.SelectNodes('c:FileAttribRef',$ns)
        $roots=$signer.SelectNodes('c:CertRoot',$ns)
        $publishers=$signer.SelectNodes('c:CertPublisher',$ns)
        if ($refs.Count -lt 1 -or $publishers.Count -ne 1 -or $roots.Count -ne 1 -or
            $roots[0].GetAttribute('Type') -cne 'TBS' -or $roots[0].GetAttribute('Value') -notmatch $tbsPattern) {
            throw 'Windows produced a broad or unsupported signer rule. Choose Hash for the affected files.'
        }
        $publisher=$publishers[0].GetAttribute('Value')
        $bound=[Collections.Generic.List[string]]::new()
        foreach ($ref in $refs) {
            $key=$attrs[$ref.GetAttribute('RuleID')]
            if (-not $key) { throw 'A signer has an unknown file identity.' }
            $pair=$roots[0].GetAttribute('Value')+'|'+$publisher+'|'+$key
            if (-not $approvedSigners.ContainsKey($pair)) { throw "The signer for $key differs from the reviewed publisher or certificate root. Consider Hash." }
            $bound.Add($pair)
        }
        $signers[$signer.GetAttribute('ID')]=$bound
    }

    $applied=@{}
    $usedSigners=@{}
    $appliedHashes=@{}
    $usedRules=@{}
    foreach ($ref in $fileRefs) {
        $id=$ref.GetAttribute('RuleID')
        if (-not $hashes.ContainsKey($id)) { throw 'A rule reference did not resolve to an allowed hash.' }
        $usedRules[$id]=$true
        $appliedHashes[$hashes[$id]]=$true
    }
    foreach ($ref in $signerRefs) {
        $id=$ref.GetAttribute('SignerId')
        if (-not $signers.ContainsKey($id)) { throw 'A signer was not bound to a selected file.' }
        $usedSigners[$id]=$true
        foreach ($name in $signers[$id]) { $applied[$name]=$true }
    }
    foreach ($ci in $r.SelectNodes('c:CiSigners/c:CiSigner',$ns)) {
        if (-not $usedSigners.ContainsKey($ci.GetAttribute('SignerId'))) { throw 'Unrecognized CI signer.' }
    }
    if ($usedRules.Count -ne $hashes.Count -or $usedSigners.Count -ne $signers.Count -or
        $appliedHashes.Count -ne $expectedHashes.Count -or $applied.Count -ne $approvedSigners.Count) {
        throw 'Draft coverage validation failed. Check for missing files, versions or rules.'
    }
}

function Get-BaseSource($Request,[guid]$BaseId) {
    if (-not $Request.PSObject.Properties['BaseInfo'] -or $null -eq $Request.BaseInfo) {
        return [ordered]@{Kind='Manual'}
    }
    $info=$Request.BaseInfo
    $current=Read-BasePolicy (Get-CanonicalLocalPath $info.Path)
    if ($current.Id -ne $BaseId -or $current.Id -ne $info.Id -or $current.SHA256 -ne $info.SHA256) {
        throw 'Base XML changed since review. Read the base XML again.'
    }
    return [ordered]@{Kind='XML'; Path=$current.Path; SHA256=$current.SHA256
        Audit=$current.Audit; NeedsSignature=$current.NeedsSignature}
}

function Assert-ReviewUnchanged($Entry,$Current) {
    if (-not $Entry.Included -or -not $Entry.Eligible -or -not $Current.Eligible -or
        $Entry.Choice -cnotin @('Hash','FilePublisher') -or $Current.Choices -cnotcontains $Entry.Choice) {
        throw "Only checked, eligible files with a valid rule can be exported. Check $($Entry.Path)"
    }
    foreach ($field in 'Path','Fingerprint','Thumbprint','Signer','Status','OriginalName','Version') {
        if ($Current.$field -cne $Entry.$field) {
            throw "File or trust changed since review. Use Rescan all and review $($Entry.Path)"
        }
    }
}

function Initialize-ConfigCI {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1 for ConfigCI export.'
    }
    # Load the inbox module into the worker runspace, not a same-named module on PSModulePath.
    $manifest = Join-Path $PSHOME 'Modules\ConfigCI\ConfigCI.psd1'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw 'Windows ConfigCI is unavailable on this computer.' }
    Import-Module -Name $manifest -Scope Global -ErrorAction Stop
}

# Adapted from the Microsoft WDAC Wizard's CreateSignerPolicy.ps1.
# Preserve the exact reviewed level. Never fall back to a broader rule.
function Invoke-RuleCreation([string]$Path,[string]$Choice) {
    ConfigCI\New-CIPolicyRule -DriverFilePath $Path -Level $Choice -ErrorAction Stop
}

function Get-FileRules([string]$Path,[string]$Choice) {
    # Some Windows builds fail on first use. Discard partial output and retry
    # only the documented missing-key failure, once, on the same locked input.
    try { $rules=@(Invoke-RuleCreation $Path $Choice) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [Collections.Generic.KeyNotFoundException]) { throw }
        $rules=@(Invoke-RuleCreation $Path $Choice)
    }
    foreach ($rule in $rules) {
        # Some ConfigCI versions expose the signing scenario on the rule.
        # Always validate the serialized scenario bindings before compilation.
        if (-not $rule.PSObject.Properties['UserMode'] -or $rule.UserMode -eq $true) { $rule }
    }
}

function Write-RulePolicy([string]$Xml,[object[]]$Rules) {
    # Pass the reviewed rule objects directly. Do not request another folder scan.
    $null=ConfigCI\New-CIPolicy -FilePath $Xml -Rules $Rules -MultiplePolicyFormat -ErrorAction Stop
}

function Set-DraftIdentity([string]$Xml,[guid]$BaseId,[string]$Name) {
    $null=ConfigCI\Set-CIPolicyIdInfo -FilePath $Xml -SupplementsBasePolicyID $BaseId -PolicyName $Name -ErrorAction Stop
}

# Like AppControl Manager's supplemental template, explicitly limit the rule
# options on the newly generated XML. Do not carry over ConfigCI base defaults.
function Set-SupplementalOptions([string]$Xml) {
    $doc=Read-PolicyXml $Xml
    $root=$doc.DocumentElement
    $ns=Get-PolicyNamespace $doc
    $sections=$root.SelectNodes('c:Rules',$ns)
    if ($root.GetAttribute('PolicyType') -cne 'Supplemental Policy' -or $sections.Count -ne 1) {
        throw 'Expected a new supplemental draft with one Rules section.'
    }
    $sections[0].RemoveAll()
    $rule=$sections[0].AppendChild($doc.CreateElement('Rule',$root.NamespaceURI))
    $option=$rule.AppendChild($doc.CreateElement('Option',$root.NamespaceURI))
    $option.InnerText='Enabled:Unsigned System Integrity Policy'
    $doc.Save($Xml)
}

function Invoke-DraftCompilation([string]$Xml,[string]$Binary) {
    $null=ConfigCI\ConvertFrom-CIPolicy -XmlFilePath $Xml -BinaryFilePath $Binary -ErrorAction Stop
}

function Get-RuleEvidence([object[]]$Rules,[string]$Choice,[string]$Probe) {
    # Serialize a single selection before merging. CI page/PE hashes differ from
    # whole-file fingerprints. A TBS root identifies the certificate used by the
    # rule and is distinct from the leaf certificate thumbprint shown in review.
    try {
        Write-RulePolicy $Probe $Rules
        $doc=Read-PolicyXml $Probe
        $ns=Get-PolicyNamespace $doc
        $root=$doc.DocumentElement
        $hashes=@($root.SelectNodes('c:FileRules/c:Allow',$ns) | ForEach-Object { $_.GetAttribute('Hash') })
        $roots=@($root.SelectNodes("c:Signers/c:Signer/c:CertRoot[@Type='TBS']",$ns) | ForEach-Object { $_.GetAttribute('Value') })
        if ($Choice -eq 'Hash') {
            if (-not $hashes.Count -or $roots.Count) { throw 'ConfigCI did not return hash-only rules.' }
        } elseif (-not $roots.Count -or $hashes.Count) {
            throw 'ConfigCI did not return a FilePublisher rule. Review this file or choose Hash.'
        }
        return @{Hashes=$hashes; Roots=$roots}
    } finally { [IO.File]::Delete($Probe) }
}

function Export-PolicyDraft($Request,$ProgressState) {
    $ErrorActionPreference='Stop'
    if ($ProgressState.Cancel) { throw 'Export canceled.' }
    $policyMode=if ($Request.PSObject.Properties['Mode']) { $Request.Mode } else { 'Supplemental' }
    if ($policyMode -cnotin @('Base','Supplemental')) { throw 'Unknown policy type.' }
    $newBase=($policyMode -ceq 'Base')
    $name=Get-PolicyName $Request.Name
    $parent=Get-CanonicalLocalPath $Request.Folder
    if (-not [IO.Directory]::Exists($parent)) { throw 'Choose an existing output folder.' }
    if ($newBase) {
        if ($Request.BaseInfo -or $Request.BaseId) { throw 'A new base cannot target an existing base policy.' }
        $template=Get-BaseTemplate $Request.Template
        $baseId=[guid]::NewGuid()
        $baseDoc=New-BaseDocument $template.Key $name $baseId
        $baseSource=[ordered]@{Kind='Template'; Template=$template.Key; SHA256=$template.SHA256; Audit=$true; NeedsSignature=$false}
    } else {
        if ($Request.Items.Count -lt 1) { throw 'Include at least one file.' }
        $baseId=Get-PolicyGuid $Request.BaseId
        $baseSource=Get-BaseSource $Request $baseId
    }
    Initialize-ConfigCI

    $token=[guid]::NewGuid().ToString('N')
    $temp=Get-CanonicalLocalPath ([IO.Path]::GetTempPath())
    $stage=Join-Path $temp "PolicyStudio-$token"
    $dest=Join-Path $parent ('WDAC-Draft-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$token.Substring(0,8))
    $pending=Join-Path $parent ".PolicyStudio-$token"
    $xmlName=$policyMode+'.xml'
    $xml=Join-Path $stage $xmlName
    $binary=Join-Path $stage 'CompileCheck.cip'
    $probe=Join-Path $stage 'FileRules.xml'
    $all=[Collections.Generic.List[object]]::new()
    $report=[Collections.Generic.List[object]]::new()
    $seen=@{}
    $createdPending=$false
    $null=New-Item -ItemType Directory -Path $stage
    try {
        foreach ($entry in $Request.Items) {
            if ($ProgressState.Cancel) { throw 'Export canceled.' }
            $ProgressState.Message="Checking $($report.Count+1) of $($Request.Items.Count)   /   $($entry.Name)"
            $path=Get-CanonicalLocalPath $entry.Path
            if ($seen.ContainsKey($path)) { throw "Duplicate selection. Check $path" }
            $seen[$path]=$true
            $handle=[IO.File]::OpenRead($path)
            try {
                $now=Get-ReviewItem $path
                Assert-ReviewUnchanged $entry $now
                $rules=@(Get-FileRules $path $entry.Choice)
                if ($rules.Count -eq 0) { throw "No user-mode rule for $path. Review separately." }
                if ($ProgressState.Cancel) { throw 'Export canceled.' }
                try { $evidence=Get-RuleEvidence $rules $entry.Choice $probe }
                catch { throw "Cannot verify $path. $($_.Exception.Message)" }
                foreach ($rule in $rules) { $all.Add($rule) }
                $report.Add([ordered]@{Path=$path; Rule=$entry.Choice; Signer=$now.Signer; Status=$now.Status
                    OriginalName=$now.OriginalName; Version=$now.Version; CertificateThumbprint=$now.Thumbprint
                    ReviewSHA256=$now.Fingerprint; CodeIntegrityHashes=$evidence.Hashes; CertificateRoots=$evidence.Roots})
            } finally { $handle.Dispose() }
        }
        if ($ProgressState.Cancel) { throw 'Export canceled.' }
        $ProgressState.Message="Building $policyMode XML with Microsoft ConfigCI"
        if ($newBase) {
            if ($all.Count) {
                Write-RulePolicy $probe ($all.ToArray())
                Add-ReviewedRules $baseDoc (Read-PolicyXml $probe) ($report.ToArray())
            }
            $baseDoc.Save($xml)
        } else {
            Write-RulePolicy $xml ($all.ToArray())
            Set-DraftIdentity $xml $baseId $name
            Set-SupplementalOptions $xml
        }
        if ($ProgressState.Cancel) { throw 'Export canceled.' }

        # Keep the exact validated XML locked against writes through compilation and copy.
        $lock=[IO.File]::OpenRead($xml)
        try {
            $doc=Read-PolicyXml $xml
            if ($newBase) {
                $id=Test-BaseDraft $doc $template.Key $name ($report.ToArray())
                if ($id -ne $baseId) { throw 'Unexpected base policy identity.' }
            } else { $id=Test-Draft $doc $baseId ($report.ToArray()) }
            $ProgressState.Message='Checking policy structure and compilation'
            Invoke-DraftCompilation $xml $binary
            if (-not [IO.File]::Exists($binary) -or ([IO.FileInfo]$binary).Length -lt 1) { throw 'Windows returned no compiled policy.' }
            if ($ProgressState.Cancel) { throw 'Export canceled.' }
            if (-not $newBase) { $null=Get-BaseSource $Request $baseId }
            $digest=Get-StreamFingerprint $lock
            $summary=[ordered]@{FormatVersion=1; Name=$name; Scope='Unsigned user-mode draft. Review before use.'
                BasePolicyID=$baseId.ToString(); BaseSource=$baseSource; PolicyID=$id.ToString()
                CreatedUTC=[datetime]::UtcNow.ToString('o'); XmlSHA256=$digest; Files=$report.ToArray()}

            if ($newBase) {
                $summary['PolicyType']='Base Policy'
                $summary['Scope']='Unsigned base draft in audit mode. Includes Microsoft template rules and reviewed additions.'
            }

            # Only the two final files enter the destination. Publish them with a
            # single same-directory rename after both writes have succeeded.
            $null=Get-CanonicalLocalPath $parent
            $null=New-Item -ItemType Directory -Path $pending
            $createdPending=$true
            $summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $pending 'Review.json') -Encoding UTF8
            [IO.File]::Copy($xml,(Join-Path $pending $xmlName),$false)
            $ProgressState.Message='Verifying the saved XML and review receipt'
            $null=& (Join-Path $PSScriptRoot 'Test-DraftFolder.ps1') -Folder $pending `
                -ExpectedBaseId $baseId -ExpectedXmlSHA256 $digest
            if ($ProgressState.Cancel) { throw 'Export canceled.' }
            [IO.Directory]::Move($pending,$dest)
            $createdPending=$false
            # Keep independent values in the UI while offering to link this exact base.
            $ProgressState.SavedId=$id
            $ProgressState.SavedHash=$digest
            return $dest
        } finally { $lock.Dispose() }
    } finally {
        foreach ($file in $binary,$xml,$probe) { [IO.File]::Delete($file) }
        [IO.Directory]::Delete($stage)
        if ($createdPending) {
            foreach ($file in 'Review.json',$xmlName) { [IO.File]::Delete((Join-Path $pending $file)) }
            [IO.Directory]::Delete($pending)
        }
    }
}
