#requires -Version 5.1
# Compare a local draft with its receipt without loading ConfigCI or opening any recorded path.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)][string]$Folder,
    [guid]$ExpectedBaseId,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedXmlSHA256
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')

# ConvertFrom-Json can discard duplicate properties, unwrap a one-item array and
# convert timestamp-like strings to dates. Use the same bounded .NET JSON reader
# on Windows PowerShell and PowerShell 7. Never deserialize named .NET types.
Add-Type -AssemblyName System.Runtime.Serialization
function Read-ReceiptValue($Reader) {
    if ($Reader.AttributeCount -ne 1) { throw 'Unexpected JSON metadata.' }
    switch ($Reader.GetAttribute('type')) {
        'object' {
            $obj=[hashtable]::new([StringComparer]::Ordinal)
            $Reader.ReadStartElement()
            while ($Reader.IsStartElement()) {
                $key=$Reader.LocalName
                if ($obj.ContainsKey($key)) { throw 'Duplicate receipt field.' }
                $obj[$key]=Read-ReceiptValue $Reader
            }
            $Reader.ReadEndElement()
            return $obj
        }
        'array' {
            $items=[Collections.Generic.List[object]]::new()
            $Reader.ReadStartElement()
            while ($Reader.IsStartElement()) { $items.Add((Read-ReceiptValue $Reader)) }
            $Reader.ReadEndElement()
            return ,$items.ToArray()
        }
        'string' { return $Reader.ReadElementContentAsString() }
        'boolean' { return $Reader.ReadElementContentAsBoolean() }
        'number' {
            if ($Reader.LocalName -ne 'FormatVersion' -or $Reader.ReadElementContentAsString() -cne '1') {
                throw 'Unexpected number or unsupported receipt version.'
            }
            return 1
        }
        default { throw 'Unsupported JSON value in the review receipt.' }
    }
}

function Read-ReviewReceipt([string]$Path) {
    $stream=[IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -gt 33554432) { throw 'The review receipt is too large.' }
        # Set-Content -Encoding UTF8 includes a BOM in Windows PowerShell 5.1.
        if ($stream.ReadByte() -ne 239 -or $stream.ReadByte() -ne 187 -or $stream.ReadByte() -ne 191) {
            $stream.Position=0
        }
        $limits=[Xml.XmlDictionaryReaderQuotas]::new()
        $limits.MaxDepth=8
        $limits.MaxStringContentLength=65536
        $reader=[Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader($stream,[Text.Encoding]::UTF8,$limits,$null)
        try {
            if (-not $reader.IsStartElement()) { throw 'Empty review receipt.' }
            $value=Read-ReceiptValue $reader
            if (-not $reader.EOF) { throw 'Unexpected data after the review receipt.' }
            return ,$value
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Assert-ReceiptFields($Object,[string[]]$Strings,[string[]]$Other=@()) {
    if ($Object -isnot [hashtable] -or $Object.get_Count() -ne ($Strings.Count+$Other.Count)) {
        throw 'Unexpected review receipt structure.'
    }
    foreach ($key in $Strings) {
        if ($Object[$key] -isnot [string]) { throw "Expected receipt text field $key." }
    }
    foreach ($key in $Other) {
        if (-not $Object.ContainsKey($key)) { throw "Missing receipt field $key." }
    }
}

function Assert-RecordedPath([string]$Path) {
    # Check syntax only. Source files can be unavailable on the review machine.
    $local=$Path -match '\A[A-Za-z]:\\' -and $Path.Substring(2) -notmatch '[:/]|\\\\'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -and $Path -match '\A/[^/]' -and $Path -notmatch '//|\\') {
        $local=$true
    }
    if (-not $local -or $Path -match '[\x00-\x1F*?"<>|]|[\\/]\.{1,2}([\\/]|$)|[\\/]\z') {
        throw 'Invalid source path in receipt.'
    }
}

function Assert-ReceiptFiles($Files,[switch]$AllowEmpty) {
    if ($Files -isnot [array] -or (-not $AllowEmpty -and -not $Files.Count)) { throw 'Expected a nonempty file list in the receipt.' }
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Files) {
        Assert-ReceiptFields $item @('Path','Rule','Signer','Status','OriginalName','Version','CertificateThumbprint','ReviewSHA256') @('CodeIntegrityHashes','CertificateRoots')
        Assert-RecordedPath $item.Path
        if (-not $seen.Add($item.Path)) { throw 'Duplicate file path in the receipt.' }
        $ext=[IO.Path]::GetExtension($item.Path)
        if ($ext -notin @('.exe','.dll','.msi','.ps1','.js','.vbs') -or $item.ReviewSHA256 -notmatch '\A[0-9a-f]{64}\z') {
            throw 'Invalid reviewed file type or SHA-256 fingerprint.'
        }
        if ($item.Status -ceq 'Valid') {
            if ($item.CertificateThumbprint -notmatch '\A[0-9a-f]{40}\z') { throw 'Invalid signer thumbprint.' }
        } elseif ($item.Status -cne 'NotSigned' -or $item.Signer -cne 'Unsigned' -or $item.CertificateThumbprint) {
            throw 'Invalid file signature status or unsigned signer metadata.'
        }
        if ($ext -in @('.exe','.dll')) {
            if ($item.Version -notmatch '\A[0-9]{1,5}(\.[0-9]{1,5}){3}\z' -or
                ($item.Version.Split('.') | Where-Object { [int]$_ -gt 65535 })) { throw 'Invalid binary version.' }
        } elseif ($item.OriginalName -or $item.Version) { throw 'Unexpected binary metadata for a non-binary file.' }

        foreach ($key in 'CodeIntegrityHashes','CertificateRoots') {
            if ($item[$key] -isnot [array]) { throw "Expected a list for $key." }
            foreach ($entry in $item[$key]) {
                if ($entry -isnot [string]) { throw "Expected text values for $key." }
            }
        }
        # Test-Draft validates every hash, signer root, identity and version against the XML.
        if ($item.Rule -ceq 'FilePublisher') {
            if ($item.CodeIntegrityHashes.Count -or -not $item.CertificateRoots.Count -or
                (Get-ReviewRule $item.Status $ext $item.OriginalName $item.Version $true) -ne 'FilePublisher') {
                throw 'Inconsistent FilePublisher evidence.'
            }
        } elseif ($item.Rule -cne 'Hash' -or $item.CertificateRoots.Count -or -not $item.CodeIntegrityHashes.Count) {
            throw 'Unexpected rule or inconsistent Hash evidence.'
        }
    }
}

function Assert-BaseSource($Source) {
    if ($Source -isnot [hashtable]) { throw 'Invalid base source.' }
    if ($Source['Kind'] -ceq 'Manual') {
        Assert-ReceiptFields $Source @('Kind')
    } else {
        Assert-ReceiptFields $Source @('Kind','Path','SHA256') @('Audit','NeedsSignature')
        Assert-RecordedPath $Source.Path
        if ($Source.Kind -cne 'XML' -or $Source.SHA256 -notmatch '\A[0-9a-f]{64}\z' -or
            $Source.Audit -isnot [bool] -or $Source.NeedsSignature -isnot [bool]) { throw 'Invalid base XML provenance.' }
    }
}

$folderPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $folderPath=Get-CanonicalLocalPath $folderPath
}
$basePath=[IO.Path]::Combine($folderPath,'Base.xml')
$supplementalPath=[IO.Path]::Combine($folderPath,'Supplemental.xml')
$isBase=[IO.File]::Exists($basePath)
if ($isBase -and [IO.File]::Exists($supplementalPath)) { throw 'Ambiguous draft folder. Choose a single export.' }
$xmlPath=if ($isBase) { $basePath } else { $supplementalPath }
$receiptPath=[IO.Path]::Combine($folderPath,'Review.json')
foreach ($path in $xmlPath,$receiptPath) {
    $file=[IO.FileInfo]::new($path)
    if (-not $file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Missing or linked draft file. Check $path"
    }
}

$receipt=Read-ReviewReceipt $receiptPath
$fields=@('Name','Scope','BasePolicyID','PolicyID','CreatedUTC','XmlSHA256')
if ($isBase) { $fields+='PolicyType' }
Assert-ReceiptFields $receipt $fields @('FormatVersion','BaseSource','Files')
$created=[datetime]::MinValue
if ($receipt.FormatVersion -isnot [int] -or $receipt.FormatVersion -ne 1 -or
    $receipt.Name -cne (Get-PolicyName $receipt.Name) -or
    $receipt.XmlSHA256 -notmatch '\A[0-9a-f]{64}\z' -or
    -not [datetime]::TryParseExact($receipt.CreatedUTC,'o',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$created) -or
    $created.Kind -ne [DateTimeKind]::Utc) { throw 'Invalid receipt version, policy details, checksum or UTC timestamp.' }
if ($isBase) {
    $source=$receipt.BaseSource
    Assert-ReceiptFields $source @('Kind','Template','SHA256') @('Audit','NeedsSignature')
    $template=Get-BaseTemplate $source.Template
    if ($receipt.PolicyType -cne 'Base Policy' -or $source.Kind -cne 'Template' -or
        $receipt.Scope -cne 'Unsigned base draft in audit mode. Includes Microsoft template rules and reviewed additions.' -or
        $source.Audit -isnot [bool] -or -not $source.Audit -or $source.NeedsSignature -isnot [bool] -or
        $source.NeedsSignature -or $source.SHA256 -ne $template.SHA256) { throw 'Invalid audit template provenance.' }
} else {
    if ($receipt.Scope -cne 'Unsigned user-mode draft. Review before use.') { throw 'Invalid receipt scope.' }
    Assert-BaseSource $receipt.BaseSource
}
Assert-ReceiptFiles $receipt.Files -AllowEmpty:$isBase
$base=Get-PolicyGuid $receipt.BasePolicyID
if ($PSBoundParameters.ContainsKey('ExpectedBaseId') -and $ExpectedBaseId -ne $base) {
    throw 'The base policy does not match the expected target.'
}
$stream=[IO.File]::OpenRead($xmlPath)
try {
    $digest=Get-StreamFingerprint $stream
    if ($digest -ne $receipt.XmlSHA256 -or ($ExpectedXmlSHA256 -and $digest -ne $ExpectedXmlSHA256)) {
        throw 'XML checksum mismatch. Stop and review the original export.'
    }
    $doc=Read-PolicyXml $xmlPath
    if ($isBase) {
        $id=Test-BaseDraft $doc $template.Key $receipt.Name $receipt.Files
        if ($id -ne $base) { throw 'Unexpected base policy ID.' }
    } else {
        $id=Test-Draft $doc $base $receipt.Files
        $ns=Get-PolicyNamespace $doc
        $setting="c:Settings/c:Setting[@Provider='PolicyInfo' and @Key='Information' and @ValueName='Name']"
        $names=$doc.DocumentElement.SelectNodes("$setting/c:Value/c:String",$ns)
        if ($doc.DocumentElement.SelectNodes($setting,$ns).Count -ne 1 -or $names.Count -ne 1 -or
            $names[0].SelectSingleNode('*') -or -not [string]::Equals($names[0].InnerText,$receipt.Name,[StringComparison]::Ordinal)) {
            throw 'The supplemental policy name does not match the receipt.'
        }
    }
    if ($id -ne (Get-PolicyGuid $receipt.PolicyID)) { throw 'The draft and receipt policy IDs differ.' }
} finally { $stream.Dispose() }
[pscustomobject]@{
    PolicyType=$doc.DocumentElement.GetAttribute('PolicyType'); Name=$receipt.Name
    Result='XML checksum, IDs and rule coverage match the receipt. This does not authenticate the receipt.'
    PolicyID=$id; BasePolicyID=$base; XmlSHA256=$digest; FileCount=$receipt.Files.Count
}
