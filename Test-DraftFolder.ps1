#requires -Version 5.1
# Compare an exported XML with its receipt. No ConfigCI or access to the original files needed.
[CmdletBinding()]
param(
    [Parameter(Mandatory,Position=0)][string]$Folder,
    [guid]$ExpectedBaseId,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedXmlSHA256
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Engine.ps1')
$folderPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $folderPath=Get-CanonicalLocalPath $folderPath
}
$xmlPath=[IO.Path]::Combine($folderPath,'Supplemental.xml')
$receiptPath=[IO.Path]::Combine($folderPath,'Review.json')
foreach ($path in $xmlPath,$receiptPath) {
    $file=[IO.FileInfo]::new($path)
    if (-not $file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Missing or linked draft file. Check $path"
    }
}
if ([IO.FileInfo]::new($receiptPath).Length -gt 33554432) { throw 'The review receipt is too large.' }
$receipt=[IO.File]::ReadAllText($receiptPath) | ConvertFrom-Json
if ($receipt.FormatVersion -ne 1 -or $receipt.Files -isnot [array] -or -not $receipt.Files.Count) {
    throw 'Unsupported or empty review receipt.'
}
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
    $id=Test-Draft (Read-PolicyXml $xmlPath) $base $receipt.Files
    if ($id -ne (Get-PolicyGuid $receipt.PolicyID)) { throw 'The draft and receipt policy IDs differ.' }
} finally { $stream.Dispose() }
[pscustomobject]@{
    Result='XML checksum, IDs and rule coverage match the receipt. This does not authenticate the receipt.'
    PolicyID=$id; BasePolicyID=$base; XmlSHA256=$digest; FileCount=$receipt.Files.Count
}
