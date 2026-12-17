#requires -Version 5.1
# The UI passes the request as data to a fresh runspace, never as command text.
param(
    [ValidateSet('Scan','Refresh','Verify','Link','Export')][string]$Mode,
    $Payload,
    $Tracker
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($Mode -eq 'Verify') {
    $Tracker.Message='Checking XML checksum, base ID and rule coverage'
    & (Join-Path $PSScriptRoot 'Test-DraftFolder.ps1') -Folder $Payload
    return
}
. (Join-Path $PSScriptRoot 'Engine.ps1')
if ($Mode -eq 'Link') {
    $Tracker.Message='Verifying the saved base before starting a supplemental draft'
    $proof=& (Join-Path $PSScriptRoot 'Test-DraftFolder.ps1') -Folder $Payload.Folder `
        -ExpectedBaseId $Payload.PolicyId -ExpectedXmlSHA256 $Payload.XmlSHA256
    if ($proof.PolicyType -cne 'Base Policy') { throw 'Choose a saved base draft.' }
    $info=Read-BasePolicy (Join-Path $Payload.Folder 'Base.xml')
    if ($info.Id -ne $proof.PolicyID -or $info.SHA256 -ne $proof.XmlSHA256) { throw 'Base XML changed during verification.' }
    return $info
}
if ($Mode -eq 'Scan') { Read-PolicyInputs $Payload $Tracker }
elseif ($Mode -eq 'Refresh') { Update-ReviewFiles $Payload $Tracker }
elseif ($Mode -eq 'Export') { Export-PolicyDraft $Payload $Tracker }
else { throw 'Unknown operation.' }
