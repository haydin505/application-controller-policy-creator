#requires -Version 5.1
# The UI passes the request as data to a fresh runspace, never as command text.
param(
    [ValidateSet('Scan','Verify','Export')][string]$Mode,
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
if ($Mode -eq 'Scan') { Read-Applications $Payload $Tracker }
elseif ($Mode -eq 'Export') { Export-PolicyDraft $Payload $Tracker }
else { throw 'Unknown operation.' }
