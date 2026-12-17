#requires -Version 5.1
param([switch]$SmokeTest)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess -or
    [Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw 'Use Start.cmd or the 64-bit Windows PowerShell 5.1 host with -STA.'
}
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Windows.Forms
. (Join-Path $PSScriptRoot 'Engine.ps1')
$stream = [IO.File]::OpenRead((Join-Path $PSScriptRoot 'Studio.xaml'))
try { $window = [Windows.Markup.XamlReader]::Load($stream) } finally { $stream.Dispose() }
$window.Height = [math]::Min($window.Height,[Windows.SystemParameters]::WorkArea.Height)
$window.Width = [math]::Min($window.Width,[Windows.SystemParameters]::WorkArea.Width)
$ui=@{}
$controls = @(
    'Viewport Verify MainPanel Editor Table Files Folder Search Reset Unselect Remove SelectSigned Hint Empty Stats Details'
    'BaseId BaseHint PolicyName ImportXml Export StopWork Issues Busy Status DropBox'
    'ReviewPanel ReviewName Target Counts Risks ReviewTable Identity Save Back'
    'InfoPanel InfoTitle InfoText CloseInfo'
) -join ' '
foreach ($key in $controls.Split(' ')) {
    $ui[$key]=$window.FindName($key)
    if ($null -eq $ui[$key]) { throw "Missing control $key" }
}
$state=@{
    Worker=$null; Busy=$false; Progress=$null; Handle=$null; Mode=''
    Query=''; Issues=@(); Paths=@{}; BaseInfo=$null; Request=$null
}
$data=New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$ui.Table.ItemsSource=$data
$view=[Windows.Data.CollectionViewSource]::GetDefaultView($data)
$view.Filter = [Predicate[object]] {
    param($row)
    if ($null -eq $row) {return $false}
    return (($row.Path + ' ' + $row.Signer).IndexOf($state.Query,[StringComparison]::OrdinalIgnoreCase) -ge 0)
}

function Show-Notice([string]$Text) {
    if ($SmokeTest) { throw $Text }
    [void][Windows.MessageBox]::Show($window,$Text,'Policy Studio','OK','Information')
}

function Get-BaseSummary {
    if ($null -eq $state.BaseInfo) { return 'Manual ID. Verify the base, user-mode support and signing requirements independently.' }
    $mode=if ($state.BaseInfo.Audit) { 'Audit mode' } else { 'Enforcement mode' }
    $signing=if ($state.BaseInfo.NeedsSignature) { 'Separate signing required' } else { 'Unsigned policies permitted' }
    return "Imported XML  •  $mode  •  $signing"
}

function Update-Stats {
    $amount=0
    $visible=0
    $selectable=$false
    foreach ($row in $data) { if ($row.Included) { $amount++ } }
    foreach ($row in $view) {
        if ($row.Included) { $visible++ }
        elseif ($row.Eligible -and $row.Recommended -eq 'FilePublisher') { $selectable=$true }
    }
    $ui.Stats.Text="$amount of $($data.Count) selected"
    if ($visible -lt $amount) { $ui.Stats.Text+="  •  $($amount-$visible) hidden by search" }
    $ui.Empty.Visibility=if ($view.IsEmpty) { 'Visible' } else { 'Collapsed' }
    $ui.Empty.Text=if ($data.Count) { 'No matching files' } else { 'Add an application to review its files.' }
    $ui.Remove.IsEnabled=$ui.Unselect.IsEnabled=($amount -gt 0)
    $ui.Reset.IsEnabled=($data.Count -gt 0 -or $state.Issues.Count -gt 0 -or $ui.BaseId.Text.Length -gt 0)
    $ui.Issues.Visibility=if ($state.Issues.Count -and $ui.Editor.Visibility -eq 'Visible') { 'Visible' } else { 'Collapsed' }
    $ui.Issues.Content="Scan notes ($($state.Issues.Count))"
    $ui.SelectSigned.IsEnabled=$selectable
    $ui.Details.IsEnabled=($null -ne $ui.Table.SelectedItem)

    $ui.BaseHint.Foreground='#894609'
    $ui.Export.IsEnabled=$false
    try {
        $null=Get-PolicyName $ui.PolicyName.Text
        if ([string]::IsNullOrWhiteSpace($ui.BaseId.Text)) {
            $ui.BaseHint.Foreground='#526877'
            $ui.BaseHint.Text='Drop a base policy XML here or enter its WDAC PolicyID.'
            return
        }
        $null=Get-PolicyGuid $ui.BaseId.Text
        $ui.BaseHint.Text=Get-BaseSummary
        if (-not $amount) {
            $next=if ($data.Count) { 'Check the files to include.' } else { 'Add application files.' }
            $ui.BaseHint.Text="$next  $($ui.BaseHint.Text)"
        }
        if ($state.BaseInfo -and -not $state.BaseInfo.NeedsSignature) { $ui.BaseHint.Foreground='#006758' }
        $ui.Export.IsEnabled=($amount -gt 0)
    } catch { $ui.BaseHint.Text=$_.Exception.Message }
}

function Show-Editor {
    $ui.ReviewPanel.Visibility=$ui.InfoPanel.Visibility='Collapsed'
    $ui.Editor.Visibility='Visible'
    $ui.Verify.IsEnabled=(-not $state.Busy)
    $ui.ReviewTable.ItemsSource=$null
    $state.Request=$null
    $ui.InfoText.Clear()
    $ui.Viewport.ScrollToHome()
    Update-Stats
    [void]$ui.Table.Focus()
}

function Show-Info([string]$Title,[string]$Text) {
    $ui.InfoTitle.Text=$Title
    $ui.InfoText.Text=$Text
    $ui.InfoText.ScrollToHome()
    $ui.Verify.IsEnabled=$false
    $ui.Editor.Visibility=$ui.Issues.Visibility='Collapsed'
    $ui.InfoPanel.Visibility='Visible'
    $ui.Viewport.ScrollToHome()
    [void]$ui.InfoText.Focus()
}

function Get-FileDetail($Row) {
    return "$($Row.Path)`r`n$($Row.Choice)  •  $($Row.Status)  •  $($Row.Signer)`r`nOriginal name  $($Row.OriginalName)    Version  $($Row.Version)`r`nSigner thumbprint  $($Row.Thumbprint)`r`nReview SHA-256  $($Row.Fingerprint)"
}

function Show-Review {
    $base=Get-PolicyGuid $ui.BaseId.Text
    $name=Get-PolicyName $ui.PolicyName.Text
    $visible=@{}
    foreach ($row in $view) { $visible[$row.Path]=$true }
    $hidden=$hash=$unsigned=0
    # Freeze the reviewed set. The worker receives these exact objects, never a live view.
    $items=@(foreach ($row in $data) {
        if (-not $row.Included) { continue }
        if (-not $row.Eligible -or $row.Choice -notin @('Hash','FilePublisher') -or $row.Choice -notin $row.Choices) {
            throw "Review the rule for $($row.Path) before exporting."
        }
        if ($row.Choice -eq 'Hash') { $hash++ }
        if ($row.Status -eq 'NotSigned') { $unsigned++ }
        $label=if ($visible.ContainsKey($row.Path)) { 'Visible' } else { $hidden++; 'Hidden' }
        $copy=$row.PSObject.Copy()
        Add-Member -InputObject $copy -NotePropertyName VisibilityNote -NotePropertyValue $label
        $copy
    })
    if ($items.Count -eq 0) { throw 'Include at least one file.' }
    $state.Request=[pscustomobject]@{
        BaseId=$base; BaseInfo=$state.BaseInfo; Name=$name; Items=$items; Folder=$null
    }
    $ui.ReviewName.Text=$name
    $ui.Target.Text="Base PolicyID  $base`r`n$(Get-BaseSummary)"
    if ($state.BaseInfo) {
        $ui.Target.Text+="`r`n$($state.BaseInfo.Path)`r`nBase XML SHA-256  $($state.BaseInfo.SHA256)"
    }
    $ui.Target.ScrollToHome()
    $ui.Counts.Text="$($items.Count) files    •    $($items.Count-$hash) FilePublisher    •    $hash Hash    •    $unsigned unsigned"
    $warnings=@(
        if ($hidden) { "$hidden selected files hidden by search are included." }
        if ($unsigned) { 'Verify the source of every unsigned file.' }
        if ($state.Issues.Count) { "Review scan notes ($($state.Issues.Count)) before saving." }
        'Verify the base ID and intended device independently.'
    )
    $ui.Risks.Text=$warnings -join ' '
    $ui.ReviewTable.ItemsSource=$items
    $ui.ReviewTable.SelectedIndex=0
    $ui.Verify.IsEnabled=$false
    $ui.Editor.Visibility=$ui.Issues.Visibility='Collapsed'
    $ui.ReviewPanel.Visibility='Visible'
    $ui.Viewport.ScrollToHome()
    [void]$ui.ReviewTable.Focus()
}

function Choose-Folder([string]$Description) {
    $dialog=[System.Windows.Forms.FolderBrowserDialog]::new()
    $dialog.Description=$Description
    try { if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dialog.SelectedPath } }
    finally { $dialog.Dispose() }
}

function Set-WorkStatus([bool]$Value) {
    $state.Busy=$Value
    $ui.MainPanel.IsEnabled=$ui.Issues.IsEnabled=(-not $Value)
    $ui.Verify.IsEnabled=(-not $Value -and $ui.Editor.Visibility -eq 'Visible')
    $ui.StopWork.IsEnabled=$Value
    $ui.StopWork.Visibility=$ui.Busy.Visibility=if ($Value) { 'Visible' } else { 'Collapsed' }
}
function Request-Cancel {
    if ($state.Busy) {
        $state.Progress.Cancel=$true
        $ui.StopWork.IsEnabled=$false
        $ui.Status.Text='Cancel requested. Waiting for the current operation to finish.'
    }
}

# ConfigCI runs on a worker thread. The only input is local data passed as objects.
$workerPath=Join-Path $PSScriptRoot 'Worker.ps1'
$timer=[Windows.Threading.DispatcherTimer]::new()
$timer.Interval=[TimeSpan]::FromMilliseconds(180)
function Start-Work([string]$Mode,$Payload) {
    if ($state.Busy) { return }
    $state.Progress=[hashtable]::Synchronized(@{Message='Preparing local files'; Cancel=$false})
    Set-WorkStatus $true
    try {
        $state.Mode=$Mode
        $ps=[PowerShell]::Create()
        $state.Worker=$ps
        $null=$ps.AddCommand($workerPath).AddArgument($Mode).AddArgument($Payload).AddArgument($state.Progress)
        $state.Handle=$ps.BeginInvoke()
        $timer.Start()
    } catch {
        if ($state.Worker) { $state.Worker.Dispose(); $state.Worker=$null }
        Set-WorkStatus $false
        Show-Notice $_.Exception.Message
    }
}

function Add-ScanResult($Result) {
    if ($Result.BaseInfo) {
        $previous=[guid]::Empty
        if ([guid]::TryParse($ui.BaseId.Text,[ref]$previous) -and $previous -ne [guid]::Empty -and
            $previous -ne $Result.BaseInfo.Id) {
            $question="Change the base for all selected files?`n`nCurrent  $previous`nNew  $($Result.BaseInfo.Id)`n$($Result.BaseInfo.Path)`n`nChoose No to keep the current list and base unchanged."
            if ($SmokeTest -or [Windows.MessageBox]::Show($window,$question,'Change target policy','YesNo','Question','No') -ne 'Yes') {
                $ui.Status.Text='Import canceled. Your files and base policy are unchanged.'
                return
            }
        }
        Set-ImportedBase $Result.BaseInfo
    }
    $state.Issues+=@($Result.Problems)
    $added=$duplicates=0
    foreach ($row in $Result.Rows) {
        if ($state.Paths.ContainsKey($row.Path)) { $duplicates++; continue }
        $state.Paths[$row.Path]=$true
        $data.Add($row)
        $added++
    }
    $notes=@(
        if ($Result.BaseInfo) { "Base loaded from $([IO.Path]::GetFileName($Result.BaseInfo.Path))." }
        if ($added) {
            $ui.Search.Clear()
            "Added $added files. Check the files to include."
        } elseif ($Result.HasApplications -and -not $duplicates) { 'No compatible files found.' }
        if ($duplicates) { "$duplicates already listed. Remove them before rescanning." }
        if ($Result.Problems.Count) { "Check scan notes ($($Result.Problems.Count))." }
    )
    $ui.Status.Text=$notes -join ' '
}
$timer.Add_Tick({
    if (-not $state.Progress.Cancel) { $ui.Status.Text=$state.Progress.Message }
    if (-not $state.Handle.IsCompleted) { return }
    $timer.Stop()
    try {
        $results=$state.Worker.EndInvoke($state.Handle)
        if ($state.Worker.HadErrors) { throw ($state.Worker.Streams.Error | Out-String) }
        if ($results.Count -ne 1) { throw 'The worker returned an unexpected response.' }
        if ($state.Mode -eq 'Scan') {
            if ($state.Progress.Cancel) { $ui.Status.Text='Scan canceled. No files added.' }
            else { Add-ScanResult $results[0] }
        } elseif ($state.Mode -eq 'Verify') {
            if ($state.Progress.Cancel) { $ui.Status.Text='Check canceled.' }
            else {
                $check=$results[0]
                $ui.Status.Text='Draft comparison finished.'
                Show-Info 'Draft matches receipt' "$($check.Result)`r`n`r`nFiles  $($check.FileCount)`r`nPolicy ID  $($check.PolicyID)`r`nBase PolicyID  $($check.BasePolicyID)`r`nXML SHA-256  $($check.XmlSHA256)`r`n`r`nCompare the base ID and checksum with a trusted record. Review the XML before approval."
            }
        } else {
            $ui.Status.Text="Saved unsigned draft to $($results[0])"
            Show-Editor
            Show-Info 'Unsigned draft saved' "Folder`r`n$($results[0])`r`n`r`nReview Supplemental.xml and Review.json before use. Keep these files private.`r`n`r`nNo policy was signed or installed."
        }
    } catch {
        $message=$_.Exception.GetBaseException().Message
        if ($state.Progress.Cancel -and $message -match '^(Scan|Export) canceled') { $ui.Status.Text=$message }
        else {
            $ui.Status.Text='Operation stopped. No policy was deployed.'
            Show-Notice $message
        }
    } finally {
        $state.Worker.Dispose()
        $state.Worker=$null
        $state.Handle=$null
        Set-WorkStatus $false
        Update-Stats
    }
})
$ui.StopWork.Add_Click({ Request-Cancel })
$window.Add_Closing({
    param($sender,$e)
    if ($state.Busy) { $e.Cancel=$true; Request-Cancel }
})
$window.Add_PreviewKeyDown({
    param($sender,$e)
    if ($e.Key -eq 'Escape' -and -not $state.Busy -and $ui.Editor.Visibility -ne 'Visible') {
        $e.Handled=$true
        Show-Editor
    }
})
$window.Add_PreviewDragLeave({ $ui.DropBox.Fill='#F1FBF8' })
$window.Add_PreviewDragOver({
    param($sender,$e)
    $ok=(-not $state.Busy -and $ui.Editor.Visibility -eq 'Visible' -and $e.Data.GetDataPresent([Windows.DataFormats]::FileDrop,$false))
    if ($ok) { $ui.DropBox.Fill='#CFF2E9' }
    $e.Effects=if ($ok) { [Windows.DragDropEffects]::Copy } else { [Windows.DragDropEffects]::None }
    $e.Handled=$true
})
$window.Add_PreviewDrop({
    param($sender,$e)
    $ui.DropBox.Fill='#F1FBF8'
    $e.Handled=$true
    if (-not $state.Busy -and $ui.Editor.Visibility -eq 'Visible' -and $e.Data.GetDataPresent([Windows.DataFormats]::FileDrop,$false)) {
        $paths=$e.Data.GetData([Windows.DataFormats]::FileDrop,$false)
        Start-Work 'Scan' $paths
    }
})
$ui.Verify.Add_Click({
    $folder=Choose-Folder 'Choose a saved draft containing Supplemental.xml and Review.json.'
    if ($folder) { Start-Work 'Verify' $folder }
})
$ui.Files.Add_Click({
    $d=[Microsoft.Win32.OpenFileDialog]::new()
    $d.Filter='Application files and base XML|*.exe;*.dll;*.msi;*.ps1;*.vbs;*.js;*.xml'
    $d.Multiselect=$true
    if ($d.ShowDialog($window)) { Start-Work 'Scan' $d.FileNames }
})
$ui.Folder.Add_Click({
    $path=Choose-Folder 'Choose a verified local application folder.'
    if ($path) { Start-Work 'Scan' @($path) }
})
$ui.Issues.Add_Click({ Show-Info 'Scan notes' ($state.Issues -join "`r`n`r`n") })
$ui.Table.Add_SelectionChanged({ $ui.Details.IsEnabled=($null -ne $ui.Table.SelectedItem) })
$ui.Details.Add_Click({
    $row=$ui.Table.SelectedItem
    if ($row) { Show-Info 'File details' (Get-FileDetail $row) }
})
$ui.Search.Add_TextChanged({
    $state.Query=$ui.Search.Text.Trim()
    $ui.Hint.Visibility=if ($ui.Search.Text.Length) { 'Collapsed' } else { 'Visible' }
    $view.Refresh()
    Update-Stats
})
$ui.Table.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent,[Windows.RoutedEventHandler]{
    param($sender,$e)
    if ($e.OriginalSource -is [Windows.Controls.CheckBox]) {
        $e.OriginalSource.DataContext.Included=($e.OriginalSource.IsChecked -eq $true)
        Update-Stats
    }
})
$ui.SelectSigned.Add_Click({
    foreach ($row in $view) { if ($row.Eligible -and $row.Recommended -eq 'FilePublisher') { $row.Included=$true } }
    $view.Refresh()
    Update-Stats
})
$ui.Unselect.Add_Click({
    foreach ($row in $data) { $row.Included=$false }
    $view.Refresh()
    Update-Stats
})
$ui.Remove.Add_Click({
    for ($i=$data.Count-1; $i -ge 0; $i--) {
        if ($data[$i].Included) { $state.Paths.Remove($data[$i].Path); $data.RemoveAt($i) }
    }
    Update-Stats
})
$ui.Reset.Add_Click({
    $data.Clear()
    $state.Paths.Clear()
    $state.Issues=@()
    $ui.Search.Clear()
    $ui.BaseId.Clear()
    $ui.Status.Text='Review list and base cleared. No files were deleted.'
    Update-Stats
})

function Set-ImportedBase($Info) {
    $ui.BaseId.Text=$Info.Id.ToString()
    $state.BaseInfo=$Info
    Update-Stats
}
$ui.BaseId.Add_TextChanged({ $state.BaseInfo=$null; Update-Stats })
$ui.PolicyName.Add_TextChanged({ Update-Stats })
$ui.ImportXml.Add_Click({
    $d=[Microsoft.Win32.OpenFileDialog]::new()
    $d.Filter='App Control base policy|*.xml'
    if ($d.ShowDialog($window)) { Start-Work 'Scan' @($d.FileName) }
})
$ui.Export.Add_Click({
    try { Show-Review }
    catch { Show-Notice $_.Exception.Message }
})
$ui.ReviewTable.Add_SelectionChanged({
    $item=$ui.ReviewTable.SelectedItem
    $ui.Identity.Text=if ($item) { Get-FileDetail $item } else { '' }
    $ui.Identity.ScrollToHome()
})
$ui.Back.Add_Click({ Show-Editor })
$ui.CloseInfo.Add_Click({ Show-Editor })
$ui.Save.Add_Click({
    try {
        $folder=Choose-Folder 'Pick a local destination for a new draft folder.'
        if ($folder) {
            $state.Request.Folder=$folder
            Start-Work 'Export' $state.Request
        }
    } catch { Show-Notice $_.Exception.Message }
})
Update-Stats

if ($SmokeTest) {
    # Build the real WPF controls and drive their handlers with synthetic rows only.
    function Invoke-TestClick($Button) {
        if (-not $Button.IsEnabled) { throw "Button disabled: $($Button.Name)" }
        $Button.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
    }
    function New-TestRow($Name,$Status,$Rule) {
        $choices=@($Rule)
        if ($Rule -eq 'FilePublisher') { $choices+='Hash' }
        [pscustomobject]@{
            Name=$Name; Path="C:\Example\$Name"; Signer='Example'; Status=$Status
            OriginalName=$Name; Version='1.2.3.4'; Thumbprint=''; Fingerprint=('A'*64)
            Choice=$Rule; Recommended=$Rule; Choices=$choices; Eligible=($Rule -ne 'Blocked')
            Included=$false; Note=$Status; Detail=$Name
        }
    }
    try {
        $samples=@(
            New-TestRow 'Design.exe' 'Valid' 'FilePublisher'
            New-TestRow 'Prepare.ps1' 'NotSigned' 'Hash'
            New-TestRow 'Old.exe' 'HashMismatch' 'Blocked'
            New-TestRow 'Viewer.dll' 'Valid' 'FilePublisher'
        )
        Add-ScanResult ([pscustomobject]@{Rows=$samples; Problems=@('Sample scan note'); BaseInfo=$null; HasApplications=$true})
        $ui.Search.Text='Design'
        $window.Content.Measure([Windows.Size]::new(950,680))
        $window.Content.Arrange([Windows.Rect]::new(0,0,950,680))
        Invoke-TestClick $ui.SelectSigned
        if ($view.Count -ne 1 -or -not $data[0].Included -or $data[3].Included) { throw 'Visible file selection failed.' }
        $ui.Search.Clear()
        Invoke-TestClick $ui.SelectSigned
        if ($data[1].Included -or $data[2].Included -or -not $data[3].Included) { throw 'Bulk selection exceeded eligible files.' }
        $data[1].Included=$true
        $ui.Search.Text='Viewer'
        if ($ui.Export.IsEnabled) { throw 'Review enabled before a base ID was provided.' }
        $import=[pscustomobject]@{
            Id=[guid]::NewGuid(); Path='C:\Example\Base.xml'; SHA256=('B'*64); Audit=$true; NeedsSignature=$true
        }
        Add-ScanResult ([pscustomobject]@{Rows=@(); Problems=@(); BaseInfo=$import; HasApplications=$false})
        $different=[pscustomobject]@{Id=[guid]::NewGuid(); Path='C:\Example\Other.xml'}
        Add-ScanResult ([pscustomobject]@{Rows=@(New-TestRow 'Other.exe' 'Valid' 'Hash'); Problems=@(); BaseInfo=$different; HasApplications=$true})
        if ($state.BaseInfo.Id -ne $import.Id -or $data.Count -ne 4) { throw 'Declining a base change must reject the whole import.' }
        Invoke-TestClick $ui.Export
        if ($ui.ReviewTable.Items.Count -ne 3 -or $ui.Risks.Text -notmatch '2 selected files hidden' -or
            $ui.Target.Text -notmatch 'Separate signing required' -or -not $state.Request.BaseInfo) {
            throw 'Review lost a selection or base information.'
        }
        Invoke-TestClick $ui.Back
        $ui.BaseId.Text=[guid]::NewGuid().ToString()
        if ($null -ne $state.BaseInfo -or $ui.BaseHint.Text -notmatch 'Manual ID') { throw 'Stale XML provenance.' }
        Invoke-TestClick $ui.Issues
        if ($ui.InfoText.Text -ne 'Sample scan note') { throw 'Scan notes unavailable.' }
        Invoke-TestClick $ui.CloseInfo
        Invoke-TestClick $ui.Reset
        if ($data.Count -or $ui.Export.IsEnabled -or $state.Issues.Count -or $ui.BaseId.Text -or $state.BaseInfo) { throw 'Reset failed.' }
        'WPF smoke check passed.'
    } finally { $window.Close() }
    return
}
[void]$window.ShowDialog()
