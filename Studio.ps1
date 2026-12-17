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
    'Supplemental NewBase DropTitle DropHint BaseTarget TemplatePanel TemplateChoice Extend NoAdditions'
    'Rescan Filter ShowAll UseHash Suggest ClearIssues'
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
    Query=''; Filter='All'; Hidden=0; Selected=0; SavedBase=$null; Issues=@(); BaseInfo=$null; Request=$null
}
$data=New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$ui.Table.ItemsSource=$data
$view=[Windows.Data.CollectionViewSource]::GetDefaultView($data)
$view.Filter = [Predicate[object]] {
    param($row)
    if ($null -eq $row) {return $false}
    switch ($state.Filter) {
        'Selected' { if (-not $row.Included) { return $false } }
        'Unsigned' { if ($row.Status -ne 'NotSigned') { return $false } }
        'Blocked'  { if ($row.Eligible) { return $false } }
        'Signed'   { if (-not $row.Eligible -or $row.Recommended -ne 'FilePublisher') { return $false } }
    }
    if (-not $state.Query) { return $true }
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
    $newBase=$ui.NewBase.IsChecked -eq $true
    $amount=0
    $visible=0
    $selectable=$canChange=$false
    foreach ($row in $data) { if ($row.Included) { $amount++ } }
    foreach ($row in $view) {
        if ($row.Included) {
            $visible++
            if ($row.Eligible -and $row.Choices.Count -gt 1) { $canChange=$true }
        }
        elseif ($row.Eligible -and $row.Recommended -eq 'FilePublisher') { $selectable=$true }
    }
    $state.Selected=$amount
    $state.Hidden=$amount-$visible
    $ui.UseHash.IsEnabled=$ui.Suggest.IsEnabled=$canChange
    $ui.Rescan.IsEnabled=($data.Count -gt 0)
    $ui.ShowAll.IsEnabled=($state.Filter -ne 'All' -or $ui.Search.Text.Length -gt 0)
    $ui.Stats.Text="$($view.Count) of $($data.Count) shown  •  $amount selected"
    $ui.Stats.Foreground='#007766'
    if ($state.Hidden) {
        $ui.Stats.Text+=" ($($state.Hidden) hidden)"
        $ui.Stats.Foreground='#894609'
    }
    $ui.Empty.Visibility=if ($view.IsEmpty) { 'Visible' } else { 'Collapsed' }
    $ui.Empty.Text=if ($data.Count) { 'No matching files. Clear filters to show the full list.' }
        elseif ($state.Issues.Count) { 'No files added. Open scan notes for details.' }
        elseif ($newBase) { 'Drop files to add rules or review the Microsoft template on its own.' }
        else { 'Add an application to review its files.' }
    $ui.Remove.IsEnabled=$ui.Unselect.IsEnabled=($amount -gt 0)
    $ui.Reset.IsEnabled=($newBase -or $data.Count -gt 0 -or $state.Issues.Count -gt 0 -or $ui.BaseId.Text.Length -gt 0)
    $ui.Issues.Visibility=if ($state.Issues.Count -and $ui.Editor.Visibility -eq 'Visible') { 'Visible' } else { 'Collapsed' }
    $ui.Issues.Content="Scan notes ($($state.Issues.Count))"
    $ui.SelectSigned.IsEnabled=$selectable
    $ui.Details.IsEnabled=($null -ne $ui.Table.SelectedItem)

    $ui.BaseHint.Foreground='#894609'
    $ui.Export.IsEnabled=$false
    try {
        $null=Get-PolicyName $ui.PolicyName.Text
        if ($newBase) {
            $template=Get-BaseTemplate $ui.TemplateChoice.SelectedItem.Tag
            $ui.BaseHint.Text=$template.Scope
            if ($template.Key -eq 'DefaultWindows') { $ui.BaseHint.Foreground='#526877' }
            $ui.Export.IsEnabled=$true
            return
        }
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

function Update-PolicyMode {
    $newBase=$ui.NewBase.IsChecked -eq $true
    $ui.TemplatePanel.Visibility=if ($newBase) { 'Visible' } else { 'Collapsed' }
    $ui.BaseTarget.Visibility=$ui.ImportXml.Visibility=if ($newBase) { 'Collapsed' } else { 'Visible' }
    if ($newBase) {
        $ui.DropTitle.Text='Drop apps or folders to extend the template'
        $ui.DropHint.Text='Optional  •  Dropping a base XML switches to Supplemental'
        if ($ui.PolicyName.Text -eq 'Vahdet-Design-Apps') { $ui.PolicyName.Text='Vahdet-Design-Base' }
    } else {
        $ui.DropTitle.Text='Drop apps, folders and one base policy XML'
        $ui.DropHint.Text='EXE, DLL, MSI, PS1, VBS or JS  •  Add the base now or later'
        if ($ui.PolicyName.Text -eq 'Vahdet-Design-Base') { $ui.PolicyName.Text='Vahdet-Design-Apps' }
    }
    Update-Stats
}

function Show-Editor {
    $ui.ReviewPanel.Visibility=$ui.InfoPanel.Visibility='Collapsed'
    $ui.Editor.Visibility='Visible'
    $ui.Verify.IsEnabled=(-not $state.Busy)
    $ui.ReviewTable.ItemsSource=$null
    $state.Request=$null
    $state.SavedBase=$null
    $ui.InfoText.Clear()
    $ui.Viewport.ScrollToHome()
    Update-Stats
    [void]$ui.Table.Focus()
}

function Show-Info([string]$Title,[string]$Text,[switch]$ScanNotes,$BaseFolder=$null) {
    $state.SavedBase=$BaseFolder
    $ui.Extend.Visibility=if ($BaseFolder) { 'Visible' } else { 'Collapsed' }
    $ui.ClearIssues.Visibility=if ($ScanNotes) { 'Visible' } else { 'Collapsed' }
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
    $newBase=$ui.NewBase.IsChecked -eq $true
    $base=$baseInfo=$template=$null
    if ($newBase) {
        $template=Get-BaseTemplate $ui.TemplateChoice.SelectedItem.Tag
        $mode='Base'
    } else {
        $base=Get-PolicyGuid $ui.BaseId.Text
        $baseInfo=$state.BaseInfo
        $mode='Supplemental'
    }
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
    if (-not $newBase -and $items.Count -eq 0) { throw 'Include at least one file.' }
    $state.Request=[pscustomobject]@{
        Mode=$mode; Template=$(if ($newBase) { $template.Key })
        BaseId=$base; BaseInfo=$baseInfo; Name=$name; Items=$items; Folder=$null
    }
    $ui.ReviewName.Text="$mode.xml  •  $name"
    if ($newBase) {
        $ui.Target.Text="New base  •  Audit mode  •  $($template.Name)`r`n$($template.Scope)`r`nA fresh policy ID will be generated. Supplemental policies are enabled."
    } else {
        $ui.Target.Text="Base PolicyID  $base`r`n$(Get-BaseSummary)"
        if ($baseInfo) {
            $ui.Target.Text+="`r`n$($baseInfo.Path)`r`nBase XML SHA-256  $($baseInfo.SHA256)"
        }
    }
    $ui.Target.ScrollToHome()
    $ui.Counts.Text="$($items.Count) files    •    $($items.Count-$hash) FilePublisher    •    $hash Hash    •    $unsigned unsigned"
    $warnings=@(
        if ($hidden) { "$hidden selected files hidden by filters are included." }
        if ($unsigned) { 'Verify the source of every unsigned file.' }
        if ($state.Issues.Count) { "Review scan notes ($($state.Issues.Count)) before saving." }
        if ($newBase) { 'These counts cover your additions only. Review the Microsoft template application and driver rules separately.' }
        else { 'Verify the base ID and intended device independently.' }
    )
    $ui.Risks.Text=$warnings -join ' '
    $ui.ReviewTable.ItemsSource=$items
    $ui.NoAdditions.Visibility=if ($items.Count) { 'Collapsed' } else { 'Visible' }
    $ui.ReviewTable.Visibility=$ui.Identity.Visibility=if ($items.Count) { 'Visible' } else { 'Collapsed' }
    $ui.ReviewTable.SelectedIndex=if ($items.Count) { 0 } else { -1 }
    $ui.Verify.IsEnabled=$false
    $ui.Editor.Visibility=$ui.Issues.Visibility='Collapsed'
    $ui.ReviewPanel.Visibility='Visible'
    $ui.Viewport.ScrollToHome()
    if ($items.Count) { [void]$ui.ReviewTable.Focus() } else { [void]$ui.Back.Focus() }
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

function Clear-Filters {
    $ui.Filter.SelectedIndex=0
    $ui.Search.Clear()
}

function Set-VisibleRules([string]$Rule) {
    $count=0
    foreach ($row in $view) {
        if (-not $row.Included -or -not $row.Eligible) { continue }
        $target=if ($Rule -eq 'Hash') { 'Hash' } else { $row.Recommended }
        if ($target -in $row.Choices -and $row.Choice -ne $target) {
            $row.Choice=$target
            $count++
        }
    }
    $view.Refresh()
    Update-Stats
    $ui.Status.Text="Updated $count visible rules. Hidden selections are unchanged."
}

function Update-ScannedRows($Result,[switch]$Refresh) {
    # Match paths in one pass. Never trust an old identity if the fresh result omitted it.
    $byPath=@{}
    foreach ($row in $Result.Rows) { $byPath[$row.Path]=$row }
    $notes=[Collections.Generic.List[string]]::new()
    $added=$same=$changed=$missing=0
    for ($i=0; $i -lt $data.Count; $i++) {
        $old=$data[$i]
        $path=$old.Path
        if (-not $byPath.ContainsKey($path)) {
            if (-not $Refresh) { continue }
            $missing++
            $data[$i]=[pscustomobject]@{
                Path=$path; Name=$old.Name; Signer='Unavailable'; Status='Unavailable'
                Version=''; OriginalName=''; Thumbprint=''; Fingerprint=''
                Eligible=$false; Included=$false; Choice='Blocked'; Choices=@('Blocked'); Recommended='Blocked'
                Note='Excluded  /  Rescan to retry'; Detail="Could not recheck $path"
            }
            $notes.Add("Excluded because the file could not be rechecked  $path")
            continue
        }
        $fresh=$byPath[$path]
        $byPath.Remove($path)
        $unchanged=($old.Fingerprint -and $old.Fingerprint -ceq $fresh.Fingerprint -and
            $old.Status -ceq $fresh.Status -and $old.Thumbprint -ceq $fresh.Thumbprint -and
            $old.Signer -ceq $fresh.Signer -and $old.OriginalName -ceq $fresh.OriginalName -and
            $old.Version -ceq $fresh.Version -and $old.Recommended -ceq $fresh.Recommended -and
            $old.Eligible -eq $fresh.Eligible -and $old.Choice -in $fresh.Choices)
        if ($unchanged) {
            $fresh.Included=($fresh.Eligible -and $old.Included)
            $fresh.Choice=$old.Choice
            $same++
        } else {
            $fresh.Included=$false
            $fresh.Choice=$fresh.Recommended
            $fresh.Note="Changed  /  $($fresh.Note)"
            $notes.Add("File or trust changed. Review again before selecting  $path")
            $changed++
        }
        $data[$i]=$fresh
    }
    if (-not $Refresh) {
        foreach ($row in $Result.Rows) {
            if (-not $byPath.ContainsKey($row.Path)) { continue }
            $byPath.Remove($row.Path)
            $row.Included=$false
            $data.Add($row)
            $added++
        }
    }
    $state.Issues+=@($Result.Problems)+$notes.ToArray()
    if ($added) { Clear-Filters }
    $summary=@(
        if ($added) { "Added $added files. Check the files to include." }
        if ($same) { "$same unchanged." }
        if ($changed) { "$changed changed and unchecked." }
        if ($missing) { "$missing unavailable and blocked." }
        if (-not ($added+$same+$changed+$missing)) { 'No compatible files found.' }
        if ($notes.Count -or $Result.Problems.Count) { 'Review scan notes.' }
    )
    return $summary -join ' '
}

function Add-ScanResult($Result) {
    if ($Result.BaseInfo) {
        $previous=[guid]::Empty
        $change=''
        if ([guid]::TryParse($ui.BaseId.Text,[ref]$previous) -and $previous -ne [guid]::Empty -and
            $previous -ne $Result.BaseInfo.Id) {
            $change="Current  $previous`nNew  $($Result.BaseInfo.Id)"
        } elseif ($state.BaseInfo -and $state.BaseInfo.SHA256 -ne $Result.BaseInfo.SHA256) {
            $change="The policy ID is the same but the XML changed. Review audit and signing settings again.`nPolicy ID  $previous"
        }
        if ($change) {
            $question="Change the base for all selected files?`n`n$change`n$($Result.BaseInfo.Path)`n`nChoose No to keep the current list and base unchanged."
            if ($SmokeTest -or [Windows.MessageBox]::Show($window,$question,'Change target policy','YesNo','Question','No') -ne 'Yes') {
                $ui.Status.Text='Import canceled. Your files and base policy are unchanged.'
                return
            }
        }
        Set-ImportedBase $Result.BaseInfo
    }
    $notes=@(
        if ($Result.BaseInfo) { "Base loaded from $([IO.Path]::GetFileName($Result.BaseInfo.Path))." }
        if ($Result.HasApplications) { Update-ScannedRows $Result }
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
        } elseif ($state.Mode -eq 'Refresh') {
            if ($state.Progress.Cancel) { $ui.Status.Text='Rescan canceled. The previous review is unchanged.' }
            else { $ui.Status.Text=Update-ScannedRows $results[0] -Refresh }
        } elseif ($state.Mode -eq 'Link') {
            if ($state.Progress.Cancel) { $ui.Status.Text='No changes applied.' }
            else {
                Show-Editor
                Reset-Draft
                Set-ImportedBase $results[0]
                $ui.Status.Text='Saved base verified and linked. Add applications for the supplemental draft.'
            }
        } elseif ($state.Mode -eq 'Verify') {
            if ($state.Progress.Cancel) { $ui.Status.Text='Check canceled.' }
            else {
                $check=$results[0]
                $ui.Status.Text='Draft comparison finished.'
                Show-Info 'Draft matches receipt' "$($check.Name)  •  $($check.PolicyType)`r`n$($check.Result)`r`n`r`nAdded files  $($check.FileCount)`r`nPolicy ID  $($check.PolicyID)`r`nBase PolicyID  $($check.BasePolicyID)`r`nXML SHA-256  $($check.XmlSHA256)`r`n`r`nCompare the base ID and checksum with a trusted record. Review the XML before approval."
            }
        } else {
            $out=$results[0]
            $kind=$state.Request.Mode
            $baseFolder=if ($kind -eq 'Base') {
                [pscustomobject]@{Folder=[string]$out; PolicyId=$state.Progress.SavedId; XmlSHA256=$state.Progress.SavedHash}
            } else { $null }
            $ui.Status.Text="Saved unsigned draft to $out"
            Show-Editor
            Show-Info 'Unsigned draft saved' "Folder`r`n$out`r`n`r`nPolicy ID  $($state.Progress.SavedId)`r`nXML SHA-256  $($state.Progress.SavedHash)`r`n`r`nReview $kind.xml and Review.json before use. Keep these files private.`r`n`r`nNo policy was signed or installed." -BaseFolder $baseFolder
        }
    } catch {
        $message=$_.Exception.GetBaseException().Message
        if ($state.Progress.Cancel -and $message -match '^(Scan|Export|Refresh|Rescan) canceled') { $ui.Status.Text=$message }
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
    if ($e.Key -eq 'F' -and [Windows.Input.Keyboard]::Modifiers -eq 'Control' -and
        $ui.Editor.Visibility -eq 'Visible' -and -not $state.Busy) {
        $e.Handled=$true
        [void]$ui.Search.Focus()
        $ui.Search.SelectAll()
    }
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
    $folder=Choose-Folder 'Choose a saved draft containing Base.xml or Supplemental.xml and Review.json.'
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
$ui.Issues.Add_Click({ Show-Info 'Scan notes' ($state.Issues -join "`r`n`r`n") -ScanNotes })
$ui.ClearIssues.Add_Click({
    $state.Issues=@()
    $ui.Status.Text='Scan notes cleared. Blocked files remain excluded.'
    Show-Editor
})
$ui.Rescan.Add_Click({
    if ($data.Count) { Start-Work 'Refresh' ([string[]]@($data | ForEach-Object { $_.Path })) }
})
$ui.ShowAll.Add_Click({ Clear-Filters })
$ui.Filter.Add_SelectionChanged({
    $state.Filter=$ui.Filter.SelectedItem.Tag
    $view.Refresh()
    Update-Stats
})
$ui.UseHash.Add_Click({ Set-VisibleRules 'Hash' })
$ui.Suggest.Add_Click({ Set-VisibleRules 'Suggested' })
$ui.Table.Add_SelectionChanged({
    param($sender,$e)
    if ($e.OriginalSource -eq $ui.Table) { $ui.Details.IsEnabled=($null -ne $ui.Table.SelectedItem) }
})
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
        if ($state.Filter -eq 'Selected') { $view.Refresh() }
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
function Confirm-Removal([switch]$Reset) {
    if (-not $state.Hidden -and $Reset) { return $true }
    $action=if ($Reset) { 'Reset the review list and target base?' } else { "Remove $($state.Selected) checked rows from the list?" }
    $question="$action`n`nSelected rows hidden by filters  $($state.Hidden)`nNo files will be deleted."
    if ($SmokeTest) { return $false }
    return [Windows.MessageBox]::Show($window,$question,'Review selection','YesNo','Question','No') -eq 'Yes'
}
$ui.Remove.Add_Click({
    if (-not (Confirm-Removal)) { return }
    for ($i=$data.Count-1; $i -ge 0; $i--) {
        if ($data[$i].Included) { $data.RemoveAt($i) }
    }
    Update-Stats
})
function Reset-Draft {
    $data.Clear()
    $state.Issues=@()
    Clear-Filters
    $ui.BaseId.Clear()
    $state.BaseInfo=$null
    $ui.Supplemental.IsChecked=$true
    $ui.TemplateChoice.SelectedIndex=0
    $ui.PolicyName.Text='Vahdet-Design-Apps'
    $ui.Status.Text='Review list and base cleared. No files were deleted.'
    Update-Stats
}
$ui.Reset.Add_Click({ if (Confirm-Removal -Reset) { Reset-Draft } })
$ui.NewBase.Add_Checked({ Update-PolicyMode })
$ui.Supplemental.Add_Checked({ Update-PolicyMode })
$ui.TemplateChoice.Add_SelectionChanged({ Update-Stats })
$ui.Extend.Add_Click({
    $question='Start a new supplemental draft for this base? The current review list will be cleared. Saved files stay unchanged.'
    if ($state.SavedBase -and [Windows.MessageBox]::Show($window,$question,'Start supplemental draft','YesNo','Question','No') -eq 'Yes') {
        Start-Work 'Link' $state.SavedBase
    }
})

function Set-ImportedBase($Info) {
    $ui.Supplemental.IsChecked=$true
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
        $ui.Filter.SelectedIndex=2
        if ($view.Count -ne 1 -or $view.GetItemAt(0).Status -ne 'NotSigned') { throw 'Unsigned filter failed.' }
        $ui.Filter.SelectedIndex=3
        if ($view.Count -ne 1 -or $view.GetItemAt(0).Eligible) { throw 'Blocked filter failed.' }
        $ui.Filter.SelectedIndex=4
        if ($view.Count -ne 2) { throw 'Signed filter failed.' }
        $data[1].Included=$true
        $ui.Filter.SelectedIndex=1
        if ($view.Count -ne 3) { throw 'Selected filter failed.' }
        $ui.Search.Text='Viewer'
        Invoke-TestClick $ui.UseHash
        if ($data[3].Choice -ne 'Hash' -or $data[0].Choice -ne 'FilePublisher') { throw 'Visible Hash action changed hidden selections.' }
        Invoke-TestClick $ui.Suggest
        if ($data[3].Choice -ne 'FilePublisher' -or $state.Hidden -ne 2) { throw 'Suggested rules or hidden count failed.' }
        Invoke-TestClick $ui.Remove
        if ($data.Count -ne 4) { throw 'Declining removal must keep hidden selections.' }
        if ($ui.Export.IsEnabled) { throw 'Review enabled before a base ID was provided.' }
        $import=[pscustomobject]@{
            Id=[guid]::NewGuid(); Path='C:\Example\Base.xml'; SHA256=('B'*64); Audit=$true; NeedsSignature=$true
        }
        Add-ScanResult ([pscustomobject]@{Rows=@(); Problems=@(); BaseInfo=$import; HasApplications=$false})
        $revision=$import.PSObject.Copy()
        $revision.SHA256='E'*64
        $revision.Audit=$false
        Add-ScanResult ([pscustomobject]@{Rows=@(New-TestRow 'New.exe' 'Valid' 'Hash'); Problems=@(); BaseInfo=$revision; HasApplications=$true})
        if (-not $state.BaseInfo.Audit -or $data.Count -ne 4) { throw 'Declining a changed XML with the same ID must keep the original.' }
        $different=[pscustomobject]@{Id=[guid]::NewGuid(); Path='C:\Example\Other.xml'; SHA256=('F'*64)}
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
        Invoke-TestClick $ui.ClearIssues
        if ($state.Issues.Count) { throw 'Scan notes were not cleared.' }
        Invoke-TestClick $ui.ShowAll
        if ($view.Count -ne 4 -or $state.Hidden) { throw 'Clearing filters failed.' }
        $data[0].Choice='Hash'
        $updated=New-TestRow 'Viewer.dll' 'Valid' 'FilePublisher'
        $updated.Fingerprint='C'*64
        $fresh=@((New-TestRow 'Design.exe' 'Valid' 'FilePublisher'),$updated)
        $null=Update-ScannedRows ([pscustomobject]@{ Rows=$fresh; Problems=@('Missing file') }) -Refresh
        Update-Stats
        if (-not $data[0].Included -or $data[0].Choice -ne 'Hash' -or $data[3].Included -or $data[1].Eligible -or
            $data[1].Fingerprint -or $data[1].Included -or $state.Selected -ne 1) { throw 'Rescan did not reconcile trust correctly.' }
        Invoke-TestClick $ui.Reset
        if ($data.Count -or $ui.Export.IsEnabled -or $state.Issues.Count -or $ui.BaseId.Text -or $state.BaseInfo) { throw 'Reset failed.' }
        $ui.NewBase.IsChecked=$true
        Invoke-TestClick $ui.Export
        if ($state.Request.Mode -ne 'Base' -or $state.Request.BaseId -or $state.Request.Template -ne 'DefaultWindows' -or
            $ui.NoAdditions.Visibility -ne 'Visible') { throw 'Empty template review failed.' }
        Invoke-TestClick $ui.Back
        $ui.TemplateChoice.SelectedIndex=1
        Invoke-TestClick $ui.Export
        if ($state.Request.Template -ne 'AllowMicrosoft' -or $ui.Target.Text -notmatch 'Broader trust') { throw 'Incorrect base template.' }
        Invoke-TestClick $ui.Back
        Set-ImportedBase $import
        if ($ui.NewBase.IsChecked -or $ui.Export.IsEnabled) { throw 'Import must switch to supplemental with no applications checked.' }
        'WPF smoke check passed.'
    } finally { $window.Close() }
    return
}
[void]$window.ShowDialog()
