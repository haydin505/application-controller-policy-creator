# Vahdet Policy Studio

Create **base and supplemental XML drafts** for Microsoft App Control for Business (WDAC) on Windows 11. Drag in applications, installation folders and a base XML, review file identities, then generate an unsigned policy and a review receipt. Policy Studio uses Microsoft's built-in ConfigCI commands. It never runs dropped files, installs a policy, signs a draft or connects to Intune.

| I want to | Choose | What to add |
| --- | --- | --- |
| Create a base | **New base · Audit** | Choose a Microsoft template. Application files and folders are optional. |
| Extend an existing base | **Supplemental** | Drop one compatible base XML and your apps or folders together. Check at least one application file. |
| Create a linked pair | **New base · Audit** followed by **Start supplemental from this base…** | Generate the base first. Confirm the new list, then add the apps that belong in the supplemental policy. |

## Validation status

The portable suite tests synthetic Windows responses and real XML, file handling and receipt checks. Validate WPF, Authenticode and ConfigCI on an isolated Windows 11 PC before operational use.

## Try the offline demo

Open [Policy-Studio-Preview.html](Policy-Studio-Preview.html) in a browser. Choose **Try sample drop**, **Select visible signed**, **Review draft** and **Generate XML draft**. To try a linked pair, reset the demo, choose **New base**, review the template alone and generate a sample. Use **Start supplemental from this base** to carry the generated ID into a new draft. The demo uses fictional files, ignores real drops, saves nothing and works without a server.

## Start on Windows 11

1. Extract the entire ZIP into a trusted local directory. Keep `Templates`, the scripts and `Studio.xaml` together. Use a standard user with 64-bit Windows PowerShell 5.1, WPF and the inbox Microsoft ConfigCI module. No third-party runtime is required.
2. Review the scripts and follow your organization's approval process for unsigned code. If Windows blocks execution, leave protections in place and have the application control administrator review the package.
3. On an isolated Windows 11 test PC, double-click **Check-Windows.cmd** or use the command below. After the checks pass, open **Start.cmd**. The PowerShell console stays open while the window runs. Startup errors appear there.

```powershell
powershell.exe -NoProfile -STA -File .\Test-Windows.ps1
```

The Windows runner checks the host, runs the portable suite, exercises the WPF controls and inspects installed ConfigCI parameter sets. It attempts four local exports using an eligible Windows binary and temporary unsigned scripts. These cover hash-only rules, identical builds, a template alone, a supplemental linked to that new base and an audit base with mixed rules. It checks identities, XML imports, changed inputs, cancellation, compilation, receipts and cleanup. No sample is executed. Use `-KeepDrafts` to retain the four draft folders after success. Use `-SkipUI` to omit the WPF check.

## Choose a policy

**New base · Audit** creates a fresh policy ID, enables user-mode code integrity and permits supplements. Audit mode records what the policy would block if deployed. This tool does not enable enforcement. The Microsoft templates already include application and driver rules. Review those rules even when no extra files are selected.

- **Default Windows** includes Windows components, Store applications and WHQL drivers. This is the default choice.
- **Allow Microsoft** also trusts Microsoft-signed software more broadly. Choose it only after reviewing that wider scope.

The app checks the template's SHA-256, changes the name and IDs, and adds only reviewed user-mode rules. It checks that the existing template rules and options remain intact. The receipt records the template and lists your additions separately.

**Supplemental** targets one multiple-policy base. Drop the original base XML directly or select **Read base XML**. Dropping a base switches the editor to Supplemental. XML files found inside scanned folders are ignored. The original file is never modified. An invalid or ambiguous base stops the import. If the target ID or previously imported XML changes, declining the change keeps your current list and base.

The app checks matching base IDs, user-mode code integrity and permission to supplement the base. It shows audit and signing information from the XML. Editing the ID switches to manual entry and discards XML provenance. Use a verified WDAC PolicyID. An Intune profile ID identifies a different object. Independently confirm the active policy, device, assignment and signing requirements. Supplemental drafts keep only the unsigned policy option. A signed base may require separate signing before deployment.

## Review applications and generate XML

1. **Drop files or installation folders.** Use a local fixed drive. The recursive scan counts unique EXE, DLL, MSI, PS1, VBS and JS candidates before checking signatures. Links, reparse points and unrelated extensions are skipped. Inspect **Scan notes** for omissions. Split scans larger than 5,000 application files or 50,000 entries.
2. **Check the files you trust.** Every new row starts unchecked. Highlight a row and choose **File details** for the path, signature status, original name, version, certificate thumbprint and review fingerprint. Windows may contact certificate and revocation services during verification.
3. **Narrow the list.** Press Ctrl+F to search paths or publishers. Filter by selection, FilePublisher eligibility, unsigned files or blocked files. **Select visible signed** selects visible FilePublisher candidates. **Hash only** and **Restore suggested** affect visible checked files. Hidden selections remain in the draft. **Clear selection**, **Remove selected** and **Reset draft** affect the whole list. None deletes a source file.
4. **Rescan all** rechecks every listed path, including hidden files. Unchanged files keep your choices. Changed files are unchecked and missing files become blocked. Drop the folder again to discover new files.
5. **Review draft** shows the exact target, policy type, rule counts, hidden selections and unsigned files. Use **Back to rules** or Escape to revise the draft.
6. **Generate XML draft…** and select a private local destination. Policy Studio rechecks files, builds the rules, validates the XML and asks ConfigCI to compile it locally. The temporary binary is discarded. Cancellation takes effect between operations. The XML and receipt are verified together before the new `WDAC-Draft-…` folder appears.
7. After saving a base, **Start supplemental from this base…** checks the saved base against the ID and checksum captured at export. Confirming clears the review list and links the next draft to the verified base. To do this later, drop the saved `Base.xml` directly.

| Rule | Scope | Review decision |
| --- | --- | --- |
| FilePublisher | Matching file identity and publisher at or above the reviewed version | Offered for verified RSA-signed EXE or DLL files with suitable version metadata. Review update trust and the actual issuer. |
| Hash | Specific build using Microsoft's code integrity hashes | Choose for one version, unsigned files, scripts, installers or incomplete metadata. Updates may need fresh rules. |
| Blocked | Excluded from the draft | Investigate verification failures separately. |

Application additions cannot create unrestricted signer rules, path rules, driver bindings or deny rules. The app compares the combined user-mode rules with each selection's ConfigCI output, including certificate root values and file hashes. Duplicate builds may share a rule. Per-file processing can take time.

## Check a saved draft

Keep **Base.xml** or **Supplemental.xml** together with **Review.json** in its original private folder. The receipt includes local paths, signer information, reviewed fingerprints, rule choices, ConfigCI values, base provenance and the XML checksum. A whole-file review SHA-256 can differ from a Windows code integrity hash.

Choose **Check saved draft…** to compare the checksum, IDs, name and rule coverage with the receipt. A base draft is also compared with its original template. The PowerShell equivalent works without the original application files or ConfigCI.

```powershell
.\Test-DraftFolder.ps1 -Folder $draftFolder -ExpectedBaseId $verifiedBaseId -ExpectedXmlSHA256 $trustedDigest
```

Use a local folder and expected values from an independent trusted record. Both expected values are optional. Omitting them checks consistency between the files. Anyone able to replace both files can replace their checksums. The receipt is unsigned.

**Approval still requires independent review.** Inspect the actual XML, signer chains and coverage. Check add-ins, licensing tools, self-updaters and a representative job on an authorized test system. A folder scan cannot discover every dependency, and App Control does not govern every embedded interpreter. Compilation alone cannot establish that an application will run or that a base will accept the draft. Handle signing, changes to existing policies and deployment separately.

## Development checks

Run from this directory in PowerShell 7 on Linux or Windows, or use `powershell.exe` in Windows PowerShell 5.1.

```sh
pwsh -NoProfile -NonInteractive -File ./Tests.ps1
```

The suite simulates platform-specific rule generation and compilation. It covers both Microsoft templates with and without extra rules, XML schema validation, input scanning, rule coverage, linked drafts, background workers, changed inputs, cancellation, staged exports and malformed or modified receipts. To run just the native WPF smoke test, use `powershell.exe -NoProfile -STA -File .\Studio.ps1 -SmokeTest`.

## Implementation references

Policy Studio uses the [Microsoft WDAC Policy Wizard](https://github.com/MicrosoftDocs/WDAC-Toolkit) templates and adapts its approach to creating rules and validating supplemental policies. The two-stage folder scan, FilePublisher identity checks and limited supplemental options draw on [AppControl Manager](https://github.com/HotCakeX/Harden-Windows-Security/wiki/AppControl-Manager). See [source references and licenses](THIRD-PARTY-NOTICES.md). Neither application needs to be installed.

## Microsoft documentation

- [File rule levels](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create)
- [Supplemental policies](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/deploy-multiple-appcontrol-policies)
- [Intune policy assignment and reporting](https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/manage-app-control)
- [Script enforcement and limitations](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement)
- [Windows rule creation](https://learn.microsoft.com/en-us/powershell/module/configci/new-cipolicyrule)
- [Local XML compilation](https://learn.microsoft.com/en-us/powershell/module/configci/convertfrom-cipolicy)
