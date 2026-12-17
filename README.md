# Vahdet Policy Studio

Build an **unsigned supplemental XML draft** for Microsoft App Control for Business (WDAC). Review application files, decide which builds or publishers to trust, and save a draft with a separate review receipt. Policy Studio never runs the files you add. It has no signing, installation, deployment, tenant connection or background service.

## Validation status
The portable checks use synthetic data. The WPF desktop interface, Authenticode results, ConfigCI rules and compilation still require validation on an isolated Windows 11 machine before operational use.

## Try the demo

Open [Policy-Studio-Preview.html](Policy-Studio-Preview.html) in a browser. Choose **Select visible signed**, change one rule to **Hash**, then look at the sample draft. The demo uses fictional files, ignores real drops and saves nothing. It works offline without a server.

## Start on Windows 11

1. Extract the entire ZIP into a trusted local directory. Keep the scripts and XAML together. Use a standard, non-elevated user with 64-bit Windows PowerShell 5.1, WPF and the built-in Microsoft ConfigCI module. No third-party runtime is required.
2. Review the scripts and follow your organization's normal approval process for unsigned code. If Windows blocks execution, leave the protections in place. Ask the person responsible for application control to review the package.
3. From the extracted folder on an isolated test PC, run the integration checks below. Then open **Start.cmd**. The PowerShell console stays open while the window runs. Startup errors appear there.

```powershell
powershell.exe -NoProfile -STA -File .\Test-Windows.ps1
```

The Windows runner checks the host and runs the portable suite, a WPF smoke test, and ConfigCI exports for a temporary unsigned script and a signed Windows binary. It checks exclusions, cancellation, changed inputs, imported XML, policy IDs, file identities, code integrity hashes, output checksums and cleanup. The test policy ID is synthetic. No sample is executed. Use `-KeepDrafts` to retain the two completed test folders for review. Use `-SkipUI` only when you intend to omit the WPF check.

## Draft a policy

1. **Add applications.** Drop trusted files or choose an application folder on a local fixed drive. The scanner supports EXE, DLL, MSI, PS1, VBS and JS. It skips links, reparse points and unsupported extensions during folder traversal. Direct selections of unsupported files produce scan notes. Check the notes for omissions. Split large scans into smaller folders, keeping each below 5,000 files and 50,000 entries.
2. **Review each rule.** Every row starts unchecked. Highlight a row and choose **File details** for its path, signature status, original name, version, certificate thumbprint and review fingerprint. Select only files whose origin you have verified. Signature verification can trigger Windows certificate and revocation checks.
3. **Filter carefully.** Search matches paths and publishers. **Select visible signed** checks visible FilePublisher-eligible rows. Previously selected files stay checked when hidden. **Clear selection**, **Remove selected** and **Reset** affect the whole list, including hidden rows. They never delete source files. To rescan a changed file, remove its row and add it again.
4. **Target one base.** Prefer **Read base XML** with an original multiple-policy base. The app checks matching policy IDs, user-mode code integrity and permission to supplement the base. It displays audit and signing information from the file. Editing the ID switches to manual entry. A pasted ID must be the WDAC PolicyID, distinct from the Intune profile ID. Independently confirm the active policy, device, assignment and signing requirements.
5. **Review draft.** Inspect every selected row, including any hidden by search. Check the rule counts, unsigned files and exact target. Use **Back to rules** or Escape to revise the selection.
6. **Save draft…** Choose a private local destination. Policy Studio checks files again, asks ConfigCI to generate the rules, validates the merged policy and requests local compilation. It discards the temporary binary. Cancellation takes effect between operations. A successful save creates a new `WDAC-Draft-…` folder with a fresh policy identity.

| Rule | Scope | Review decision |
| --- | --- | --- |
| FilePublisher | Matching signed file identity and publisher at or above the reviewed version | Offered for verified RSA-signed EXE or DLL files with suitable version metadata. Review update trust and the actual issuer. |
| Hash | Specific file build using Microsoft's code integrity hashes | Use for a single version, unsigned files, scripts, installers or insufficient metadata. An update may need fresh rules. |
| Blocked | Excluded from the draft | Investigate verification failures separately. |

The app rejects unrestricted signer rules, path rules, driver bindings and deny rules. It compares the merged user-mode references with each selection's ConfigCI output, including certificate root values and file hashes. Duplicate file builds may share a rule. Per-file serialization can take time. If an identity cannot be verified, inspect it separately before choosing a different rule.

## Check a saved draft

Keep **Supplemental.xml** and **Review.json** together and private. The receipt includes local paths, signer information, reviewed file fingerprints, ConfigCI values, base provenance and an XML checksum. A whole-file review SHA-256 and a Windows code integrity hash can differ for the same input.

Choose **Check saved draft…** in the desktop window to compare the XML checksum, IDs and rule coverage with the receipt. The PowerShell equivalent works without the original files or ConfigCI.

```powershell
.\Test-DraftFolder.ps1 -Folder $draftFolder -ExpectedBaseId $verifiedBaseId -ExpectedXmlSHA256 $trustedDigest
```

Set the variables to a local draft folder and values from an independent trusted record. Both expected values are optional. If omitted, the script checks consistency between the two files. Anyone able to replace both files can replace their checksums. The receipt is unsigned.

**Approval still requires independent review.** Inspect the actual XML, signer chains and coverage. Check add-ins, licensing tools, self-updaters and a representative job on an authorized test system. A folder scan cannot discover every external dependency, and App Control does not govern every embedded interpreter. Compilation alone cannot establish that an application will run or that the base will accept the draft. Handle signing, replacement of earlier policies and deployment separately.

## Development checks

Run from this directory in PowerShell 7 on Linux or Windows, or use `powershell.exe` in Windows PowerShell 5.1.

```sh
pwsh -NoProfile -NonInteractive -File ./Tests.ps1
```

The suite uses local fixtures and simulates Windows-only rule generation and compilation. It exercises XML parsing, rule coverage, background workers, changed inputs, cancellation, export staging and receipt verification. It also checks that malformed or modified drafts fail validation. Native tests are separate. For just the WPF smoke test, use `powershell.exe -NoProfile -STA -File .\Studio.ps1 -SmokeTest`.

## Microsoft documentation

- [File rule levels](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create)
- [Supplemental policies](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/deploy-multiple-appcontrol-policies)
- [Intune policy assignment and reporting](https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/manage-app-control)
- [Script enforcement and limitations](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement)
- [Windows rule creation](https://learn.microsoft.com/en-us/powershell/module/configci/new-cipolicyrule)
- [Local XML compilation](https://learn.microsoft.com/en-us/powershell/module/configci/convertfrom-cipolicy)
