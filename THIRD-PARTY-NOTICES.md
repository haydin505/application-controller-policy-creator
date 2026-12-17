# Third-party notices

## Microsoft WDAC Policy Wizard

[WDAC-Toolkit, revision bccc937](https://github.com/MicrosoftDocs/WDAC-Toolkit/tree/bccc9372e47ec6dc564b13f8a756cebfb301a473/WDAC-Policy-Wizard/app)

The bundled `Templates/DefaultWindows_Audit.xml`, `Templates/AllowMicrosoft.xml` and `Templates/cipolicy.xsd` are unmodified copies from [the Wizard resources](https://github.com/MicrosoftDocs/WDAC-Toolkit/tree/bccc9372e47ec6dc564b13f8a756cebfb301a473/WDAC-Policy-Wizard/app/Resources/policyTemplates). The XML files provide the audit baselines. The portable tests use the schema to check example policies. Microsoft has not endorsed this project.

Policy Studio adapts the ConfigCI rule creation sequence from `Scripts/CreateSignerPolicy.ps1` and supplemental format checks from `src/MainForm.cs`. It retries a missing-key error once on the selected file, keeps the reviewed rule level, and checks the generated XML before compilation.

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```

## AppControl Manager

[Harden-Windows-Security, revision 0575514](https://github.com/HotCakeX/Harden-Windows-Security/tree/05755148902663f54945c5b1c076f8ace19be57a/AppControl%20Manager)

The separate discovery and inspection passes in `Engine.ps1` adapt the flow of `ViewModels/CreateSupplementalPolicyVM.cs`. The FilePublisher checks draw on `XMLOps/NewFilePublisherLevelRules.cs`. Policy Studio limits its FilePublisher identity to original filename and minimum version. Its supplemental rule options follow the unsigned default from `Main/SetCiRuleOptions.cs`.

```text
MIT License

Copyright (c) 2023-Present - Violet Hansen - (aka HotCakeX on GitHub) - Email Address: spynetgirl@outlook.com

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
