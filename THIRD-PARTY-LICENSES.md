# Third-party licenses

This file says which terms apply to the parts of the security-baseline-scanner that come from others. It is written to the best of our knowledge and is **not legal advice**.

## Non-commercial project

The security-baseline-scanner is a private, non-commercial project. It is offered free of charge, and nobody is paid for it.

The program code is open source under the Apache License 2.0. The included catalogs are **not**: they may only be used for non-commercial purposes. The program
**with its catalogs** may therefore not be sold, be part of a paid product or be used for paid work, such as audits or consulting for customers. If you want to
do that, remove the catalogs or get permission from the owners of the rights first.

| Part | Terms | Commercial use |
| --- | --- | --- |
| Program code, own texts | Apache License 2.0 ([`LICENSE.md`](LICENSE.md)) | yes |
| Catalogs from the CIS Benchmarks | CC BY-NC-SA 4.0 | **no** |
| Numbers and titles of the CIS Controls | CC BY-NC-ND 4.0 | **no** |
| Catalogs from the Microsoft Security Baselines | terms of Microsoft, no open license | **no** (not without permission) |
| Catalog from BSI SiSyPHuS Win10 | terms of use of the BSI | **no** (not without an agreement) |
| HardeningKitty lists, .NET libraries | MIT | yes |
| Font DM Mono | SIL Open Font License 1.1 | yes |

## CIS Benchmarks

Files: `src/ADSecurityScanner.Core/Resources/gpo-baseline-cis*.json` and `src/ADSecurityScanner.Baseline.Core/Resources/baseline-cis-*.json`

> This work contains material adapted from the CIS Benchmarks™ of the Center for Internet Security, Inc. (CIS®), <https://www.cisecurity.org/cis-benchmarks>,
> licensed under the Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International Public License (CC BY-NC-SA 4.0),
> <https://creativecommons.org/licenses/by-nc-sa/4.0/>.
>
> Changes: the number, title, profile and recommended value of the recommendations were extracted and converted to JSON; severity, area, registry
> path and further technical fields were added. The descriptive texts of the benchmarks are not included.
>
> The adapted catalogs are licensed under the same license, CC BY-NC-SA 4.0. They are not CIS Benchmarks and are not endorsed or certified by CIS.

The name and version of each benchmark are in the field `benchmark` of its catalog.

## CIS Controls

> The CIS Critical Security Controls® are published by the Center for Internet Security, Inc. under the Creative Commons
> Attribution-NonCommercial-NoDerivatives 4.0 International Public License (CC BY-NC-ND 4.0), <https://creativecommons.org/licenses/by-nc-nd/4.0/>.
> This project cites the numbers and titles of the safeguards. The assignment of the checks to them is the work of this project, not of CIS.

## Microsoft Security Baselines

Files: `src/ADSecurityScanner.Core/Resources/gpo-baseline.json` and `src/ADSecurityScanner.Baseline.Core/Resources/baseline-microsoft-*.json`

> The setting names and recommended values come from the Security Baselines of the Microsoft Security Compliance Toolkit,
> <https://www.microsoft.com/download/details.aspx?id=55319>, © Microsoft Corporation. All rights to them remain with Microsoft. The Apache License of
> this project does not apply to them, and this project grants no rights to them.

## BSI SiSyPHuS Win10

File: `src/ADSecurityScanner.Baseline.Core/Resources/baseline-bsi-win10.json`

Attribution (German), in the wording the BSI asks for:

> Quelle: Bundesamt für Sicherheit in der Informationstechnik (BSI), „SiSyPHuS Win10: Studie zu Systemaufbau, Protokollierung, Härtung und
> Sicherheitsfunktionen in Windows 10“, <https://www.bsi.bund.de>. Nutzung nur zu nicht kommerziellen Zwecken nach den Nutzungsbedingungen des BSI.
>
> Änderungen: Nummern, Empfehlungen und Sollwerte wurden ausgelesen, in JSON umgewandelt und um technische Felder ergänzt. Dieses Projekt ist kein Angebot
> des BSI und nicht vom BSI geprüft oder empfohlen.

## Software under the MIT License

- HardeningKitty finding lists (some setting names), <https://github.com/scipag/HardeningKitty>, Copyright (c) 2020 scip ag
- .NET runtime and libraries (part of the published program), <https://github.com/dotnet/runtime>, Copyright (c) .NET Foundation and Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## DM Mono

Copyright 2020 The DM Mono Project Authors, SIL Open Font License 1.1. The text is in
[`DM-Mono-OFL.txt`](src/ADSecurityScanner.Core/Rendering/Assets/DM-Mono-OFL.txt).

## Trademarks and disclaimer

CIS®, CIS Benchmarks™ and CIS Critical Security Controls® are marks of the Center for Internet Security, Inc. Microsoft, Windows and Active Directory are
trademarks of the Microsoft group of companies. All other names belong to their owners. They are used only to name the source or the product.

This project is not affiliated with, sponsored by or endorsed by the Center for Internet Security, Microsoft or the BSI. A result of the program is no certificate
and no statement of conformity with a benchmark.

## Terms of the owners

The owners of the sources have terms of their own, and this repository grants no rights to their content. Read them before you reuse a catalog:
[CIS](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products), [Microsoft](https://www.microsoft.com/legal/terms-of-use), [BSI](https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html).

A catalog is removed when the owner of the rights asks for it: please open an issue.
