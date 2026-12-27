# Third-Party Notices

Status: v1 (2026-12-27). Vendored test data is imported and verified under the
`fpe/testdata/` directory. Go test files live in the `fpe/` package directory
(API, white-box, vector-suite, property, fuzz, benchmark, example, and scan
tests). See `docs/TEST_INVENTORY.md` for counts, provenance, and traceability.

## Independent implementation

This repository is the umbrella Go format-preserving-encryption package `fpe`
in directory `fpe/` (module `github.com/FachengG/fpe`; import path
`github.com/FachengG/fpe/fpe`); v1 implements FF1 (NIST SP 800-38G) as an
**independent implementation** written from the public specification. It does **not** include implementation
code, test code, or other source code copied from any of the reference
libraries named below. Third-party material in this repository is limited to
**test vector data and provenance metadata** redistributed with attribution as
described in this file. The test harness code (`*_test.go`) is original.

The project's own license is the Apache License, Version 2.0 (see `LICENSE`,
Copyright 2026 Facheng Guo). Nothing in this file changes the license terms of
the third-party data listed here; each component remains under its own terms.

## 1. Summary

| Component | Upstream | Pinned revision | Material redistributed (local path) | License | Modifications |
|---|---|---|---|---|---|
| NIST SP 800-38G / `FF1samples.pdf` | NIST CSRC example values linked from SP 800-38G Appendix D | n/a (publication) | 9 sample vectors as inline Go constants in `kat_test.go` (no testdata file) | U.S. Government publication (not subject to copyright in the US) | Transcribed into Go constants |
| NIST ACVP-Server (`ACVP-AES-FF1-1.0`) | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`) | `fpe/testdata/acvp/internalProjection.json`; provenance `fpe/testdata/acvp/README.md` | NIST-developed software notice (ACVP-Server `README.md`); no LICENSE or NOTICE file | JSON unmodified (byte-identical); provenance README adapted, NIST notice verbatim |
| Project Wycheproof | https://github.com/C2SP/wycheproof | `3fa63dd0344abb611f1fb1d77e119938603ea230` | `fpe/testdata/wycheproof/aes_ff1_*_test.json` (22 files), `fpe/testdata/wycheproof/SHA256SUMS`, provenance `fpe/testdata/wycheproof/README.md` | Apache-2.0; Copyright 2016-2026 The Wycheproof Authors; no NOTICE file | JSON files unmodified; provenance README adapted |
| Bouncy Castle (`bcgit/bc-java`) | https://github.com/bcgit/bc-java | `6d7d611b9dcb20c59b2172975ba2a863f17705dc` | 17 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json`; 634 vectors in `fpe/testdata/differential/differential_bouncycastle.json` | MIT (Bouncy Castle licence); Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. | Extracted/normalized; differential vectors generated using bcprov-jdk18on 1.86 |
| str4d/fpe (Rust crate `fpe` 0.6.1) | https://github.com/str4d/fpe | `913e533c9345d5c8e11aac42318fc5743d6f58e9` | 15 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json`; 846 vectors in `fpe/testdata/differential/differential_fpe-rs.json` | MIT OR Apache-2.0 | Extracted/normalized; differential vectors generated using `fpe` 0.6.1 and `aes` 0.8.4 |
| Capital One FPE (`capitalone/fpe`) | https://github.com/capitalone/fpe | `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0` | 14 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json` (executed as data vectors by our own test harness; no Capital One test code adapted) | Apache-2.0; Copyright (c) Capital One Services, LLC (2017); no NOTICE file | Extracted/normalized by scrambler's extraction tool; no source code copied |
| Ubiq Security (`ubiqsecurity/ubiq-fpe-go`) | https://github.com/ubiqsecurity/ubiq-fpe-go | `f0d5bc065c59a766b5e7f69e6eecd895d2112659` | 23 vectors inside `fpe/testdata/thirdparty/thirdparty_vectors.json` | MIT; Copyright (c) 2021- Ubiq Security, Inc. | Extracted/normalized |
| joshuajorel/scrambler | https://github.com/joshuajorel/scrambler | `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e` | `fpe/testdata/thirdparty/thirdparty_vectors.json`; `fpe/testdata/differential/differential_fpe-rs.json`; `fpe/testdata/differential/differential_bouncycastle.json`; adapted provenance READMEs | Apache-2.0; Copyright 2026 Joshua Jorel Lee; no NOTICE file | JSON files copied unmodified; provenance READMEs adapted for local paths |

No `NOTICE` file exists in capitalone/fpe, vdparikhrh/fpe, C2SP/wycheproof,
joshuajorel/scrambler, or usnistgov/ACVP-Server (verified at the pinned
revisions); NIST ACVP-Server has no LICENSE file either, only the notice in its
README.

### Material not redistributed

No files, code, or test data from the following repositories are included:
`ac999/go-fpe` (GPL-3.0 `LICENSE`; its README's claim of MIT is contradicted by
the LICENSE file), `vdparikhrh/fpe`, `bbqbyte/go-farm`,
`Tensai75/go-fpe-bytes`. The license identifiers recorded in the
`thirdparty_vectors.json` and differential JSON footers (`sources[].license`,
`provenance.license`) are preserved as provenance metadata only.

## 2. Component notices

### 2.1 NIST SP 800-38G and `FF1samples.pdf`

- Source: NIST SP 800-38G, *Recommendation for Block Cipher Modes of Operation:
  Methods for Format-Preserving Encryption* (March 2016; updated 2016-08-04),
  Appendix D and the NIST example-values document `FF1samples.pdf` linked
  from it (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values).
- Material: the 9 official FF1 sample vectors (key, radix, tweak, plaintext,
  ciphertext), transcribed as inline Go constants in `kat_test.go`.
- License: U.S. Government publication; works of NIST employees are not subject
  to copyright protection within the United States.
- Modifications: transcribed into Go constants; ciphertext values unmodified.
- Attribution: "Test vectors from NIST SP 800-38G / FF1samples.pdf (NIST
  Computer Security Resource Center)."

### 2.2 NIST ACVP-Server (`ACVP-AES-FF1-1.0`)

- Source: https://github.com/usnistgov/ACVP-Server at commit
  `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`), file
  `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json`
  (245,988 bytes; SHA-256
  `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`;
  git blob `39faea241274305417050ac2b75f599d89ff1334`).
- Material: the unmodified JSON file at `fpe/testdata/acvp/internalProjection.json`
  and its provenance README.
- License: the ACVP-Server repository has no LICENSE or NOTICE file; the
  following notice is in its `README.md` and is reproduced in full as it
  requires. The JSON file has not been modified.
- Attribution: National Institute of Standards and Technology (NIST),
  Cryptographic Algorithm Validation Program, ACVP-Server.

NIST-developed software notice (verbatim):

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. You may improve, modify, and
> create derivative works of the software or any portion of the software,
> and you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should
> note the date and nature of any such change. Please explicitly acknowledge
> the National Institute of Standards and Technology as the source of the
> software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO
> WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF
> LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF
> MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND
> DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF
> THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL
> BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING
> THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO
> THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and
> distributing the software and you assume all risks associated with its use,
> including but not limited to the risks and costs of program errors,
> compliance with applicable laws, damage to or loss of data, programs or
> equipment, and the unavailability or interruption of operation. This
> software is not intended to be used in any situation where a failure could
> cause risk of injury or damage to property. The software developed by NIST
> employees is not subject to copyright protection within the United States.

The same notice is kept alongside the data in `fpe/testdata/acvp/README.md`.

### 2.3 Project Wycheproof

- Source: https://github.com/C2SP/wycheproof at commit
  `3fa63dd0344abb611f1fb1d77e119938603ea230`, directory `testvectors_v1/`,
  files `aes_ff1_base{10,16,26,32,36,45,62,64,85}_test.json` and
  `aes_ff1_radix{10,16,26,32,36,45,62,64,85,255,256,65535,65536}_test.json`
  (22 files; 57,246 tests).
- Copyright: "Copyright 2016-2026 The Wycheproof Authors".
- License: Apache License, Version 2.0 (see section 3.1). No NOTICE file.
- Material: unmodified copies at `fpe/testdata/wycheproof/` (22 JSON files and
  `SHA256SUMS`), plus a provenance README adapted for this repository.
- Modifications: none to the JSON files or `SHA256SUMS`.
- Attribution: "Project Wycheproof (C2SP/wycheproof), Copyright 2016-2026 The
  Wycheproof Authors, Apache License 2.0."

### 2.4 Bouncy Castle (`bcgit/bc-java`)

- Source: https://github.com/bcgit/bc-java at commit
  `6d7d611b9dcb20c59b2172975ba2a863f17705dc`; vector file
  `core/src/test/java/org/bouncycastle/crypto/test/SP80038GTest.java`
  (SHA-256 `a772ea2bdeba1692b05e85d24b5dc15f416a780e3f87b6f7feac9cb3c93aab3c`).
- Material: 17 FF1 vectors extracted into
  `fpe/testdata/thirdparty/thirdparty_vectors.json`; 634 differential vectors in
  `fpe/testdata/differential/differential_bouncycastle.json` generated with
  `org.bouncycastle:bcprov-jdk18on` 1.86.
- License: MIT License ("Bouncy Castle licence"), see section 3.2. The
  upstream `LICENSE.md` states:
  "Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc.
  (https://www.bouncycastle.org)."
- Modifications: vectors extracted and normalized (hex/numeral form) by
  scrambler's extraction tool; differential vectors are newly generated
  outputs, not upstream files. Bouncy Castle's known radix-65536 encoding bug
  is recorded and excluded from the generated vectors.
- Attribution: "Bouncy Castle (bcgit/bc-java), Copyright (c) 2000-2026 The
  Legion of the Bouncy Castle Inc., MIT/Bouncy Castle licence."

### 2.5 str4d/fpe (Rust crate `fpe` 0.6.1)

- Source: https://github.com/str4d/fpe at commit
  `913e533c9345d5c8e11aac42318fc5743d6f58e9`; vector file
  `src/ff1/test_vectors.rs`
  (SHA-256 `4c953214bdea3f89989c892497d1575c92cf1638054dc68abcac0ff4e59b2be1`).
- Material: 15 FF1 vectors extracted into
  `fpe/testdata/thirdparty/thirdparty_vectors.json`; 846 differential vectors in
  `fpe/testdata/differential/differential_fpe-rs.json` generated with crate `fpe`
  0.6.1 (`aes` 0.8.4).
- License: MIT OR Apache-2.0 (the crate's `LICENSE-MIT` and `LICENSE-APACHE`).
  The license files contain no copyright line; `Cargo.toml` lists the author
  as Jack Grigg. We rely on the MIT option (section 3.4) and alternatively the
  Apache License 2.0 (section 3.1) is available.
- Modifications: vectors extracted and normalized by scrambler's extraction
  tool; differential vectors are newly generated outputs, not upstream files.
- Attribution: "str4d/fpe (crate `fpe` 0.6.1), MIT OR Apache-2.0."

### 2.6 Capital One FPE (`capitalone/fpe`)

- Source: https://github.com/capitalone/fpe at commit
  `b7dcc90b924e240eac5af5ff2d4d913fbf9985f0`; file `ff1/ff1_test.go`
  (SHA-256 `a3dfbbe0f2d2aa00a87a6c874bb1a85b3800305a7bf53fba92a261662ec7ac6b`).
- Copyright: `Copyright (c) Capital One Services, LLC`; `Copyright 2017 Capital
  One Services, LLC` (SPDX headers in `ff1/ff1.go` and `ff1/ff1_test.go`).
  The `LICENSE` file is the standard Apache License 2.0 with the template
  placeholder `Copyright [yyyy] [name of copyright owner]`; there is no NOTICE
  file.
- License: Apache License, Version 2.0 (section 3.1).
- Material: 14 FF1 vectors (9 NIST samples, `TestLong`, `TestIssue14`, 2
  Examples, `BenchmarkEncryptLong` input) extracted into
  `fpe/testdata/thirdparty/thirdparty_vectors.json` and executed as data by our
  own test harness (`fpe/thirdparty_test.go`). No Capital One test code or
  benchmark code is copied or adapted.
- Modifications: vectors were extracted and normalized by scrambler's
  extraction tool (`tools/extract_vectors/extract.py`); provenance metadata is
  preserved in the JSON. No modification notice is needed for copied files
  because none are copied.
- Attribution: "Based on capitalone/fpe, Copyright (c) Capital One Services,
  LLC, Apache License 2.0."

### 2.7 Ubiq Security (`ubiqsecurity/ubiq-fpe-go`)

- Source: https://github.com/ubiqsecurity/ubiq-fpe-go at commit
  `f0d5bc065c59a766b5e7f69e6eecd895d2112659`; file `ff1_test.go`
  (SHA-256 `d11440de4702a3bb77a8eff27427250f4f49f822e65b85251f850e5cc9076902`).
- Copyright: "Copyright (c) 2021- Ubiq Security, Inc.
  (https://ubiqsecurity.com)".
- License: MIT License (section 3.3).
- Material: 23 FF1 vectors extracted into
  `fpe/testdata/thirdparty/thirdparty_vectors.json`.
- Modifications: vectors extracted and normalized by scrambler's extraction
  tool.
- Attribution: "ubiqsecurity/ubiq-fpe-go, Copyright (c) 2021- Ubiq Security,
  Inc., MIT License."

### 2.8 joshuajorel/scrambler

- Source: https://github.com/joshuajorel/scrambler at commit
  `edf0d1c318fb86f57a118ba5c0d6215e7c38f66e`; files
  `ff1/testdata/thirdparty_vectors.json` (91,389 bytes),
  `ff1/testdata/differential_fpe-rs.json` (606,597 bytes),
  `ff1/testdata/differential_bouncycastle.json` (404,386 bytes), and the
  provenance READMEs under `ff1/testdata/acvp/` and `ff1/testdata/wycheproof/`.
- Copyright: "Copyright 2026 Joshua Jorel Lee".
- License: Apache License, Version 2.0 (section 3.1). No NOTICE file.
- Material: unmodified copies of the three JSON files at
  `fpe/testdata/thirdparty/thirdparty_vectors.json` and
  `fpe/testdata/differential/differential_*.json`; provenance READMEs adapted for
  this repository's local paths.
- Modifications: none to the JSON files. Their content was produced by
  scrambler's tools: `thirdparty_vectors.json` was extracted and normalized from
  four upstream test suites by `tools/extract_vectors/extract.py`, and the
  differential JSONs were generated by `tools/differential/` against the pinned
  Bouncy Castle 1.86 and Rust `fpe` 0.6.1 libraries. Provenance READMEs are
  adapted (paths updated); license and notice text is unchanged. No scrambler
  Go source code is copied.
- Attribution: "Derived vector data from joshuajorel/scrambler, Copyright 2026
  Joshua Jorel Lee, Apache License 2.0."

## 3. Full license texts

### 3.1 Apache License, Version 2.0

Applies to: Project Wycheproof (C2SP/wycheproof), joshuajorel/scrambler, and
capitalone/fpe; and as an alternative to MIT for str4d/fpe. The text below is
the standard Apache License 2.0 terms as distributed in the upstream LICENSE
files. The upstream files append the standard APPENDIX ("How to apply the
Apache License to your work"); per-component copyright notices are given in
section 2 above.

```
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS
```

### 3.2 MIT License (Bouncy Castle licence)

Applies to Bouncy Castle (`bcgit/bc-java`). Verbatim from the upstream
`LICENSE.md` at the pinned commit:

```
MIT License (https://opensource.org/licenses/MIT)

Copyright (c) 2000-2026 The Legion of the Bouncy Castle Inc. (https://www.bouncycastle.org).
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sub license, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions: The above copyright notice and this
permission notice shall be included in all copies or substantial portions of the Software.

**THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.**
```

### 3.3 MIT License (Ubiq Security)

Applies to `ubiqsecurity/ubiq-fpe-go`. Verbatim from the upstream `LICENSE` at
the pinned commit:

```
MIT License

Copyright (c) 2021- Ubiq Security, Inc. (https://ubiqsecurity.com)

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

### 3.4 MIT License (str4d/fpe)

Applies to str4d/fpe (crate `fpe` 0.6.1), one of the two licenses offered by
that project. Verbatim from the upstream `LICENSE-MIT` at the pinned commit
(the file carries no copyright line; the project author is listed in
`Cargo.toml`):

```
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```
