# NIST ACVP FF1 vectors

`internalProjection.json` is an unmodified copy of the ACVP-AES-FF1-1.0 sample
vector set published by NIST in the ACVP-Server repository:

| | |
|---|---|
| Source | <https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json> |
| Repository | `usnistgov/ACVP-Server` |
| Commit | `975de31eb83d87039ec88934fdc47d8c312b892d` (tag `v1.1.0.43`, 2026-08-12) |
| Path | `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` |
| Git blob SHA-1 | `39faea241274305417050ac2b75f599d89ff1334` |
| SHA-256 | `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee` |
| Size | 245,988 bytes |
| Contents | 30 test groups × 25 test cases = 750 cases (AES-128/192/256, radix 2, 4, 16, 32, 64; encrypt and decrypt; tweaks of 0–128 bits) |

This copy was obtained unmodified from `joshuajorel/scrambler` at commit
`edf0d1c318fb86f57a118ba5c0d6215e7c38f66e`, path
`ff1/testdata/acvp/internalProjection.json`; that file is byte-identical to
the upstream file at the pinned commit above. No modifications have been made
to the JSON. Integrity is checked by `TestTestdataIntegrity` in root `kat_test.go`
against the SHA-256 and blob hash recorded here. Every case satisfies
radix^n ≥ 1,000,000, so all 750 are expected to pass (none are rejected by
the domain-size rule).

## License / notice

This data was developed by NIST. The ACVP-Server repository has no LICENSE or
NOTICE file; it carries the following notice in its `README.md`, reproduced in
full as it requires:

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

Source: National Institute of Standards and Technology (NIST), Cryptographic
Algorithm Validation Program. The JSON file has not been modified; see
`docs/THIRD_PARTY_NOTICES.md` for full attribution.
