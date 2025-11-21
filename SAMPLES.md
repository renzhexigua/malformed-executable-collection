# Sample Index

This document provides detailed annotations for each sample file in this repository, including anomaly descriptions, context, and file hashes.

Each entry should include (when available):
- **SHA256**: File hash (also used as filename)
- **Type**: File type (PE/ELF) and signature status
- **Anomaly**: Description of structural anomaly
- **Context**: Background and reason for inclusion
- **Tools Affected**: Which tools fail or pass
- **Notes**: Additional information

---

## PE Files

**SHA256**: `13842116F927E3A652DB1ED1ECDF28E59F033120FA35903A3AEDE1258EA456DD`

**Type**: Signed PE executable

**Anomaly**: Trailing garbage after PKCS#7 structure in code signature section. The file contains additional data appended after the valid signature data within the signature section. The signature section length field includes both the valid signature data and the appended portion, making the PE structure technically valid. However, the PKCS#7 signature data structure itself (ASN.1 encoded) has a length field that only covers the valid signature portion, excluding the appended data. This creates a conflict: the PE structure indicates the signature section is longer, but the ASN.1 structure within indicates a shorter length. The appended data contains the identifier `0xFEED FACE FEED FACE` and appears to be used for tracking or identification purposes rather than containing shellcode.

**Structure Diagram**:

```
┌────────────────────────────────────────────────────────────────┐
│                        EXE Structure                           │
│                                                                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  Signature Section Definition                            │  │
│  │  Position: 0x100  |  Length: 0x100 bytes                 │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                │
│  Offset 0x100                                                  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  Real Signature Data                                     │  │
│  │  ┌────────────────────────────────────────────────────┐  │  │
│  │  │  Data Length: 0x90 bytes (ASN.1 length field)      │  │  │
│  │  │  [Valid PKCS#7 Signature Data]                     │  │  │
│  │  └────────────────────────────────────────────────────┘  │  │
│  │                                                          │  │
│  │  ┌────────────────────────────────────────────────────┐  │  │
│  │  │  Appended 0x10 bytes                               │  │  │
│  │  │  [Trailing Data: 0xFEED FACE FEED FACE ...]        │  │  │
│  │  └────────────────────────────────────────────────────┘  │  │
│  │                                                          │  │
│  │  Total Length: 0x90 + 0x10 = 0x100 bytes                 │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  Parsing Conflict:                                       │  │
│  │                                                          │  │
│  │  • EXE structure parsing: signature data is 0x100 bytes  │  │
│  │    → Passes 0x100 bytes to decoder                       │  │
│  │                                                          │  │
│  │  • ASN.1 decoder parsing: should terminate after 0x90    │  │
│  │    → Discovers additional 0x10 bytes                     │  │
│  │    → Does not conform to ASN.1 format                    │  │
│  │    → Error: "trailing garbage after PKCS#7 structure"    │  │
│  └──────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────┘
```

**Context**: This sample originates from the SilverFox (银狐) attack campaign, specifically used as a white file in DLL side-loading attacks. The file was collected during analysis of this attack campaign.

**Tools Affected**:
- Passes: Windows signature verification tools (signtool), Windows file properties signature view (right-click Properties → Digital Signatures)
- Fails: relic@8.2.0 verify with error: `code signature: pkcs7: trailing garbage after PKCS#7 structure`

**Notes**: Analysis suggests the attacker manipulated the signature section length field to append additional data after the valid signature. Since the signature data structure itself cannot be modified (as it would invalidate the signature), the appended portion is not included in the ASN.1 length field, creating the structural anomaly. A similar sample was found on ThreatBook (微步), which shares the same signature but differs in the signature section length and appended payload content. Comparison with legitimate Nvidia-signed files shows they do not contain such trailing data with the `0xFEED FACE FEED FACE` identifier. The appended content is relatively short and likely serves as a tracking identifier or marker to distinguish delivery targets, rather than containing hidden shellcode. When decoded, it may reveal a string or identifier string.

---

**SHA256**: `BD544BA84F92D812DD5E08DBC5372D235A258B291F5D89A1F6DE6E4D9D8F52E7`

**Type**: Signed PE executable

**Anomaly**: Security Directory (signature section) overlaps with a PE section's raw data region according to relic's validation logic, but is actually located in the padding/overlay area of the `.reloc` section, which is compliant with Microsoft PE specification.

**Context**: This sample originates from Shadow Defender component. The file was collected during analysis of legitimate signed binaries that pass Windows verification but fail relic verify.

**Tools Affected**:
- Passes: Windows signature verification tools (signtool), Windows file properties signature view (right-click Properties → Digital Signatures)
- Fails: relic@8.2.0 verify with error: `ERROR: existing signature overlaps with PE sections`

**Technical Analysis**:

According to Microsoft PE specification ([PE Format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)):

- The Security Directory address in DataDirectory is a **file offset (file pointer)**, not an RVA, and WIN_CERTIFICATE does not map to memory (it is a data block independent of the section table).
- Section real data boundaries are determined by `PointerToRawData` and `SizeOfRawData`. `PointerToRawData` must be aligned to FileAlignment, while `SizeOfRawData` itself may not be aligned; the resulting padding/overlay area does not belong to the section's "valid data".
- Security Directory is not part of the Section category and does not need to comply with the requirement that section starting addresses must be FileAlignment-aligned.
- Therefore, according to the specification, as long as the Security Directory **does not start within the valid range described by `PointerToRawData` <-> `PointerToRawData + SizeOfRawData - 1`**, even if the signature starting address is not aligned upward to the FileAlignment boundary, it is acceptable (located in the padding/overlay area).

Analysis using PE-bear and CFF Explorer confirms that the signature section's starting position is indeed within the `.reloc` section's region, but it is located in the padding area after the section's valid data, which is compliant with the PE specification.

**Notes**: This case demonstrates a false positive in relic@8.2.0's validation logic. The tool incorrectly flags legitimate signatures that are placed in section padding/overlay areas. Relic addressed a related issue in [commit d69e729](https://github.com/sassoftware/relic/commit/d69e7299cf42d03636b5869fbe1c6d924c8d34d8) which fixed signing validation for unpadded last sections (specifically for Delphi compilers). While this sample is not compiled with Delphi, it highlights similar validation logic issues where relic's strict checks may incorrectly reject PE files that are compliant with Microsoft's specification. The file demonstrates that legitimate compilers and signing tools may place signatures in padding areas, which is perfectly valid according to the PE format specification.

---

## Adding New Entries

When adding a new sample, create an entry with the following information:

**Example format:**

```
**SHA256**: `a3f5b8c9d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8`
**Path**: `PE/signed/relic-verify-fail/a3f5b8c9d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8.exe`
**Type**: Signed PE executable
**Anomaly**: PE header size field mismatch - the SizeOfHeaders field in the PE header does not match the actual header size, causing relic verify to fail while Windows signature verification passes.
**Context**: Found during analysis of signed binaries that pass Windows verification but fail relic. This sample was collected from vendor X, version Y during routine security analysis.
**Tools Affected**:
- Passes: Windows signtool verify, Windows Defender signature check
- Fails: relic verify (reports "PE header size mismatch")
**Notes**: This appears to be a legitimate signed binary from a well-known vendor, suggesting the issue may be in how relic performs stricter validation compared to Windows standard tools.
```

You can also use a more narrative format:

```
**SHA256**: `a3f5b8c9d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8`

This signed PE executable (`PE/signed/relic-verify-fail/`) was discovered during routine analysis of vendor-signed binaries. The file passes Windows signature verification using standard tools (signtool, Windows Defender), but fails relic verify with a "PE header size mismatch" error. Investigation revealed that the SizeOfHeaders field in the PE header does not accurately reflect the actual header size, which is acceptable to Windows but violates relic's stricter structural validation rules. This sample demonstrates how different verification tools can have varying tolerance levels for PE structure anomalies.
```
