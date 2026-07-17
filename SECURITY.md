# Security policy

## Supported versions

Context Armor is pre-1.0. Security fixes are applied to the latest published minor version.

## Report a vulnerability

Please use GitHub private vulnerability reporting for the `feelyday/context-armor` repository. Do not open a public issue containing:

- working credentials or tokens;
- real identity, health, financial, or customer data;
- a document that belongs to another person or organization;
- an exploit that could expose scanner input.

If private reporting is temporarily unavailable, open a public issue asking the maintainer to enable a private channel without disclosing technical details.

You can expect an acknowledgement within 7 days and a status update within 30 days.

## Threat model and limits

Context Armor is a preflight detector, not a sandbox:

- A clean scan does not prove that a workspace contains no sensitive data.
- Ignore files depend on the receiving AI tool honoring them.
- Filename rules are signals and can produce false positives.
- Some document types require locally installed extractors.
- OCR is opt-in and can miss stylized, rotated, or low-resolution text.
- Encrypted, corrupted, oversized, and unsupported documents may remain uninspected.
- Malicious local users with filesystem access can alter policies or scanner output.

Rotate exposed credentials even if Context Armor later removes or suppresses the finding.

## Safe test data

Use synthetic, revoked, or vendor-documented test values in issues and pull requests. The test suite must never contain live credentials or real personal data.
