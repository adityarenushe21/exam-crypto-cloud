# P24. Security and Privacy Failures in Popular 2FA Apps

- Authors: C. Gilsenan, F. Shakir, N. Alomar, S. Egelman
- Published: 32nd USENIX Security Symposium, 2023
- Year: 2023
- Type: Conference paper (USENIX Security)
- Link: https://www.usenix.org/conference/usenixsecurity23/presentation/gilsenan
- Free PDF: https://www.usenix.org/system/files/usenixsecurity23-gilsenan.pdf
- Used for: Nayan (access control)

## What it says (in short)

- Studies 22 popular TOTP (authenticator) apps.
- TOTP is better than SMS codes, but many apps back up the secret in weak ways.
- Gives advice for building safer TOTP.

## How it relates to ExamVault

We use standard TOTP with replay protection and show the secret only once. This paper backs TOTP over SMS and lists mistakes to avoid.

## Where to cite it in our report / paper

Access-control section and literature survey.

## IEEE reference

C. Gilsenan, F. Shakir, N. Alomar, and S. Egelman, "Security and Privacy Failures in Popular 2FA Apps," in Proc. 32nd USENIX Security Symposium, 2023.
