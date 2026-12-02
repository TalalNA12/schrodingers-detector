# Security and Safe-Handling Guidelines

## Purpose

Schrödinger's Detector processes untrusted executable files.

Security controls must be considered throughout development.

## Mandatory Rules

1. Never intentionally execute an uploaded sample.
2. Never dynamically load an uploaded executable or DLL.
3. Never upload actual malware to GitHub.
4. Never commit raw ransomware datasets or sample archives.
5. Never transmit samples to external APIs or cloud scanners.
6. Never commit credentials, secrets, or sensitive databases.
7. Treat uploaded filenames and file contents as untrusted.
8. Use harmless PE fixtures during initial development.
9. Introduce actual malware only after an approved isolated
   analysis environment has been established.

10. Do not interpret a benign prediction as proof of file safety.

## Sample Handling

The repository is public and must contain source code,

documentation, and reviewed non-sensitive test material only.

Actual malware samples must remain outside the repository

and outside ordinary development environments.

Do not execute, preview through unsafe tools, or open suspicious

samples using operating-system file associations.

## Analysis Environment

Before actual ransomware samples are introduced:

- Obtain appropriate laboratory approval.
- Establish a dedicated isolated analysis environment.
- Disable unnecessary networking.
- Disable shared folders and shared clipboard access where
  appropriate.

- Apply restricted filesystem permissions.
- Use bounded analysis resources.
- Verify that uploaded files are not intentionally executed.

The development virtual environment is not a malware sandbox.

## Backend Requirements

- Bind local development services to the loopback interface.
- Validate file size and format.
- Never use an untrusted filename as a filesystem path.
- Apply resource and processing limits.
- Handle malformed PE files safely.
- Avoid retaining raw uploaded executable payloads.
- Use parameterized database operations.
- Avoid exposing internal tracebacks to users.

Upload buffering and temporary storage behavior must be reviewed

before processing actual malicious binaries.

## Git Safety

The .gitignore file reduces the risk of accidental commits.

However, .gitignore is not a security boundary and does not

protect files that have already been tracked or force-added.

Always inspect staged files before committing or pushing.

## Machine Learning Safety

- Use approved and trusted model artifacts.
- Keep training and inference pipelines separate.
- Do not deserialize untrusted model files.
- Record model versions and feature schemas.
- Never fabricate predictions or evaluation metrics.

## Known Limitations

Static analysis reduces risks associated with intentional malware

execution but does not eliminate all risks.

Malformed files may exploit vulnerable parsing libraries.

The prototype must not be described as guaranteeing zero risk,

complete ransomware detection, or definitive file safety.
