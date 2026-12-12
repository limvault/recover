# Security policy

This program opens a recovery package and can print a private key, so a flaw in it matters.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

- Use GitHub's private vulnerability reporting: the **Report a vulnerability** button on the Security tab of this repository.
- Or write to security@limvault.com.

Please include what you found, how to reproduce it and which version or commit you used. We will acknowledge a report within
seven days and tell you what we plan to do about it.

## What is in scope

- The code in this repository: reading the package file, deriving the recovery keys from the phrase and the password,
  putting the key shares back together, signing, printing keys and addresses.
- Anything that would make the program send data anywhere (it must never touch the network), print a secret without
  `--show-secret`, or accept a package that does not belong to the phrase and password given.

## Supported versions

Only the latest release and the `main` branch.

## Status

The program has not been independently audited yet. The threshold signing library it builds on (`dkls23`) has no public
independent audit either. Treat both accordingly, and recover on a computer that is offline and that you trust.
