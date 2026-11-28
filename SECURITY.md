# Security policy

Report vulnerabilities privately using GitHub's **Report a vulnerability** button.

Niyam only reads local files. In scope:

- Parser crashes or excessive resource use on crafted evidence files.
- Paths that cause Niyam to write outside the requested output file.
- Collector scripts that perform write operations or leak credentials.

Incorrect compliance conclusions are welcome as ordinary issues. Please include a minimal evidence file, and never real secrets or account IDs.
