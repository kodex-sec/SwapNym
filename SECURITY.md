# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report them privately via GitHub: on the repository page open
**Security → Report a vulnerability**. Only the maintainer can see the
report. Please use invented names in your example, never real data.

A real name or a secret that SwapNym overlooks although it should know it
counts as a security problem too.

## Supported versions

Only the latest version on the `main` branch receives fixes.

## How it is protected

- The page listens on 127.0.0.1 only and needs a random token. On a server
  (`--users`) every user signs in with name and password instead and sees
  only their own names. Passwords are stored as salted PBKDF2 hashes,
  sessions only as hashes; after five wrong passwords for a name, every
  further try has to wait longer.
- Requests from other web pages are refused (Host, Origin and content type
  are checked); the page may not load anything from other addresses.
- Recognized secrets are cut out before anything is stored.
- The database is readable only by its owner. It is **not** encrypted: whoever
  can read your files can read the names.
