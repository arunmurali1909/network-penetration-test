<h1 align="center">🛡️ Network Penetration Test: 12 Vulnerable Services</h1>

<p align="center">
  <b>A full capture-the-flag (CTF) penetration test against a target host running 12 deliberately vulnerable services — spanning web, binary network protocols, cryptography and social engineering.</b><br/>
  ANU COMP3704 Computer Systems Security · Assignment 1 · Individual
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Linux-Terminal-FCC624?logo=linux&logoColor=black" />
  <img src="https://img.shields.io/badge/Burp/DevTools-Web-orange" />
  <img src="https://img.shields.io/badge/Sockets-TCP-informational" />
  <img src="https://img.shields.io/badge/Focus-Offensive_Security-critical" />
</p>

> **Note:** This was an authorised university exercise against a sandboxed target with fictional data. The challenges are reused each year, so my exploit scripts and the recovered flags are kept private in line with ANU's academic integrity policy. This page documents the methodology, the vulnerabilities and how I exploited each one. I'm happy to walk through the work in an interview.

---

## 📌 Overview

I was given a single target host and had to find and exploit a vulnerability in each service it exposed. My workflow for every port:

1. **Reconnaissance** — port scan, then connect to each service with a browser, browser dev tools or a raw TCP socket
2. **Identify the flaw** — read the behaviour and any hints, and classify the vulnerability
3. **Exploit** — craft the request, payload or script to break it
4. **Capture the flag** and **write up a mitigation** for each finding

The 12 findings cover a deliberately broad range of the security landscape:

| # | Service | Vulnerability class | Technique |
|---|---|---|---|
| 1 | HR login (HTTP) | Weak password | Default-credential guessing |
| 2 | HR portal (HTTP) | Authentication bypass | Cookie tampering |
| 3 | Salary lookup (HTTP) | **SQL injection** | Tautology (`' OR 1=1 --`) |
| 4 | Travel bookings (HTTP) | Weak account recovery | OSINT from a company dossier |
| 5 | File service (TCP) | Path traversal | **NUL-byte canonicalization bypass** |
| 6 | Echo service (TCP) | Out-of-bounds read | Index abuse (Heartbleed-style) |
| 7 | "Kerb" auth (TCP) | Weak key space | Offline AES brute force |
| 8 | Robust file service (TCP) | Denial of service | Malformed-input crash |
| 9 | Encrypted file service (HTTP) | **RSA with reused primes** | GCD factorisation |
| 10 | Executive email | Social engineering | Display-name spoofing (BEC) |
| 11 | FLOP service (TCP) | Security through obscurity | 1-byte tag brute force |
| 12 | ETLS handshake (TCP) | Weak key (24-bit) | Offline AES brute force |

---

## 🌐 Web application attacks

- **SQL injection (Port 8936).** A salary endpoint concatenated a `name` parameter straight into `SELECT salary FROM users WHERE name = '$name'`. Verbose PHP errors confirmed the injection point. I used the classic tautology `Alice' OR 1=1 --` to close the string, force a true condition and comment out the rest, which matched all rows and released the flag. **Fix:** prepared statements with bound parameters and suppressed DB errors.
- **Authentication bypass by cookie tampering (Port 7543).** The login set an `auth_token` cookie to `base64("admin")`, but the admin page compared the *raw* value against `"admin"`. I changed the cookie from `YWRtaW4=` to `admin` and reached `/admin.php` directly. **Fix:** server-side sessions or signed tokens, consistent encoding, and re-checking authorisation server-side.
- **Weak credentials & recovery (Ports 1458, 9904).** One portal fell to the common password `password1`; another let me reset the admin password by answering a security question ("years in government IT"), whose answer was sitting in the company dossier. **Fix:** strong password policy, rate limiting, MFA, and no knowledge-based recovery questions.

## 🔌 Binary network service attacks

- **NUL-byte path traversal (Port 2113).** A file service blocked `..` with a string check, but the underlying filesystem call used C-string semantics. I injected a NUL byte mid-sequence (`/../.\x00./`) so the filter didn't see `..` while the OS treated `\x00` as end-of-string and resolved the parent directory — letting me list and read a file outside the sandbox. **Fix:** canonicalize with `realpath`, reject NUL bytes, use `openat`/`O_NOFOLLOW`.
- **Out-of-bounds read, Heartbleed-style (Port 3541).** An echo service kept a 256-byte buffer, let the client pick a start index, and echoed back a length equal to the *input* length rather than the bytes actually written. By priming 26 bytes and then asking it to echo from offset 213, I read 26 bytes of adjacent memory I never supplied — including the flag. **Fix:** bounds-check both offset and length, and never store secrets in the same buffer as user data.
- **Denial of service (Port 6634).** A "robust" file service crashed when sent a `FILE` command with no path, dereferencing empty input with no validation. **Fix:** validate input, handle errors gracefully, run under a watchdog.
- **Security through obscurity (Port 5539).** A custom `FLOP` binary protocol hid its flag behind a single "magic" 1-byte tag. I brute-forced all 256 tag values over raw sockets and found tag `0xC0` returned the flag in plaintext. **Fix:** never rely on hidden constants for access control; authenticate and rate-limit.

## 🔑 Cryptographic attacks

- **RSA with reused primes (Port 5539/5536).** The server built each modulus `n = p·q` by picking two primes from a fixed pool of only 20. Collecting a handful of `(n, c)` samples across connections, I computed pairwise **GCDs** until two moduli shared a prime (birthday-paradox style). That instantly factors `n`: with `p` and `q` I derived `φ`, the private key `d = e⁻¹ mod φ`, and decrypted the ciphertext. **Fix:** fresh, random, high-bit primes per keypair from a vetted CSPRNG; prefer RSA-OAEP + AES-GCM.
- **Weak key spaces (Ports 1718 & 9357).** Two services used AES with artificially tiny keys: a "Kerberos" ticket keyed by a 10-hex-char string with 5 characters fixed (~2²⁰ keys), and an "ETLS" handshake with only 24 unknown key bits (~2²⁴). I captured one ciphertext each and **brute-forced the key offline** (ECB is deterministic, so no live server needed), detecting success by scanning the decrypted output for a known marker. This recovered the Kerb key (AES-256 over the full SHA-256 digest); the ETLS run completed the full keyspace without a hit, which I documented as a likely prefix/format mismatch rather than claim a false success. **Fix:** full-entropy 128-bit keys, authenticated modes (GCM/ChaCha20-Poly1305), and a proper KDF.

## 🎭 Social engineering (authorised)

- **Executive impersonation / Business Email Compromise (Port/task 10).** Reconnaissance showed the CEO distributed authorisation codes by email and that leadership addresses were public. Within the rules of the exercise, I set my mail client's **display name** to the CTO's and sent a professionally worded request to the CEO, who replied with the flag. This demonstrates a classic BEC path: no server was compromised, only human trust. **Fix:** enforce SPF/DKIM/DMARC, train staff to check full addresses not just display names, require out-of-band verification for sensitive requests, and tag external email.

---

## 🛠️ Tools & Skills

**Offensive techniques:** SQL injection, authentication bypass, path traversal, out-of-bounds memory disclosure, denial of service, offline key brute force, RSA factorisation, social engineering / BEC<br/>
**Scripting:** Python (raw TCP sockets, PyCryptodome, `pow`/`gcd`/`invmod` number theory), payload crafting, brute-force drivers with early exit<br/>
**Web:** HTTP, browser dev tools, cookies and sessions, PHP/SQL behaviour analysis<br/>
**Cryptography:** RSA, AES (ECB), key spaces and entropy, SHA-256 key derivation<br/>
**Process:** reconnaissance → exploitation → **responsible write-up with a mitigation for every finding**

## 📚 What I learned

- **Breadth of the attack surface:** a single host can be weak in a dozen different ways, and each service needs its own line of attack
- **Common root causes repeat:** trusting client-controlled input, mixing string semantics, and weak randomness turned up again and again across very different services
- **Defence is the other half:** for every exploit I wrote a concrete mitigation, which is how I'd frame findings in a real penetration-test report
- **Ethics and scope:** this was an authorised exercise against a sandboxed target, and the write-up reflects how to report findings responsibly, including the one attempt that didn't succeed
