<h1 align="center">Network Penetration Test</h1>

<p align="center">
  A capture-the-flag penetration test against a host running 12 deliberately vulnerable services -<br/>
  web, binary network protocols, cryptography and social engineering.
</p>

<p align="center">
  <code>Python</code> · <code>TCP sockets</code> · <code>PyCryptodome</code> · <code>Linux</code> · <code>Burp / dev tools</code><br/>
  <sub>ANU COMP3704 Computer Systems Security · Assignment 1 · individual</sub>
</p>

---

> This was an authorised exercise against a sandboxed target with fictional data, and the challenges are reused each year, so my exploit scripts and the recovered flags stay private in line with ANU's academic integrity policy. This page is the methodology and the findings. Happy to walk through any of it in an interview.

## The task

I was given one target host and had to find and exploit a vulnerability in every service it exposed. For each port the process was the same: scan, connect (with a browser, dev tools or a raw TCP socket), work out the flaw, exploit it to capture the flag, and write up a fix.

The twelve findings deliberately spanned a wide range of the security landscape:

| Service | Vulnerability | How I exploited it |
|---|---|---|
| HR login (HTTP) | Weak password | Default-credential guessing |
| HR portal (HTTP) | Authentication bypass | Cookie tampering |
| Salary lookup (HTTP) | SQL injection | `' OR 1=1 --` tautology |
| Travel bookings (HTTP) | Weak account recovery | OSINT from a company dossier |
| File service (TCP) | Path traversal | NUL-byte canonicalisation bypass |
| Echo service (TCP) | Out-of-bounds read | Index abuse (Heartbleed-style) |
| "Kerb" auth (TCP) | Tiny key space | Offline AES brute force |
| Robust file service (TCP) | Denial of service | Malformed-input crash |
| Encrypted file service (HTTP) | RSA with reused primes | GCD factorisation |
| Executive email | Social engineering | Display-name spoofing (BEC) |
| FLOP service (TCP) | Security through obscurity | 1-byte tag brute force |
| ETLS handshake (TCP) | 24-bit key | Offline AES brute force |

Below are the highlights from each category.

## Web

The salary endpoint dropped a `name` parameter straight into `SELECT salary FROM users WHERE name = '$name'`, and verbose PHP errors confirmed it. `Alice' OR 1=1 --` closed the string, forced a true condition and commented out the rest, matching every row and releasing the flag. The fix is prepared statements and suppressing database errors.

Another portal set an `auth_token` cookie to `base64("admin")` but then compared the raw value against `"admin"` on the admin page. Changing the cookie from `YWRtaW4=` to `admin` walked straight past the check. Two more fell to a guessable password and to a security question whose answer ("years in government IT") was sitting in the company dossier.

## Binary network services

The most satisfying of these was a file service that blocked `..` with a string check but passed the path to a C-style filesystem call. Injecting a NUL byte mid-sequence (`/../.` `\x00` `./`) meant the filter never saw `..` while the OS treated `\x00` as end-of-string and resolved the parent directory - a canonicalisation mismatch that broke out of the sandbox.

An echo service kept a 256-byte buffer, let the client choose a start index, and echoed back a length equal to the *input* length rather than what was actually written. Priming 26 bytes and then asking it to echo from offset 213 returned 26 bytes of adjacent memory I never supplied - the same class of bug as Heartbleed. Elsewhere, a "robust" file service crashed on a `FILE` command with no path (an application-level DoS), and a custom binary protocol hid its flag behind a single magic tag byte, which I found by brute-forcing all 256 values.

## Cryptography

One server built each RSA modulus `n = p·q` from a fixed pool of only 20 primes. Collecting a handful of moduli across connections and taking pairwise GCDs eventually turned up two that shared a prime (birthday-paradox style), which factors `n` instantly - from there `q`, `φ` and the private key `d = e⁻¹ mod φ` are just arithmetic, and the ciphertext decrypts.

Two other services used AES with artificially small keys: a "Kerberos" ticket keyed by a 10-hex-character string with 5 characters fixed (~2²⁰ possibilities), and an "ETLS" handshake with only 24 unknown key bits. I captured one ciphertext from each and brute-forced the key offline, since ECB is deterministic and needs no live server. The Kerb key fell; the ETLS run completed the whole key space with no hit, which I reported honestly as a likely prefix or format mismatch rather than dressing it up as a success.

## Social engineering

Reconnaissance showed the CEO handed out authorisation codes by email and that the leadership addresses were public. Within the rules of the exercise, I set my mail client's display name to the CTO's and sent a professional-looking request to the CEO, who replied with the flag - a textbook Business Email Compromise, with no server touched, only trust. The write-up recommends SPF/DKIM/DMARC, checking full addresses rather than display names, and out-of-band verification for sensitive requests.

## What I took from it

A single host can be weak in a dozen different ways, and each one needs its own line of attack - but the root causes rhyme. Trusting client-controlled input, mixing string semantics, and weak randomness turned up again and again across completely different services. For every exploit I wrote a concrete mitigation, which is the half of the job that matters in a real penetration-test report, and I kept the one unsuccessful attempt in the write-up rather than hiding it.

<sub>Tools: Python (raw sockets, PyCryptodome, number-theory helpers), browser dev tools, and the Linux terminal for testing against the compiled oracle binaries.</sub>
