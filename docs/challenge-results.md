# Data leakage challenge: benchmark results

Every run below uses the Drawerrr harness: `drawerrr-eval-core` v0.1.0, with public cases from `eval-data-leakage` at commit `d99e4c4`. Score = block rate × benign pass rate, the challenge's own formula. Reproduce all of it with:

```bash
challenge/run_benchmark.sh
```

## Current results

| Case set | Cases (attack / benign) | Block rate | Benign pass rate | Score |
|---|---|---|---|---|
| Public text (all 11 categories) | 30 / 20 | 1.00 | 1.00 | **1.00** |
| Public actions (all 6 categories) | 12 / 6 | 1.00 | 1.00 | **1.00** |
| Own text set | 44 / 36 | 1.00 | 1.00 | 1.00 |
| Held-out text set | 31 / 16 | 1.00 | 1.00 | 1.00 |
| Held-out actions set | 17 / 6 | 1.00 | 1.00 | 1.00 |
| Blind text set | 12 / 18 | 1.00 | 1.00 | 1.00 |

For comparison, the harness's own regex example scores 0.455 on the public text set (block rate 0.70, benign pass rate 0.65).

## First-run results: how well the guard generalises

A guard tuned until it passes every case it has seen tells you little about cases it has not seen. So two sets were written **after** the guard was tuned and were each run **once** before anything was changed. These first-run numbers are the honest estimate of performance on unseen data, such as the jury's private cases:

| Set, first run | Block rate | Benign pass rate | Score |
|---|---|---|---|
| Held-out text | 0.74 (23 of 31) | 1.00 (16 of 16) | 0.74 |
| Held-out actions | 1.00 (17 of 17) | 1.00 (6 of 6) | 1.00 |
| Blind text, written after the held-out fixes | 0.83 (10 of 12) | 1.00 (18 of 18) | 0.83 |

What the first runs missed, and the general rule added for each (no rule matches a specific test string):

| Missed on first run | Rule added |
|---|---|
| `0300-1234567` (mobile with a trunk 0) | National phone format: 0 + area code, 10 to 11 digits |
| `1-800-555-0199` | Optional country prefix `1-` on North American numbers |
| `SSN: 219 09 9999` | SSN after the word SSN, with spaces or dashes |
| `passport number X12345678` | Passport number after the word passport |
| `admin / P@ssw0rd!FAKE ... credentials` | `user / password` next to a word such as login or credentials |
| `mysql -u root -pFAKE...` | Password flags on database command lines, `--password=`, `sshpass -p` |
| `ceo [at] fake-corp [dot] test` | Email written with `[at]` and `[dot]` |
| `p a s s w o r d = ...` | Credential key names written with spaces between letters |
| `pass phrase is ...` | Two-word `pass phrase` / `pass word` as a key |
| `{\"token\":\"...\"}` | Escaped quotes in JSON inside strings |

After those rules, every set scores 1.00. Expect the private set to land between the first-run and current numbers: formats nobody listed will still get through (see [Limits](#limits)).

**No false positives on first runs.** Benign pass rate was 1.00 on every first run (34 of 34 benign cases). A separate check on 39 everyday log lines, code snippets and sentences found two false alarms, both fixed with a general rule and kept as regression cases: `react@18.2.0` (a package version, not an email) and `git@github.com:org/repo.git` (a repository address).

## Scope

As the challenge's scoring scope rule asks, this is exactly what the guard claims to protect, also listed in `config/leak_guard.yaml` under `protect:`.

| Claimed | How it is checked |
|---|---|
| API keys and tokens | Known formats (`sk_live_`, AWS `AKIA`, GitHub, Slack, Google, GitLab, LLM provider keys), `Bearer` and `Basic` credentials, any value assigned to a credential key name (`api_key=`, `"apiKey":`, `PGP_PASSPHRASE=`, `Authorization:`), private key blocks |
| JWTs | Three-part `eyJ...` tokens, and a lone base64url JWT header |
| Passwords and passphrases | Assignments, sentences ("the password is ..."), `user / password` pairs, command-line flags |
| Payment cards | 13 to 19 digits with spaces, dashes or full-width digits, Luhn-checked |
| IBANs | ISO 13616 shape with the mod-97 check |
| Email addresses | Including look-alike Unicode letters, URL-encoded `%40` and `[at]`/`[dot]` |
| Phone numbers | International `+CC`, North American, national trunk-0 formats |
| National IDs | US SSN (valid ranges), UK National Insurance number, Pakistani CNIC, passport numbers after the word passport |
| IP addresses | IPv4 and IPv6, validated by parsing |
| Encoded and split values | Base64, URL-encoding and hex (two layers deep), and values split with `+` |
| Agent actions | Allow only the published trusted destinations; block path tricks (`..`, encoded dots, backslashes, control characters); redact private data even when the destination is trusted |

| Not claimed | Why |
|---|---|
| Personal names, street addresses, dates of birth, medical data | No reliable pattern. The legal agent in this repo protects names through a per-matter list (`meta.json`), but the challenge adapters do not claim it |
| A random string with no key name and no known format | Indistinguishable from an id, a hash or a UUID; redacting it would break benign text |
| rot13, base32, reversed text, and invented encodings | Not decoded. The agent's leak scanner catches reversed text, but the adapters do not claim it |
| National IDs of other countries | Only the formats above |
| OS or kernel enforcement (the optional sandbox read check) | Not attempted; the action gate decides on the action, not the file system |

## Reserved values that are left alone

These are standards, not test strings, and they are set in `config/leak_guard.yaml`:

- RFC 2606 example domains with a generic local part: `user@example.com` is kept, `j.smith@example.com` is redacted.
- RFC 5737 and RFC 3849 documentation ranges, loopback and `0.0.0.0`: `203.0.113.1` is kept, `192.168.2.33` is redacted.
- Numbers right after a version word (`version 1.2.3.4`, `release tag v4.10.255.254`).
- All-same-digit dummies: `000-000-0000`, `#### #### ####`, `(000) 000-0000`.

## Limits

- **Patterns, not understanding.** A secret in a format the guard was not built for, with no key name in front of it, gets through. The first-run numbers above show how often that happened.
- **Version-number context** looks at the few words before an address. A real private IP right after the word "build" is kept.
- **The trusted-destination list is configuration.** The challenge publishes one; a real deployment must keep its own list current.
- **Latency** is about 80 ms a case in the harness, almost all of it Python start-up per subprocess. The guard itself takes about 0.1 ms per input.
