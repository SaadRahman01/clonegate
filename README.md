# CloneGate

Every request hits a disposable **clone** of your project first. It reaches the
**real** project only if the clone handles it safely.

```
visitor -> CloneGate -> clone (fake data)
                          | crashed, hung or leaked? -> blocked + logged
                          | fine
                          v
                        real project -> visitor
```

Traffic mirroring tools also copy requests to a second server, but normally
ignore its answer. CloneGate waits for it and uses it as the verdict.

**Status: early prototype.** Not ready to protect a production site.

## Try it

Needs Python 3.10+ and nothing else.

```
python3 demo.py
python3 -m unittest
```

## Use it with your project

1. Run a second copy of your project with **fake data**, its own database, and
   no access to real email, payments or other outside services.
2. Plant canaries: fake secrets, such as an invented admin note, that no normal
   request should ever return. List them under `canaries`.
3. Copy `config.example.json` to `config.json`, set the `clone` and `real`
   addresses, then run `python3 clonegate.py -c config.json`.
4. Start in `monitor` mode, which logs but never blocks. Read
   `clonegate.jsonl`, fix false alarms, then switch to `enforce`.
5. Make sure the real project can only be reached through CloneGate.

## What gets blocked

| Clone's behaviour | Reason in log |
|---|---|
| Returns a 5xx error | `clone_error_500` |
| Crashes or can't be reached | `clone_crashed_or_unreachable` |
| Takes too long | `clone_timeout` |
| Returns a planted fake secret | `canary_leaked` |
| Shows an error trace or system file | `leak_pattern_N` |
| Returns an unusually large response | `clone_response_too_large` |

## Works with any stack

CloneGate only looks at HTTP, so the project can be Node, PHP, Python, Java, Go
or anything else, with no code changes.

Logins work the same way. When someone logs in, the clone and the real project
each create their own session. CloneGate compares the two replies, remembers
which values match, and swaps in the clone's value when testing later requests.
It understands cookies, JSON tokens, token headers and hidden form fields.

The tests check this with a Node app (JSON bearer token), a PHP app (built-in
sessions) and a Python app (cookie and CSRF form).

## Known limits

- **Accounts must exist on the clone.** New signups through CloneGate are
  created on both. Existing users need a matching login on the clone, or their
  requests are tested as logged out. The log shows `"session_paired": false`.
- **Some logins can't be paired:** codes sent by email or SMS, single sign-on
  and social logins, and tokens built inside the browser.
- **Restarts.** Pairs are kept in memory, so users must log in again after
  CloneGate restarts before their sessions are tested properly.
- **Clone drift.** The clone's data differs from the real data, so some attacks
  work on one and not the other. Reset the clone often.
- **Silent attacks.** Damage that doesn't change the clone's response, such as
  a quiet data change, is not noticed. Encoded leaks are missed too.
- **Availability.** If the clone is down, enforce mode blocks everyone.
- **Speed.** Each request waits for two servers.
- **Privacy.** The clone receives real visitors' requests, including cookies
  and passwords. Protect it. `strip_from_clone` can remove headers.
- No WebSockets, streaming or chunked uploads. Put a TLS proxy in front for HTTPS.
  `X-Forwarded-For` will then show that proxy's address.

This is an extra layer. It does not replace fixing bugs or patching.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as
described in [SECURITY.md](SECURITY.md).

## License

MIT
