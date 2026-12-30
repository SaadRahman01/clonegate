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

## Try it with Docker

```
docker compose up --build
```

This starts a buggy demo app twice, as clone and real, behind CloneGate. In a
second terminal:

```
curl "http://localhost:8080/notes?owner=ali"
curl "http://localhost:8080/notes?owner=x%27%20OR%20%271%27=%271"
```

The first works. The second is an attack and is blocked. The verdicts appear
in the first terminal. `sh docker/test.sh` checks the whole setup.

### Your own project in Docker

1. In `compose.yml`, replace the `clone` and `real` services with your project.
   Keep the `networks` lines: they stop the clone from reaching the internet or
   the real project, and stop visitors from going around the gate.
2. If your project uses a database, give each side its own: one on
   `clone_only` with fake data, one on `real_only`.
3. In `docker/gate.json`, set the addresses and your own canaries, and start
   with `"mode": "monitor"`.

### Resetting the clone

`./reset-clone.sh` replaces the clone with a fresh copy, and
`./reset-clone.sh 1440` repeats that every day. With `clone_wait` set, visitors
wait a few seconds during a reset instead of being blocked.

Don't give the clone named volumes, because a reset keeps those. **A reset also
logs everyone out of the clone** and removes accounts created since it started,
so those users aren't fully tested until they log in or sign up again. Reset at
quiet times, and look in the log for requests where `clone_status` and
`real_status` differ.

## Use it without Docker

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
- **Clone resets** lose sessions and new accounts, as described above.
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
