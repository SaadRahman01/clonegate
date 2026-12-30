# Contributing

Bug reports, ideas and pull requests are welcome.

- Run `python3 -m unittest` before opening a pull request. Node and PHP tests
  are skipped if those aren't installed.
- Add a test for any behaviour you change.
- Keep it free of dependencies and independent of the protected project's
  language or framework.

Good places to start:

- Keeping users logged in on the clone across resets
- Pairing for social login and single sign-on
- Noticing silent changes to the clone, such as unexpected files or data
- Streaming, chunked uploads and WebSockets

The apps in `demo.py` and `testapps/` are vulnerable on purpose. Never deploy
them.

Found a way to get an attack past CloneGate that isn't listed under "Known
limits"? Please follow [SECURITY.md](SECURITY.md) instead of opening an issue.
