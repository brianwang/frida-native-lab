Contributions are welcome when they stay inside the lab's scope: fixes and
improvements to the bundled target, hooks, runner, tests, CI, and docs. The
target must remain deliberately vulnerable and self-contained; do not add code
that targets third-party applications, DRM, anti-cheat, or license servers.
Open an issue or pull request, keep the change focused, and run `make`,
`python -m pytest`, and `python -m flab demo` before sending it.

Hooks should stay readable for learners: prefer `Interceptor.attach` over
`replace`, explain the symbol or address being used, and add a scenario in
`flab/scenarios.py` plus a pytest case for any new technique. By contributing
you agree that your changes are licensed under the repository's MIT license.
