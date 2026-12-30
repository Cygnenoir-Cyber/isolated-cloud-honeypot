# Contributing

Thanks for wanting to help. This project is a single stack honeypot for AWS,
built by Cygne Noir Cyber. Please read this page before you open an issue or
a pull request. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Reporting a security problem

Do not open a public issue for a vulnerability in the honeypot itself (for
example, a way out of the sandbox, past the egress rules, or into the
console). Report it privately through
[GitHub security advisories](https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot/security/advisories/new).

## Before you start

* For anything bigger than a small fix, open an issue first so we can agree
  on the approach.
* Keep each pull request to one change.

## Setting up

You need Python 3.9 or newer and git. You do not need AWS credentials,
Docker or a shell: the tests never call AWS.

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
pytest
```

On Linux or macOS, activate with `source .venv/bin/activate`.

`cfn-lint` checks the CloudFormation template. To build the documentation
site locally, install `requirements-docs.txt` and run `mkdocs serve`.

## Project rules

The tests enforce most of these, so run `pytest` before you push.

* **Instance code uses the standard library only.** Code under `honeypot/`
  runs on Python 3.9 on the instance and may use only the standard library
  and the vendored argon2 wheels.
* **Egress stays S3 only.** The instance reaches nothing but its own bucket
  through the S3 gateway endpoint. Do not add calls to other services or the
  internet.
* **No new running costs.** Changes must not add AWS services or third party
  APIs that cost money beyond the instance itself.
* **No real secrets.** Never commit a real key, password, token or AWS
  account ID. Secrets the decoy plants are generated on the instance. They
  must not copy a real provider's format, and must not share a prefix or any
  other mark that would let someone recognise them.
* **No fixed text on the decoy.** Anything a visitor can see comes from
  `honeypot/persona.py`, so two installs share no page and no long string.
  `tests/test_persona.py` compares installs.
* **Captured credentials are masked before they are stored.** A new field that
  holds visitor input goes through `honeypot/masking.py` first.
* **Detection rules are versioned.** Raise a rule's version, and the version of
  the set, when you change it.
* **No em or en dashes** in code, UI text or documentation.
* **Operator tooling is Python.** The only shell script is
  `deploy/install.sh`, which runs on the instance.
* **Tests come with changes.** New behaviour needs a test in `tests/`.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change, with tests and documentation where needed.
3. Run `pytest` and make sure everything passes.
4. Fill in the pull request template.

A maintainer will review your pull request. Code scanning (CodeQL and
Codacy) runs on every pull request; please fix what it reports.

## Licence

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
