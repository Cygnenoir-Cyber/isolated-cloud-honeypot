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
* **Free services only.** Changes must not add AWS services or third party
  APIs that cost money.
* **No real secrets.** Never commit a real key, password, token or AWS
  account ID. Fake secrets on the decoy are obvious canaries
  (`CANARY-<id>-<LABEL>-NOT-A-SECRET`).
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
