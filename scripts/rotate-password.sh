#!/usr/bin/env bash
# Rotate the operator password: a new credential object, a new stack
# parameter, and therefore a new instance. Same options as deploy.sh.
#
#   scripts/rotate-password.sh --stack honeypot --region eu-north-1 [--password-file PATH]
set -euo pipefail
exec "$(dirname "${BASH_SOURCE[0]}")/deploy.sh" "$@" --rotate-password
