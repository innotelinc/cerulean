#!/bin/sh
# Stops the authentik profile before it starts when the mail secret is absent.
#
# Without this check a missing bind source becomes a directory, and authentik
# starts with a directory where /etc/authentik/config.yml should be.
#
# docker-compose.yml runs this in the `secrets-check` service, and
# `authentik-server` waits for it:
#   depends_on: { secrets-check: { condition: service_completed_successfully } }
#
# Prints the command that makes the file, taken from the template in the repo.
set -eu

SECRET=/secrets/authentik-email.yml
TEMPLATE=secrets/authentik-email.yml.example

fail() {
    printf '\nERROR: %s\n\n' "$1" >&2
    printf 'Make the file from the template in the repo:\n\n' >&2
    printf '  cp %s secrets/authentik-email.yml\n' "$TEMPLATE" >&2
    printf '  chmod 400 secrets/authentik-email.yml\n\n' >&2
    printf 'Put the SMTP password in it, then run this command again.\n' >&2
    exit 1
}

# A directory is what Docker makes at a missing bind source: catch it by name so
# the operator removes it instead of filling it in.
if [ -d "$SECRET" ]; then
    fail "secrets/authentik-email.yml is a directory, not a file. Docker made it when the file was missing. Remove it first with: rm -rf secrets/authentik-email.yml"
fi

if [ ! -f "$SECRET" ]; then
    fail "secrets/authentik-email.yml is missing."
fi

password=$(sed -n 's/^[[:space:]]*password:[[:space:]]*//p' "$SECRET" | head -n 1)

if [ -z "$password" ]; then
    fail "secrets/authentik-email.yml has no password line."
fi

case "$password" in
    "<"*)
        fail "secrets/authentik-email.yml is still the template: the password line holds <the SMTP password ...>."
        ;;
esac

echo "secrets/authentik-email.yml: present"
