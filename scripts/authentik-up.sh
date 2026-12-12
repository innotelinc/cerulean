#!/bin/sh
# Starts the authentik profile, but only when the mail secret is in place.
#
#   ./scripts/authentik-up.sh              # like: docker compose --profile authentik up -d
#   ./scripts/authentik-up.sh --build      # other words go to `docker compose up`
#
# Compose cannot say anything useful when the file is missing: it shows Docker's
# own error, and a helper container's output is never printed. So this script
# checks first, prints the hint, and only then calls compose.
set -eu

cd "$(dirname "$0")/.."

SECRET=secrets/authentik-email.yml
TEMPLATE=secrets/authentik-email.yml.example

fail() {
    printf '\nERROR: %s\n\n' "$1" >&2
    printf 'Make the file from the template in the repo:\n\n' >&2
    printf '  cp %s %s\n' "$TEMPLATE" "$SECRET" >&2
    printf '  chmod 400 %s\n\n' "$SECRET" >&2
    printf 'Put the SMTP password in it, then run this script again.\n' >&2
    exit 1
}

# A directory is what Docker makes at a missing bind source on other hosts.
if [ -d "$SECRET" ]; then
    fail "$SECRET is a directory, not a file. Remove it first with: rm -rf $SECRET"
fi

if [ ! -f "$SECRET" ]; then
    fail "$SECRET is missing."
fi

password=$(sed -n 's/^[[:space:]]*password:[[:space:]]*//p' "$SECRET" | head -n 1)

if [ -z "$password" ]; then
    fail "$SECRET has no password line."
fi

case "$password" in
    "<"*)
        fail "$SECRET is still the template: the password line holds <the SMTP password ...>."
        ;;
esac

exec docker compose --profile authentik up -d "$@"
