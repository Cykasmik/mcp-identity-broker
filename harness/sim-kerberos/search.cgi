#!/bin/sh
# Entitlements come from the Kerberos principal, like an intranet app using Windows auth.
printf 'Content-Type: application/json\r\n\r\n'
case "$REMOTE_USER" in
  alice@LAB.TEST) printf '{"results":[{"id":"K-1","title":"Timesheet approvals (as %s)"},{"id":"K-2","title":"Leave balances (as %s)"}]}' "$REMOTE_USER" "$REMOTE_USER" ;;
  *) printf '{"results":[{"id":"K-1","title":"Timesheet approvals (as %s)"}]}' "$REMOTE_USER" ;;
esac
