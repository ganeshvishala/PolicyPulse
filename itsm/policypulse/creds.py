"""python -m itsm creds set|test|delete --portal smax|bmc

set     asks for the username and password (getpass) and stores them in
        Windows Credential Manager as "PolicyPulse/SMAX" / "PolicyPulse/BMC"
test    logs in and out once with the stored credential (nothing else)
delete  removes the stored credential

Run `set` while signed in as the account the scheduled task will use
(a service account, per bank policy): Credential Manager entries belong to
one Windows account. The password is never printed, logged or written.
"""
from __future__ import annotations

import argparse
import getpass
import sys

from . import wincred
from .cli import Context, add_common_args
from .config import ConfigError
from .security import say
from .transport import AuthError, HttpError


def _target(ctx, portal):
    return ctx.cfg[portal.lower()].get("credential_target") or "PolicyPulse/%s" % portal


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m itsm creds",
                                 description="Store, test or delete portal credentials "
                                             "(Windows Credential Manager).")
    ap.add_argument("action", choices=["set", "test", "delete"])
    ap.add_argument("--portal", required=True, choices=["smax", "bmc"])
    ap.add_argument("--user", default="", help="username (set: default from config)")
    add_common_args(ap)
    args = ap.parse_args(argv)
    portal = args.portal.upper()
    if args.user:
        setattr(args, "%s_user" % args.portal, args.user)
    try:
        ctx = Context(args)
    except ConfigError as e:
        say("Config error: %s" % e)
        return 1
    target = _target(ctx, portal)

    if args.action in ("set", "delete"):
        if args.mock:
            say("--mock: nothing is stored or deleted (SIMULATED).")
            return 0
        if not wincred.available():
            say("Windows Credential Manager is not available on this computer (Windows only). "
                "Commands will ask for the password instead (or use --stdin-pw).")
            return 1

    if args.action == "set":
        default = args.user or ctx.cfg[args.portal].get("username") or ""
        user = input("%s username%s: " % (portal, " [%s]" % default if default else "")).strip() or default
        if not user:
            say("A username is required.")
            return 1
        pw1 = getpass.getpass("%s password for %s: " % (portal, user))
        pw2 = getpass.getpass("Repeat password: ")
        if not pw1 or pw1 != pw2:
            say("Passwords are empty or do not match - nothing stored.")
            return 1
        try:
            wincred.write(target, user, pw1)
        except (wincred.WinCredError, ValueError) as e:
            say("Could not store the credential: %s" % e)
            return 1
        finally:
            pw1 = pw2 = None
        ctx.audit.write(portal, "creds_set", "", "OK", "", "target=%s user=%s" % (target, user))
        say("Stored the %s credential for %s in Windows Credential Manager (%s)." % (portal, user, target))
        say("Next: python -m itsm creds test --portal %s" % args.portal)
        return 0

    if args.action == "delete":
        try:
            gone = wincred.delete(target)
        except wincred.WinCredError as e:
            say("Could not delete: %s" % e)
            return 1
        ctx.audit.write(portal, "creds_delete", "", "OK" if gone else "NOT_FOUND", "", "target=%s" % target)
        say("Deleted %s." % target if gone else "No stored credential named %s." % target)
        return 0

    # test: login + logout only
    conn = ctx.connector(portal)
    try:
        user, pw = ctx.credentials(portal)
        conn.login(user, pw)
        pw = None
    except (AuthError, EOFError) as e:
        say("%s login FAILED: %s" % (portal, e))
        return 2
    except HttpError as e:
        say("%s could not be reached: %s" % (portal, e))
        return 1
    conn.logout()
    say("%s login OK for %s (password from: %s; %s mode). Logged out again."
        % (portal, user, ctx.cred_source.get(portal, "?"), ctx.mode))
    return 0


if __name__ == "__main__":
    sys.exit(main())
