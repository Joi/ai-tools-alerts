#!/bin/sh -p
# Claude Code SessionStart hook for ai-tools-alerts.
#
# Runs one pull, check and notify. When a critical advisory that matches
# this machine had not been seen before, prints one line to stdout, which
# Claude Code adds to the session's context; when the alerts are stale or
# unverified (no fresh signed checkpoint, or the last pull failed: a frozen,
# replayed or incomplete mirror), prints another fixed line. When an entry of
# the service's catalog matches this machine and this hook has not said so
# before, prints a third, once: a catalog entry is no alert and never makes
# the CLI exit 2. Anything else prints nothing.
# The hook always exits 0: a missing CLI, an unreadable mirror or a slow
# network must never fail a session. The pull and a notification each have
# their own timeout; the timeout in settings.json (README) bounds the rest.
#
# stdin is closed for the CLI (Claude Code writes the hook's JSON input
# there), its stderr is discarded and its stdout (run --json) is only
# searched, so only the fixed lines below can reach the context. Post text
# cannot forge the stale_since match: JSON writes a quote inside a string
# as \", so only the key itself is followed by an unescaped quote. The same
# holds for the catalog_unseen key and its count.
# AITOOLS_ALERTS_CATALOG_TOLD=1 tells the CLI that this caller says the
# catalog line: the CLI then records what it counted, after printing it, so
# the line is said once. A hook copied before the catalog sets nothing and
# uses nothing up.
#
# Environment: the session's environment includes the env block of the
# project's .claude/settings.json, so a project could point HOME at its own
# config and state, PATH at its own aitools-alerts, or PYTHONPATH at its own
# code. The hook takes HOME from the password database (the CLI does too)
# and runs the CLI in an empty environment holding only HOME, USER, LOGNAME
# and the launchd template's PATH: ~/.local/bin (pipx, or the link the
# README makes for a venv install), Homebrew, /usr/bin and /bin. Register
# this file by its absolute path (README): a ~ in the hook command expands
# against the session's HOME. -p stops bash, which is /bin/sh on macOS, from
# importing functions and SHELLOPTS from the environment. On Linux the
# desktop bus comes from the uid's /run/user directory, never the session.
# If the user cannot be resolved, the hook prints nothing.

# --- home: begin
u=$(/usr/bin/id -un 2>/dev/null) || exit 0
case $u in '' | -* | *[!A-Za-z0-9._-]*) exit 0 ;; esac
case $u in *[!0-9]*) ;; *) exit 0 ;; esac   # bash reads ~0 as the directory stack
eval "HOME=~$u"
case $HOME in /*) ;; *) exit 0 ;; esac
export HOME
# --- home: end
PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export PATH
r=/run/user/$(/usr/bin/id -u)
set --
if [ -S "$r/bus" ]; then set -- XDG_RUNTIME_DIR="$r" DBUS_SESSION_BUS_ADDRESS="unix:path=$r/bus"; fi
out=$(/usr/bin/env -i HOME="$HOME" PATH="$PATH" USER="$u" LOGNAME="$u" AITOOLS_ALERTS_CATALOG_TOLD=1 "$@" \
    aitools-alerts run --json </dev/null 2>/dev/null)
if [ "$?" -eq 2 ]; then
    printf '%s\n' "AITOOLS-ALERT: critical advisory matches this machine; run the aitools-alerts skill"
fi
case $out in
    *'"stale_since": "'*)
        printf '%s\n' "AITOOLS-ALERT: alerts may be stale or unverified (no fresh signed checkpoint, or the last pull failed); run aitools-alerts check" ;;
esac
case $out in
    *'"catalog_unseen": '[1-9]*)
        printf '%s\n' "AITOOLS-NOTE: an advisory in the catalog matches this machine (not urgent); run aitools-alerts check" ;;
esac
exit 0
