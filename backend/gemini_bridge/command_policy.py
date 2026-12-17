"""Command approval metadata shared by the service and native host."""
import os
import re

from .i18n import load_ui_lang_pref, resolve_lang, t

# Only admit literal invocations of known shell builtins. Do not try to
# interpret PowerShell with a POSIX parser or infer safety from a denylist.
_LITERAL = re.compile(r"[ \t]*([A-Za-z-]+)((?:[ \t]+[A-Za-z0-9_./:+-]+)*)[ \t]*")


def _literal_prefix(command, *, windows):
    match = _LITERAL.fullmatch(command)
    if not match:
        return None
    name, args = match.groups()
    executable = name.lower() if windows else name
    if executable == "pwd" or (windows and executable == "get-location"):
        return name if not args else None
    if executable == "echo" or (windows and executable == "write-output"):
        return name
    return None


def windows_prefix(command):
    return _literal_prefix(command, windows=True)


def command_prefix(command):
    return _literal_prefix(command, windows=os.name == "nt")


def valid_prefixes(value):
    return (
        isinstance(value, list)
        and len(value) <= 64
        and all(isinstance(item, str) and command_prefix(item) == item for item in value)
        and len(set(value)) == len(value)
    )


def command_allow_options(prefix, prefixes, *, lang=None, directory=None):
    effective = resolve_lang(lang if lang is not None else load_ui_lang_pref(directory))
    options = []
    if prefix is not None and prefix not in prefixes and len(prefixes) < 64:
        options.append({
            "decision": "allow_similar",
            "label": t("command.allow_similar", lang=effective, prefix=prefix),
            "prefix": prefix,
        })
    options.append({
        "decision": "allow_all",
        "label": t("command.allow_all", lang=effective),
        "hint": t("command.allow_all_hint", lang=effective),
    })
    return options
