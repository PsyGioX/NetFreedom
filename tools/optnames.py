"""NetFreedom option names -> the names of the external nfqws (the same table as src/optnames.rs).

Strategies use the `--nf-...` names; only the real nfqws (the Linux engine, `--dry-run` checks)
speaks the others, so the validators translate right before starting it."""
PREFIXES = (("--nf-desync", "--dpi-desync"), ("--nf-hostlist", "--hostlist"), ("--nf-ipset", "--ipset"), ("--nf-filter-", "--filter-"))
WHOLE = (("--nf-new", "--new"), ("--nf-ip-id", "--ip-id"))


def to_nfqws(arg):
    """The nfqws spelling of one argument, or None when nfqws has no such option."""
    for ours, theirs in PREFIXES:
        if arg.startswith(ours):
            return theirs + arg[len(ours):]
    for ours, theirs in WHOLE:
        if arg.startswith(ours) and (len(arg) == len(ours) or arg[len(ours)] == "="):
            return theirs + arg[len(ours):]
    return None
