"""core — the system-call layer (t0009 rework, t0002 slimming).

Three tiers, dependencies may only point upward:

    data   store / manifest
    safety audit / journal / txn / snapshot / tree
    base   jsonio / paths / lock / errors

The business layer (install / pack / strip / verify / cli) lives at the top of
``yuer/``; this layer must never import it. t0002 deleted the dead code
merge / collect / undo.
"""
