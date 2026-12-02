# No threat delta

Branch: claude/new-session-sr7al9
Date: 2026-12-02

Justification: Runs the Python 3.9 test job on ubuntu-24.04 because newer runner images no longer provide 3.9, and turns off fail-fast; no change to what CI executes, its permissions or its triggers.
