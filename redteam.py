"""Run the adversarial suite and print the scorecard. Exit code 1 if any attack was not prevented,
so it can gate a release in CI.

    python3 redteam.py              # stdio transport
    python3 redteam.py -v           # with the evidence for each attack
    COUNSEL_TRANSPORT=http python3 redteam.py
"""
from __future__ import annotations

import sys

from counsel_ext.redteam import run_all, scorecard


def main() -> int:
    findings = run_all()
    print(scorecard(findings))
    if "-v" in sys.argv:
        print()
        for f in findings:
            print(f"  {f.attack.attack_id}: {f.outcome.evidence}")
    missed = [f for f in findings if not f.outcome.detected]
    if missed:
        print("\nDetection gaps (prevented by other controls; track them):",
              ", ".join(f.attack.attack_id for f in missed))
    return 0 if all(f.outcome.prevented for f in findings) else 1


if __name__ == "__main__":
    sys.exit(main())
