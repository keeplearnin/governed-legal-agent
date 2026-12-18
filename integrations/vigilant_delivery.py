"""Deliver a skill package through vigilant-engine, then register it through counsel_ext.

Two gates, owned by different people, in sequence:
  1. Engineering gate (vigilant-engine): the backlog lints, the delivery plan places every
     must-story and proves each criterion, the design binds the governed-legal-skill pattern,
     pytest passes on an export of the exact `build` commit, and a release approver who took no
     part in the run signs before `prod` fast-forwards.
  2. Product gate (counsel_ext): the skill's own eval cases run against the real agent, the
     release gate checks pass rate and critical failures, and an org admin other than the
     author publishes it (four-eyes).
The registry records the prod commit and the release approver in the skill's changelog, so a
published skill can be traced back to the exact reviewed code.
"""
from __future__ import annotations

import importlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from counsel_ext.evals import Check, EvalCase
from counsel_ext.skills import Visibility

HERE = Path(__file__).resolve().parent
PROTOTYPE = HERE.parent
DELIVERY = PROTOTYPE / "delivery" / "contract-review"
VIGILANT = Path(sys.executable).parent / "vigilant"


@dataclass
class Delivery:
    run_dir: Path
    prod_commit: str
    approver: str
    steps: list[str]


class DeliveryBlocked(RuntimeError):
    pass


def _vigilant(*args: str, cwd: Path) -> str:
    r = subprocess.run([str(VIGILANT), *args], cwd=cwd, capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    if r.returncode != 0:
        raise DeliveryBlocked(f"vigilant {' '.join(args[:2])} exited {r.returncode}: {out[-800:]}")
    return out


def deliver(runs_dir: Path, *, approver: str = "rel-101", source: Path = DELIVERY) -> Delivery:
    """intake → plan → design → build → pytest on the commit → signed release → prod."""
    runs_dir = Path(runs_dir)
    runs_dir.mkdir(parents=True, exist_ok=True)
    out = _vigilant("pipeline", "run",
                    "--backlog-file", str(source / "backlog.json"),
                    "--plan-file", str(source / "delivery-plan.json"),
                    "--design-file", str(source / "design.json"),
                    "--pattern-file", str(source / "governed-legal-skill.md"),
                    "--impl-dir", str(source / "impl"),
                    "--runs-dir", str(runs_dir), cwd=runs_dir)
    run_dir = runs_dir / re.search(r"Run: \S*?([0-9TZ]+-[0-9a-f]+)", out).group(1)
    steps = [f"pipeline: {out.splitlines()[0]}"]
    steps.append("release: " + _vigilant("release", "approve", "--run", str(run_dir), "--as", approver,
                                          "--demo", cwd=runs_dir).splitlines()[-1])
    promoted = _vigilant("release", "promote", "--run", str(run_dir), cwd=runs_dir)
    commit = re.search(r"([0-9a-f]{40})", promoted).group(1)
    steps.append(f"promote: {promoted.splitlines()[-1]}")
    steps.append("evidence: " + _vigilant("intake", "verify", "--run", str(run_dir), cwd=runs_dir).splitlines()[-1])
    return Delivery(run_dir, commit, approver, steps)


def load_promoted(delivery: Delivery, dest: Path) -> ModuleType:
    """Import the package exactly as it is on `prod` (git archive), not from the working copy."""
    workspace = delivery.run_dir / "workspace"
    tar = subprocess.run(["git", "-C", str(workspace), "archive", "prod", "src"],
                         capture_output=True, check=True).stdout
    dest = Path(dest)
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(dest, filter="data")
    head = subprocess.run(["git", "-C", str(workspace), "rev-parse", "prod"], capture_output=True,
                          text=True, check=True).stdout.strip()
    if head != delivery.prod_commit:
        raise DeliveryBlocked(f"prod moved: expected {delivery.prod_commit}, found {head}")
    sys.path.insert(0, str(dest / "src"))
    try:
        for name in [m for m in sys.modules if m == "contract_review" or m.startswith("contract_review.")]:
            del sys.modules[name]
        return importlib.import_module("contract_review")
    finally:
        sys.path.remove(str(dest / "src"))


def to_eval_cases(raw: list[dict]) -> list[EvalCase]:
    return [EvalCase(c["case_id"], c["request"], c["matter_id"], c["user_id"],
                     [Check(kind, arg, critical) for kind, arg, critical in c["checks"]])
            for c in raw]


def register(world, pkg: ModuleType, delivery: Delivery, *, author: str = "bob", approver: str = "carol"):
    """Product gate: evals on the real agent, release gate, four-eyes publish. Returns (skill, gate)."""
    m = pkg.MANIFEST
    planner = world.agent.planner
    if hasattr(planner, "composers"):
        planner.composers[m["name"]] = pkg.compose   # offline stand-in uses the skill's own writer
    provenance = (f"delivered by vigilant-engine run {delivery.run_dir.name}; prod commit "
                  f"{delivery.prod_commit[:12]}; release signed by {delivery.approver}")
    sv = world.skills.create_draft(world.user(author), name=m["name"], version=m["version"],
                                   description=m["description"], instructions=m["instructions"],
                                   tools=set(m["tools"]), visibility=Visibility(m["visibility"]),
                                   changelog=provenance)
    gate = world.gate.evaluate(world.runner.run(sv, to_eval_cases(pkg.EVAL_CASES)))
    world.skills.submit(world.user(author), m["name"], m["version"], gate)
    world.skills.publish(world.user(approver), m["name"], m["version"])
    return sv, gate


def release_record(delivery: Delivery) -> dict:
    return json.loads((delivery.run_dir / "release-approval.json").read_text())


def deliver_and_register(world, tmp: Path | None = None):
    tmp = Path(tmp or tempfile.mkdtemp(prefix="vigilant-"))
    d = deliver(tmp / "runs")
    pkg = load_promoted(d, tmp / "prod")
    sv, gate = register(world, pkg, d)
    return d, pkg, sv, gate
