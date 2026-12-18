"""Runtime production controls that sit beside the gateway (kill switch, config)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class KillSwitch:
    """Firm-wide stop for agent tool use. Core product control (not integration-only).

    When engaged, Gateway.call should refuse before any connector work. Wire via
    `Gateway.kill_switch` or check in the agent loop. Restart requires an org/security admin.
    """
    engaged: bool = False
    reason: str = ""
    engaged_by: str = ""

    def engage(self, actor: str, reason: str) -> None:
        self.engaged, self.reason, self.engaged_by = True, reason, actor

    def release(self, actor: str) -> None:
        # Caller must authorize actor as admin; we only clear state here.
        self.engaged, self.reason, self.engaged_by = False, "", actor


@dataclass
class ProductionConfig:
    """Environment-facing settings for a real deployment."""
    checkpoint_key_env: str = "COUNSEL_CHECKPOINT_KEY"
    require_sealed_checkpoints: bool = True
    kill_switch: KillSwitch = field(default_factory=KillSwitch)

    def checkpoint_key_configured(self) -> bool:
        return bool(os.environ.get(self.checkpoint_key_env))
