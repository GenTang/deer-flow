from __future__ import annotations

from typing import TYPE_CHECKING

from .catalog import SkillCatalog
from .storage import LocalSkillStorage, SkillStorage, get_or_new_skill_storage
from .types import Skill
from .validation import ALLOWED_FRONTMATTER_PROPERTIES, _validate_skill_frontmatter

if TYPE_CHECKING:
    from .describe import SkillSearchSetup, build_describe_skill_tool, build_skill_search_setup
    from .installer import SkillAlreadyExistsError, SkillSecurityScanError

__all__ = [
    "Skill",
    "SkillCatalog",
    "SkillSearchSetup",
    "build_describe_skill_tool",
    "build_skill_search_setup",
    "ALLOWED_FRONTMATTER_PROPERTIES",
    "_validate_skill_frontmatter",
    "SkillAlreadyExistsError",
    "SkillSecurityScanError",
    "SkillStorage",
    "LocalSkillStorage",
    "get_or_new_skill_storage",
]


def __getattr__(name: str):
    # Local file workers import package_files under a no-network policy.
    # Both tool construction and installation pull in HTTP clients whose
    # import-time IPv6 probes open a socket, so defer those exports.
    if name in {"SkillSearchSetup", "build_describe_skill_tool", "build_skill_search_setup"}:
        from . import describe as module
    elif name in {"SkillAlreadyExistsError", "SkillSecurityScanError"}:
        from . import installer as module
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(module, name)
    globals()[name] = value
    return value
