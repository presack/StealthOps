"""StealthOps: privacy-hardened OSINT and infrastructure research."""

from stealthops._version import __version__

__all__ = ["StealthService", "__version__"]


def __getattr__(name: str):  # lazy: `python -m stealthops` shouldn't import the whole service layer
    if name == "StealthService":
        from stealthops.service import StealthService
        return StealthService
    raise AttributeError(name)
