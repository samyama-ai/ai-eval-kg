"""The family registry, composed from the per-domain family modules.

One flat namespace across domains. A profile names the families it wants and the
generator does not need to know which domain they came from — which is what keeps
`build.py` free of any per-domain branching.

Family names must therefore be unique across domains. That is a real constraint and
it is checked here rather than left to collide silently: two domains both defining
`unanswerable` would mean a profile silently got the wrong one.
"""

from __future__ import annotations

from . import families as security_families
from . import families_apollo as apollo_families
from . import families_modelrisk as modelrisk_families

_MODULES = {
    "security": security_families,
    "modelrisk": modelrisk_families,
    "apollo": apollo_families,
}


def _compose() -> dict:
    registry: dict = {}
    owners: dict = {}
    for domain, module in _MODULES.items():
        for name, fn in module.REGISTRY.items():
            if name in registry:
                raise RuntimeError(
                    f"family name {name!r} is defined by both {owners[name]!r} and "
                    f"{domain!r}; names must be unique across domains or a profile "
                    "silently gets the wrong one"
                )
            registry[name] = fn
            owners[name] = domain
    return registry


REGISTRY = _compose()
DOMAIN_OF = {
    name: domain
    for domain, module in _MODULES.items()
    for name in module.REGISTRY
}


def families_for(domain: str) -> list:
    return sorted(n for n, d in DOMAIN_OF.items() if d == domain)
