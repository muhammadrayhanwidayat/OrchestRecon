"""Web-vuln check registry."""

from __future__ import annotations

from .cache import CachePoisoningCheck
from .cors import CorsCheck
from .host_header import HostHeaderCheck
from .open_redirect import OpenRedirectCheck
from .prototype_pollution import PrototypePollutionCheck
from .reflection import SSTICheck, XSSCheck
from .sqli import SQLiCheck
from .ssrf import SSRFCheck
from .traversal import TraversalCheck
from .xxe import XXECheck

WEB_CHECKS = [
    XSSCheck, SQLiCheck, SSRFCheck, SSTICheck, TraversalCheck,
    PrototypePollutionCheck, OpenRedirectCheck, CorsCheck, HostHeaderCheck,
    CachePoisoningCheck, XXECheck,
]
