"""API-vuln check registry."""

from __future__ import annotations

from .access_control import BFLACheck, BOLACheck
from .auth import AuthWeaknessCheck, JWTCheck, RateLimitBypassCheck
from .data_exposure import ExcessiveDataCheck, MassAssignmentCheck
from .graphql import GraphQLCheck
from .injection import ApiInjectionCheck
from .shadow import ShadowEndpointCheck

API_CHECKS = [
    ShadowEndpointCheck, JWTCheck, BOLACheck, BFLACheck, ApiInjectionCheck,
    GraphQLCheck, AuthWeaknessCheck, MassAssignmentCheck, ExcessiveDataCheck,
    RateLimitBypassCheck,
]
