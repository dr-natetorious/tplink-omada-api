"""TP-Link Omada API Client"""

from . import clients, definitions, exceptions
from .auth import OmadaDot1xConfig, OmadaMacAuthConfig, OmadaPortal
from .definitions import (
    OmadaControllerInfo,
    OmadaControllerStatus,
    OmadaControllerType,
    OmadaControllerUpdateInfo,
    OmadaHardwareUpdateInfo,
    OmadaHardwareUpgradeStatus,
    OmadaSoftwareUpdateInfo,
)
from .devices import OmadaSwitchPortDetails
from .hotspot import OmadaHotspotClient, OmadaHotspotDashboard
from .insights import OmadaRogueAp, OmadaSiteConfig, OmadaStatPoint, OmadaWanPort
from .logs import OmadaAlert, OmadaAuditLog, OmadaEvent
from .networks import DhcpReservation
from .omadaclient import OmadaClient, OmadaSite
from .omadasiteclient import (
    AccessPointPortSettings,
    AccessPointRadioSettings,
    GatewayPortSettings,
    OmadaClientFixedAddress,
    OmadaClientRateLimit,
    OmadaClientSettings,
    OmadaSiteClient,
    PortProfileOverrides,
    SwitchPortSettings,
)
from .profiles import (
    OmadaApnProfile,
    OmadaBonjourService,
    OmadaCliConfig,
    OmadaLdapProfile,
    OmadaPpskProfile,
    OmadaRadiusProfile,
    OmadaRateLimitProfile,
    OmadaServiceType,
    OmadaTimeRange,
)
from .routing import OmadaPortForwarding, OmadaPortForwardingStatus, OmadaRouteEntry, OmadaStaticRoute
from .security import OmadaAttackDefense, OmadaFirewall, OmadaIpMacBindingConfig, OmadaUrlFilter
from .services import (
    OmadaDdnsEntry,
    OmadaIptvConfig,
    OmadaMdnsRule,
    OmadaPortSchedule,
    OmadaRebootSchedule,
    OmadaSnmpConfig,
    OmadaSshConfig,
    OmadaUpnpConfig,
)
from .traffic import OmadaBandwidthRule, OmadaBandwidthStatus, OmadaGatewayQosEntry
from .vpn import OmadaVpnCategory, OmadaVpnPolicy, OmadaVpnType
from .wireless import OmadaSsid, OmadaWlanGroup

__all__ = [
    "AccessPointPortSettings",
    "AccessPointRadioSettings",
    "DhcpReservation",
    "GatewayPortSettings",
    "OmadaAlert",
    "OmadaApnProfile",
    "OmadaAttackDefense",
    "OmadaAuditLog",
    "OmadaBandwidthRule",
    "OmadaBandwidthStatus",
    "OmadaBonjourService",
    "OmadaCliConfig",
    "OmadaClient",
    "OmadaClientFixedAddress",
    "OmadaClientRateLimit",
    "OmadaClientSettings",
    "OmadaControllerInfo",
    "OmadaControllerStatus",
    "OmadaControllerType",
    "OmadaControllerUpdateInfo",
    "OmadaDdnsEntry",
    "OmadaDot1xConfig",
    "OmadaEvent",
    "OmadaFirewall",
    "OmadaGatewayQosEntry",
    "OmadaHardwareUpdateInfo",
    "OmadaHardwareUpgradeStatus",
    "OmadaHotspotClient",
    "OmadaHotspotDashboard",
    "OmadaIpMacBindingConfig",
    "OmadaIptvConfig",
    "OmadaLdapProfile",
    "OmadaMacAuthConfig",
    "OmadaMdnsRule",
    "OmadaPortForwarding",
    "OmadaPortForwardingStatus",
    "OmadaPortSchedule",
    "OmadaPortal",
    "OmadaPpskProfile",
    "OmadaRadiusProfile",
    "OmadaRateLimitProfile",
    "OmadaRebootSchedule",
    "OmadaRogueAp",
    "OmadaRouteEntry",
    "OmadaServiceType",
    "OmadaSite",
    "OmadaSiteClient",
    "OmadaSiteConfig",
    "OmadaSnmpConfig",
    "OmadaSoftwareUpdateInfo",
    "OmadaSshConfig",
    "OmadaSsid",
    "OmadaStatPoint",
    "OmadaStaticRoute",
    "OmadaSwitchPortDetails",
    "OmadaTimeRange",
    "OmadaUpnpConfig",
    "OmadaUrlFilter",
    "OmadaVpnCategory",
    "OmadaVpnPolicy",
    "OmadaVpnType",
    "OmadaWanPort",
    "OmadaWlanGroup",
    "PortProfileOverrides",
    "SwitchPortSettings",
    "clients",
    "definitions",
    "exceptions",
]
