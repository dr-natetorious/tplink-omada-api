"""Definitions for Omada site-service data objects (DDNS, SNMP, schedules, ...)."""

import re
from copy import deepcopy
from dataclasses import dataclass

from .definitions import OmadaApiData


class OmadaDdnsEntry(OmadaApiData):
    """A dynamic-DNS service entry."""

    @property
    def id(self) -> str | None:
        """Entry ID, when reported."""
        return self._data.get("id")

    @property
    def service(self) -> str | None:
        """DDNS provider name."""
        return self._data.get("service")

    @property
    def enabled(self) -> bool | None:
        """Whether the entry is enabled."""
        return self._data.get("status")

    @property
    def username(self) -> str | None:
        """Provider account name."""
        return self._data.get("username")

    @property
    def domain(self) -> str | None:
        """Managed domain name."""
        return self._data.get("domainName")

    @property
    def update_interval(self) -> int | None:
        """Update interval selector."""
        return self._data.get("updateInterval")


class OmadaMdnsRule(OmadaApiData):
    """An mDNS gateway rule."""

    @property
    def id(self) -> str | None:
        """Rule ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Rule name."""
        return self._data.get("name")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("status")


class OmadaSnmpConfig(OmadaApiData):
    """Site SNMP service configuration."""

    @property
    def v1_v2c_enabled(self) -> bool | None:
        """Whether SNMPv1/v2c is enabled."""
        return self._data.get("snmpV1V2CEnable")

    @property
    def v3_enabled(self) -> bool | None:
        """Whether SNMPv3 is enabled."""
        return self._data.get("snmpV3Enable")


class OmadaUpnpConfig(OmadaApiData):
    """Site UPnP service configuration."""

    @property
    def enabled(self) -> bool | None:
        """Whether UPnP is enabled."""
        return self._data.get("enable")

    @property
    def wan_port_ids(self) -> list:
        """WAN port IDs UPnP applies to."""
        return self._data.get("wanPortIds", [])

    @property
    def network_ids(self) -> list:
        """LAN network IDs UPnP applies to."""
        return self._data.get("networkIds", [])


class OmadaSshConfig(OmadaApiData):
    """Site SSH service configuration."""

    @property
    def enabled(self) -> bool | None:
        """Whether device SSH access is enabled."""
        return self._data.get("sshEnable")


class OmadaRebootSchedule(OmadaApiData):
    """A device reboot schedule."""

    @property
    def id(self) -> str:
        """Schedule ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """Schedule name."""
        return self._data["name"]

    @property
    def enabled(self) -> bool | None:
        """Whether the schedule is enabled."""
        return self._data.get("status")

    @property
    def device_macs(self) -> list:
        """MACs of devices covered by the schedule."""
        return self._data.get("deviceMacs", [])

    @property
    def next_execute(self) -> int | None:
        """Next execution time in milliseconds since the Unix epoch."""
        return self._data.get("nextExecute")


class OmadaPortSchedule(OmadaApiData):
    """A port (PoE/power) schedule."""

    @property
    def id(self) -> str | None:
        """Schedule ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Schedule name."""
        return self._data.get("name")

    @property
    def enabled(self) -> bool | None:
        """Whether the schedule is enabled."""
        return self._data.get("status")


class OmadaIptvConfig(OmadaApiData):
    """Site IPTV/IGMP service configuration."""

    @property
    def iptv_enabled(self) -> bool | None:
        """Whether IPTV is enabled."""
        iptv = self._data.get("iptvSetting")
        if not isinstance(iptv, dict):
            return None
        return iptv.get("iptvEnable")

    @property
    def igmp_proxy_enabled(self) -> bool | None:
        """Whether the IGMP proxy is enabled."""
        igmp = self._data.get("igmpSetting")
        if not isinstance(igmp, dict):
            return None
        return igmp.get("igmpProxyEnable")


_MAC_RE = re.compile(r"^([0-9A-F]{2}-){5}[0-9A-F]{2}$")


def _device_mac(value: str) -> str:
    mac = value.upper().replace(":", "-")
    if not _MAC_RE.match(mac):
        raise ValueError(f"Invalid device MAC address: {value}")
    return mac


def resolve_reboot_target(target: str, schedules: list[OmadaRebootSchedule], *, by_id: bool = False) -> OmadaRebootSchedule:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [s for s in schedules if s.raw_data.get("id") == target or (not by_id and s.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("Reboot-schedule target is missing or ambiguous; use an exact schedule ID")
    identity = matches[0].raw_data.get("id")
    if sum(s.raw_data.get("id") == identity for s in schedules) != 1:
        raise ValueError("Reboot-schedule target identity is ambiguous; inspect controller inventory")
    return matches[0]


@dataclass(frozen=True)
class RebootScheduleCreate:
    """Create one reboot schedule (disabled by default; enable explicitly)."""

    name: str
    device_macs: list[str]
    timing_type: int = 2
    hour: int = 4
    minute: int = 0
    day_of_week: int = 0
    day_of_month: int = 1
    month_of_year: int = 1
    enabled: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip() or len(self.name.strip()) > 64:
            raise ValueError("Schedule name must contain 1-64 characters")
        object.__setattr__(self, "name", self.name.strip())
        if not self.device_macs:
            raise ValueError("At least one device MAC is required")
        object.__setattr__(self, "device_macs", [_device_mac(m) for m in self.device_macs])
        if self.timing_type not in (0, 1, 2, 3):
            raise ValueError("Timing type must be 0-3")
        for label, value, lo, hi in (
            ("hour", self.hour, 0, 23),
            ("minute", self.minute, 0, 59),
            ("day of week", self.day_of_week, 0, 6),
            ("day of month", self.day_of_month, 1, 31),
            ("month of year", self.month_of_year, 1, 12),
        ):
            if type(value) is not int or not lo <= value <= hi:
                raise ValueError(f"Invalid {label}: expected {lo}-{hi}")
        if type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self) -> dict:
        """Return the verified create body."""
        return {
            "name": self.name,
            "status": self.enabled,
            "occurrence": {
                "timingType": self.timing_type,
                "hour": self.hour,
                "minute": self.minute,
                "dayOfWeek": self.day_of_week,
                "dayOfMonth": self.day_of_month,
                "monthOfYear": self.month_of_year,
            },
            "deviceMacs": list(self.device_macs),
        }


@dataclass(frozen=True)
class RebootScheduleUpdate:
    """Change a reboot schedule; occurrence is immutable (recreate to retime)."""

    name: str | None = None
    device_macs: list[str] | None = None
    enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.device_macs, self.enabled)):
            raise ValueError("At least one schedule change is required")
        if self.name is not None:
            if not self.name.strip() or len(self.name.strip()) > 64:
                raise ValueError("Schedule name must contain 1-64 characters")
            object.__setattr__(self, "name", self.name.strip())
        if self.device_macs is not None:
            if not self.device_macs:
                raise ValueError("At least one device MAC is required")
            object.__setattr__(self, "device_macs", [_device_mac(m) for m in self.device_macs])
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, schedule: OmadaRebootSchedule) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(schedule.raw_data)
        body.pop("id", None)
        body.pop("siteId", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        if self.device_macs is not None:
            body["deviceMacs"] = list(self.device_macs)
        if self.enabled is not None:
            body["status"] = self.enabled
        return body


@dataclass(frozen=True)
class UpnpUpdate:
    """Change UPnP enablement and scopes; unspecified fields are preserved."""

    enabled: bool | None = None
    wan_port_ids: list[str] | None = None
    network_ids: list[str] | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.enabled, self.wan_port_ids, self.network_ids)):
            raise ValueError("At least one UPnP change is required")
        if self.enabled is not None and type(self.enabled) is not bool:
            raise ValueError("Enabled must be a boolean")

    def payload(self, current: OmadaUpnpConfig) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(current.raw_data)
        if self.enabled is not None:
            body["enable"] = self.enabled
        if self.wan_port_ids is not None:
            body["wanPortIds"] = list(self.wan_port_ids)
        if self.network_ids is not None:
            body["networkIds"] = list(self.network_ids)
        return body


@dataclass(frozen=True)
class IptvUpdate:
    """Toggle IPTV and the IGMP proxy; unspecified fields are preserved."""

    iptv_enabled: bool | None = None
    igmp_proxy_enabled: bool | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.iptv_enabled, self.igmp_proxy_enabled)):
            raise ValueError("At least one IPTV change is required")
        if self.iptv_enabled is not None and type(self.iptv_enabled) is not bool:
            raise ValueError("IPTV enabled must be a boolean")
        if self.igmp_proxy_enabled is not None and type(self.igmp_proxy_enabled) is not bool:
            raise ValueError("IGMP proxy enabled must be a boolean")

    def payload(self, current: OmadaIptvConfig) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(current.raw_data)
        if self.iptv_enabled is not None:
            body.setdefault("iptvSetting", {})["iptvEnable"] = self.iptv_enabled
        if self.igmp_proxy_enabled is not None:
            body.setdefault("igmpSetting", {})["igmpProxyEnable"] = self.igmp_proxy_enabled
        return body
