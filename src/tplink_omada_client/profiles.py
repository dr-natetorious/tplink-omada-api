"""Definitions for Omada profile data objects (rate limit, groups, time ranges, ...)."""

import ipaddress
from copy import deepcopy
from dataclasses import dataclass

from .definitions import OmadaApiData
from .networks import GroupProfile

_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class OmadaTimeRange(OmadaApiData):
    """A time-range profile."""

    @property
    def id(self) -> str:
        """Profile ID."""
        return self._data["id"]

    @property
    def name(self) -> str | None:
        """Profile name."""
        return self._data.get("name")


class OmadaPpskProfile(OmadaApiData):
    """A private pre-shared key profile."""

    @property
    def id(self) -> str | None:
        """Profile ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Profile name."""
        return self._data.get("name")


class OmadaRadiusProfile(OmadaApiData):
    """A RADIUS authentication profile."""

    @property
    def id(self) -> str | None:
        """Profile ID, when reported."""
        return self._data.get("radiusProfileId", self._data.get("id"))

    @property
    def name(self) -> str | None:
        """Profile name."""
        return self._data.get("name")


class OmadaLdapProfile(OmadaApiData):
    """An LDAP authentication profile."""

    @property
    def id(self) -> str | None:
        """Profile ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Profile name."""
        return self._data.get("name")


class OmadaApnProfile(OmadaApiData):
    """A cellular APN profile."""

    @property
    def id(self) -> str | None:
        """Profile ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Profile name."""
        return self._data.get("name")


class OmadaBonjourService(OmadaApiData):
    """A Bonjour (mDNS service-definition) profile."""

    @property
    def id(self) -> str | None:
        """Profile ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Service name."""
        return self._data.get("name")

    @property
    def service_ids(self) -> list:
        """Advertised mDNS service identifiers."""
        return self._data.get("serviceId", [])


class OmadaServiceType(OmadaApiData):
    """A gateway QoS service-type definition."""

    @property
    def id(self) -> str | None:
        """Service ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Service name."""
        return self._data.get("name")


class OmadaCliConfig(OmadaApiData):
    """A CLI configuration snippet for a device type."""

    @property
    def id(self) -> str | None:
        """Snippet ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Snippet name."""
        return self._data.get("name")


def _profile_name(value: str, kind: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 64:
        raise ValueError(f"{kind} name must contain 1-64 characters")
    return value.strip()


def _ip_mask_pair(ip: str, mask: int) -> dict:
    try:
        address = ipaddress.ip_address(ip.strip())
    except (AttributeError, ValueError) as error:
        raise ValueError(f"Invalid group IP: {ip}") from error
    if address.version != 4:
        raise ValueError(f"Invalid group IP (IPv4 only): {ip}")
    if type(mask) is not int or not 0 <= mask <= 32:
        raise ValueError(f"Invalid group mask: {mask}")
    return {"ip": str(address), "mask": mask}


@dataclass(frozen=True)
class GroupCreate:
    """Create one IP group profile (type 0; other group types are not verified)."""

    name: str
    entries: list[tuple[str, int]]

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _profile_name(self.name, "Group"))
        if not self.entries:
            raise ValueError("At least one IP/mask entry is required")
        normalized = []
        for ip, mask in self.entries:
            pair = _ip_mask_pair(ip, mask)
            normalized.append((pair["ip"], pair["mask"]))
        object.__setattr__(self, "entries", normalized)

    def payload(self) -> dict:
        """Return the verified create body."""
        return {"name": self.name, "type": 0, "ipList": [{"ip": ip, "mask": mask} for ip, mask in self.entries]}


@dataclass(frozen=True)
class GroupUpdate:
    """Change an IP group profile; name and entries are replaceable."""

    name: str | None = None
    entries: list[tuple[str, int]] | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.entries)):
            raise ValueError("At least one group change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _profile_name(self.name, "Group"))
        if self.entries is not None:
            if not self.entries:
                raise ValueError("At least one IP/mask entry is required")
            normalized = []
            for ip, mask in self.entries:
                pair = _ip_mask_pair(ip, mask)
                normalized.append((pair["ip"], pair["mask"]))
            object.__setattr__(self, "entries", normalized)

    def payload(self, group: GroupProfile) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        if not isinstance(group, GroupProfile) or group.type != 0:
            raise ValueError("Only IP group profiles (type 0) can be changed")
        body = deepcopy(group.raw_data)
        body.pop("groupId", None)
        body.pop("site", None)
        if self.name is not None:
            body["name"] = self.name
        if self.entries is not None:
            body["ipList"] = [_ip_mask_pair(ip, mask) for ip, mask in self.entries]
        return body


@dataclass(frozen=True)
class TimeRangeCreate:
    """Create one time-range profile."""

    name: str
    days: list[str]
    start_hour: int
    start_minute: int
    end_hour: int
    end_minute: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _profile_name(self.name, "Time range"))
        if not self.days or any(d not in _WEEKDAYS for d in self.days):
            raise ValueError("Days must be a non-empty list of mon..sun")
        for label, value, lo, hi in (
            ("start hour", self.start_hour, 0, 23),
            ("start minute", self.start_minute, 0, 59),
            ("end hour", self.end_hour, 0, 23),
            ("end minute", self.end_minute, 0, 59),
        ):
            if type(value) is not int or not lo <= value <= hi:
                raise ValueError(f"Invalid {label}: expected {lo}-{hi}")

    def payload(self) -> dict:
        """Return the verified create body."""
        days = {d: (d in self.days) for d in _WEEKDAYS}
        return {
            "name": self.name,
            "dayMode": 0,
            "dayMon": days["mon"],
            "dayTue": days["tue"],
            "dayWed": days["wed"],
            "dayThu": days["thu"],
            "dayFri": days["fri"],
            "daySat": days["sat"],
            "daySun": days["sun"],
            "timeList": [
                {
                    "dayType": 0,
                    "startTimeH": self.start_hour,
                    "startTimeM": self.start_minute,
                    "endTimeH": self.end_hour,
                    "endTimeM": self.end_minute,
                }
            ],
        }


def _time_fields(days, start_hour, start_minute, end_hour, end_minute) -> dict | None:
    """Validate a window given as a set; returns the day/time body or None when untouched."""
    given = [days, start_hour, start_minute, end_hour, end_minute]
    if all(v is None for v in given):
        return None
    if any(v is None for v in given):
        raise ValueError("Time window changes require days, start and end together")
    assert days is not None
    if not days or any(d not in _WEEKDAYS for d in days):
        raise ValueError("Days must be a non-empty list of mon..sun")
    assert start_hour is not None and start_minute is not None and end_hour is not None and end_minute is not None
    for label, value, lo, hi in (
        ("start hour", start_hour, 0, 23),
        ("start minute", start_minute, 0, 59),
        ("end hour", end_hour, 0, 23),
        ("end minute", end_minute, 0, 59),
    ):
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError(f"Invalid {label}: expected {lo}-{hi}")
    picked = {d: (d in days) for d in _WEEKDAYS}
    return {
        "dayMon": picked["mon"],
        "dayTue": picked["tue"],
        "dayWed": picked["wed"],
        "dayThu": picked["thu"],
        "dayFri": picked["fri"],
        "daySat": picked["sat"],
        "daySun": picked["sun"],
        "timeList": [
            {
                "dayType": 0,
                "startTimeH": start_hour,
                "startTimeM": start_minute,
                "endTimeH": end_hour,
                "endTimeM": end_minute,
            }
        ],
    }


@dataclass(frozen=True)
class TimeRangeUpdate:
    """Change a time-range profile; window fields apply as a set."""

    name: str | None = None
    days: list[str] | None = None
    start_hour: int | None = None
    start_minute: int | None = None
    end_hour: int | None = None
    end_minute: int | None = None

    def __post_init__(self) -> None:
        if all(v is None for v in (self.name, self.days, self.start_hour, self.start_minute, self.end_hour, self.end_minute)):
            raise ValueError("At least one time-range change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _profile_name(self.name, "Time range"))
        _time_fields(self.days, self.start_hour, self.start_minute, self.end_hour, self.end_minute)

    def payload(self, time_range: OmadaTimeRange) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        body = deepcopy(time_range.raw_data)
        body.pop("id", None)
        body.pop("site", None)
        body.pop("resource", None)
        if self.name is not None:
            body["name"] = self.name
        window = _time_fields(self.days, self.start_hour, self.start_minute, self.end_hour, self.end_minute)
        if window is not None:
            body.update(window)
        return body


def _profile_id(profile) -> str | None:
    """ID key used by this profile (groups use groupId, the rest use id)."""
    return profile.raw_data.get("id", profile.raw_data.get("groupId"))


def resolve_profile_target(target: str, profiles: list, *, by_id: bool = False):
    """Resolve an exact ID/name profile, or strictly an ID after an earlier selection."""
    matches = [p for p in profiles if _profile_id(p) == target or (not by_id and p.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("Profile target is missing or ambiguous; use an exact profile ID")
    identity = _profile_id(matches[0])
    if sum(_profile_id(p) == identity for p in profiles) != 1:
        raise ValueError("Profile target identity is ambiguous; inspect controller inventory")
    return matches[0]


class OmadaRateLimitProfile(OmadaApiData):
    """A reusable rate-limit profile (referenced by SSIDs and clients)."""

    @property
    def id(self) -> str:
        """Profile ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """Profile name."""
        return self._data["name"]

    @property
    def down_limit_enabled(self) -> bool | None:
        """Whether a downstream limit is configured."""
        return self._data.get("downLimitEnable")

    @property
    def up_limit_enabled(self) -> bool | None:
        """Whether an upstream limit is configured."""
        return self._data.get("upLimitEnable")

    @property
    def default(self) -> bool | None:
        """Whether this is the built-in default profile."""
        return self._data.get("isDefault")
