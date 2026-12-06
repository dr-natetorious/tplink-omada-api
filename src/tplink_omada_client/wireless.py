"""Definitions for Omada wireless data objects (WLAN groups, SSIDs)."""

from copy import deepcopy
from dataclasses import dataclass

from .definitions import OmadaApiData


class OmadaWlanGroup(OmadaApiData):
    """A WLAN group holding a set of SSIDs."""

    @property
    def id(self) -> str:
        """WLAN group ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """WLAN group name."""
        return self._data["name"]

    @property
    def primary(self) -> bool | None:
        """Whether this is the primary WLAN group."""
        return self._data.get("primary")

    @property
    def clone(self) -> bool | None:
        """Whether this group is cloned from another group."""
        return self._data.get("clone")


class OmadaSsid(OmadaApiData):
    """An SSID within a WLAN group."""

    @property
    def id(self) -> str:
        """SSID ID."""
        return self._data["id"]

    @property
    def name(self) -> str:
        """SSID name."""
        return self._data["name"]

    @property
    def wlan_id(self) -> str | None:
        """ID of the WLAN group this SSID belongs to."""
        return self._data.get("wlanId")

    @property
    def band(self) -> int | None:
        """Band bitmask (bit0: 2.4GHz, bit1: 5GHz, bit2: 6GHz)."""
        return self._data.get("band")

    @property
    def guest(self) -> bool | None:
        """Whether this is a guest network SSID."""
        return self._data.get("guestNetEnable")

    @property
    def security(self) -> int | None:
        """Security mode (0: none, 3: WPA2-PSK, ...)."""
        return self._data.get("security")

    @property
    def broadcast(self) -> bool | None:
        """Whether the SSID is broadcast (False hides it)."""
        return self._data.get("broadcast")

    @property
    def vlan_enabled(self) -> bool | None:
        """Whether VLAN assignment is enabled for this SSID."""
        return self._data.get("vlanEnable")

    @property
    def vlan_id(self) -> int | None:
        """VLAN ID assigned to this SSID, or None when VLAN assignment is off."""
        value = self._data.get("vlanId")
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @property
    def portal_enabled(self) -> bool | None:
        """Whether portal authentication is enabled for this SSID."""
        return self._data.get("portalEnable")

    @property
    def schedule_enabled(self) -> bool | None:
        """Whether WLAN schedule is enabled for this SSID."""
        return self._data.get("wlanScheduleEnable")

    @property
    def mac_filter_enabled(self) -> bool | None:
        """Whether MAC filtering is enabled for this SSID."""
        return self._data.get("macFilterEnable")


# Read-shape keys observed on 5.15.20.39; the update payload drops the computed ones.
# vlanId/currentVlanId appear on VLAN-enabled SSIDs and are controller-derived:
# the UI PATCH body carries only vlanSetting, never these keys.
_SSID_COMPUTED_FIELDS = {"id", "idInt", "index", "site", "wlanId", "resource", "vlanId", "currentVlanId"}
_SSID_KNOWN_FIELDS = _SSID_COMPUTED_FIELDS | {
    "name",
    "band",
    "guestNetEnable",
    "security",
    "broadcast",
    "vlanEnable",
    "portalEnable",
    "accessEnable",
    "rateLimit",
    "ssidRateLimit",
    "pskSetting",
    "wlanScheduleEnable",
    "macFilterEnable",
    "rateAndBeaconCtrl",
    "enable11r",
    "deviceType",
    "vlanSetting",
    "multiCastSetting",
    "pmfMode",
}

_SECURITY_OPEN = 0
_SECURITY_WPA2_PSK = 3


def _ssid_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > 32:
        raise ValueError("SSID name must contain 1-32 UTF-8 characters")
    return value.strip()


def _band(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 7:
        raise ValueError("SSID band must be an integer bitmask from 1 to 7 (bit0: 2.4G, bit1: 5G, bit2: 6G)")
    return value


def _security(value: int) -> int:
    if value not in (_SECURITY_OPEN, _SECURITY_WPA2_PSK):
        raise ValueError("SSID security must be 0 (open) or 3 (WPA2-PSK)")
    return value


def _password(value: str) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 63 or not value.isprintable():
        raise ValueError("WPA2-PSK password must be 8-63 printable characters")
    return value


def _vlan_id(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 4094:
        raise ValueError("SSID VLAN ID must be an integer from 1 to 4094")
    return value


def _vlan_setting(value: int) -> dict:
    """Return the UI-verified custom-VLAN body (By VLAN ID mode)."""
    return {"mode": 1, "customConfig": {"customMode": 1, "vlanId": str(value)}}


def resolve_ssid_target(target: str, ssids: list[OmadaSsid], *, by_id: bool = False) -> OmadaSsid:
    """Resolve an exact ID/name, or strictly an ID after an earlier selection."""
    matches = [s for s in ssids if s.raw_data.get("id") == target or (not by_id and s.raw_data.get("name") == target)]
    if len(matches) != 1:
        raise ValueError("SSID target is missing or ambiguous; use an exact SSID ID")
    identity = matches[0].raw_data.get("id")
    if sum(s.raw_data.get("id") == identity for s in ssids) != 1:
        raise ValueError("SSID target identity is ambiguous; inspect controller inventory")
    return matches[0]


def validate_ssid_target(ssid: OmadaSsid) -> None:
    """Reject SSIDs with unverified shapes."""
    unknown = ssid.raw_data.keys() - _SSID_KNOWN_FIELDS
    if unknown:
        raise ValueError(f"Unsupported SSID fields: {', '.join(sorted(unknown))}")


@dataclass(frozen=True)
class SsidCreate:
    """Create one SSID; portal/schedules stay off (single-purpose create)."""

    name: str
    band: int = 3
    security: int = _SECURITY_WPA2_PSK
    password: str | None = None
    broadcast: bool = True
    guest: bool = False
    vlan_id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _ssid_name(self.name))
        _band(self.band)
        _security(self.security)
        if self.security == _SECURITY_WPA2_PSK:
            if self.password is None:
                raise ValueError("WPA2-PSK SSIDs require a password")
            object.__setattr__(self, "password", _password(self.password))
        elif self.password is not None:
            raise ValueError("Open SSIDs take no password")
        if type(self.broadcast) is not bool or type(self.guest) is not bool:
            raise ValueError("SSID broadcast and guest must be booleans")
        if self.vlan_id is not None:
            _vlan_id(self.vlan_id)

    def payload(self) -> dict:
        """Return the verified create body (mirrors the read shape)."""
        body: dict[str, object] = {
            "name": self.name,
            "deviceType": 3,
            "band": self.band,
            "guestNetEnable": self.guest,
            "security": self.security,
            "broadcast": self.broadcast,
            "vlanEnable": self.vlan_id is not None,
            "portalEnable": False,
            "accessEnable": False,
            "enable11r": False,
            "macFilterEnable": False,
            "wlanScheduleEnable": False,
            "rateLimit": {"downLimitEnable": False, "upLimitEnable": False},
            "ssidRateLimit": {"downLimitEnable": False, "upLimitEnable": False},
            "rateAndBeaconCtrl": {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False},
            "vlanSetting": _vlan_setting(self.vlan_id) if self.vlan_id is not None else {"mode": 0},
        }
        if self.security == _SECURITY_WPA2_PSK:
            assert self.password is not None
            body["pskSetting"] = {
                "securityKey": self.password,
                "versionPsk": 2,
                "encryptionPsk": 3,
                "gikRekeyPskEnable": False,
            }
        return body


@dataclass(frozen=True)
class SsidUpdate:
    """Change name, broadcast, guest, band, PSK or VLAN; security mode changes are rejected."""

    name: str | None = None
    band: int | None = None
    password: str | None = None
    broadcast: bool | None = None
    guest: bool | None = None
    vlan_id: int | None = None
    no_vlan: bool = False

    def __post_init__(self) -> None:
        if self.vlan_id is not None and self.no_vlan:
            raise ValueError("SSID VLAN changes are mutually exclusive")
        others = (self.name, self.band, self.password, self.broadcast, self.guest)
        if self.vlan_id is None and not self.no_vlan and all(v is None for v in others):
            raise ValueError("At least one SSID change is required")
        if self.name is not None:
            object.__setattr__(self, "name", _ssid_name(self.name))
        if self.band is not None:
            _band(self.band)
        if self.password is not None:
            object.__setattr__(self, "password", _password(self.password))
        if self.broadcast is not None and type(self.broadcast) is not bool:
            raise ValueError("SSID broadcast must be a boolean")
        if self.guest is not None and type(self.guest) is not bool:
            raise ValueError("SSID guest must be a boolean")
        if self.vlan_id is not None:
            _vlan_id(self.vlan_id)
        if type(self.no_vlan) is not bool:
            raise ValueError("SSID no_vlan must be a boolean")

    def payload(self, ssid: OmadaSsid) -> dict:
        """Merge verified changes into a defensive copy of the live shape."""
        validate_ssid_target(ssid)
        if self.password is not None and ssid.security != _SECURITY_WPA2_PSK:
            raise ValueError("Password changes require a WPA2-PSK SSID")
        body = {k: deepcopy(v) for k, v in ssid.raw_data.items() if k not in _SSID_COMPUTED_FIELDS}
        if self.name is not None:
            body["name"] = self.name
        if self.band is not None:
            body["band"] = self.band
        if self.broadcast is not None:
            body["broadcast"] = self.broadcast
        if self.guest is not None:
            body["guestNetEnable"] = self.guest
        if self.password is not None:
            psk = dict(body.get("pskSetting") or {})
            psk["securityKey"] = self.password
            body["pskSetting"] = psk
        if self.vlan_id is not None:
            body["vlanEnable"] = True
            body["vlanSetting"] = _vlan_setting(self.vlan_id)
        elif self.no_vlan:
            body["vlanEnable"] = False
            body["vlanSetting"] = {"mode": 0}
        return body
