"""Definitions for Omada log data objects (alerts, events, audit)."""

from .definitions import OmadaApiData


class OmadaAlert(OmadaApiData):
    """An alert from the site log (e.g. gateway attack detection)."""

    @property
    def id(self) -> str:
        """Alert ID."""
        return self._data["id"]

    @property
    def key(self) -> str | None:
        """Alert key (e.g. OSG_ATK, DEV_CONN)."""
        return self._data.get("key")

    @property
    def module(self) -> str | None:
        """Module that raised the alert (System, Device, Client, Operation)."""
        return self._data.get("module")

    @property
    def level(self) -> str | None:
        """Severity level (e.g. Warning, Error, Information)."""
        return self._data.get("level")

    @property
    def content(self) -> str | None:
        """Human-readable alert text."""
        return self._data.get("content")

    @property
    def time(self) -> int | None:
        """Alert time in milliseconds since the Unix epoch."""
        return self._data.get("time")

    @property
    def resolved(self) -> bool | None:
        """Whether the alert has been resolved."""
        return self._data.get("resolved")

    @property
    def device_mac(self) -> str | None:
        """MAC of the related device, when reported."""
        device = self._data.get("device")
        if not isinstance(device, dict):
            return None
        return device.get("mac")

    @property
    def device_name(self) -> str | None:
        """Name of the related device, when reported."""
        device = self._data.get("device")
        if not isinstance(device, dict):
            return None
        return device.get("name")


class OmadaEvent(OmadaApiData):
    """An event from the site log (e.g. device connected, reboot executed)."""

    @property
    def id(self) -> str:
        """Event ID."""
        return self._data["id"]

    @property
    def key(self) -> str | None:
        """Event key (e.g. DEV_CONN, REBOOT_SC_OK)."""
        return self._data.get("key")

    @property
    def module(self) -> str | None:
        """Module that raised the event (System, Device, Client, Operation)."""
        return self._data.get("module")

    @property
    def content(self) -> str | None:
        """Human-readable event text."""
        return self._data.get("content")

    @property
    def time(self) -> int | None:
        """Event time in milliseconds since the Unix epoch."""
        return self._data.get("time")

    @property
    def device_mac(self) -> str | None:
        """MAC of the related device, when reported."""
        device = self._data.get("device")
        if not isinstance(device, dict):
            return None
        return device.get("mac")

    @property
    def device_name(self) -> str | None:
        """Name of the related device, when reported."""
        device = self._data.get("device")
        if not isinstance(device, dict):
            return None
        return device.get("name")


class OmadaAuditLog(OmadaApiData):
    """An audit log entry recording an operator action on the site."""

    @property
    def id(self) -> str:
        """Audit log ID."""
        return self._data["id"]

    @property
    def time(self) -> int | None:
        """Action time in milliseconds since the Unix epoch."""
        return self._data.get("time")

    @property
    def operator(self) -> str | None:
        """Account name that performed the action."""
        return self._data.get("operator")

    @property
    def ip(self) -> str | None:
        """Source IP of the operator session."""
        return self._data.get("ip")

    @property
    def category(self) -> str | None:
        """Configuration area of the action (e.g. VPN, Site Services)."""
        return self._data.get("auditType")

    @property
    def level(self) -> str | None:
        """Severity level (e.g. Information, Warning)."""
        return self._data.get("level")

    @property
    def result(self) -> int | None:
        """Outcome code (0 = successful)."""
        return self._data.get("result")

    @property
    def content(self) -> str | None:
        """Human-readable description of the action."""
        return self._data.get("content")
