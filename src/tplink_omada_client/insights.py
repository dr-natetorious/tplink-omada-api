"""Definitions for Omada statistics, site, WAN and insight data objects."""

from .definitions import OmadaApiData


class OmadaStatPoint(OmadaApiData):
    """One device statistics sample."""

    @property
    def time(self) -> int | None:
        """Sample time in seconds since the Unix epoch."""
        return self._data.get("time")

    @property
    def cpu(self) -> int | None:
        """CPU utilization percent."""
        return self._data.get("cpu")

    @property
    def mem(self) -> int | None:
        """Memory utilization percent."""
        return self._data.get("mem")

    @property
    def ports(self) -> list:
        """Per-port counter samples."""
        return self._data.get("ports", [])


class OmadaSiteConfig(OmadaApiData):
    """Site identity and feature configuration."""

    @property
    def name(self) -> str | None:
        """Site display name."""
        return self._data.get("site", {}).get("name")

    @property
    def scenario(self) -> str | None:
        """Site scenario (e.g. Home)."""
        return self._data.get("site", {}).get("scenario")

    @property
    def region(self) -> str | None:
        """Site region."""
        return self._data.get("site", {}).get("region")

    @property
    def time_zone(self) -> str | None:
        """Site time zone."""
        return self._data.get("site", {}).get("timeZone")

    @property
    def led_enabled(self) -> bool | None:
        """Whether device LEDs are enabled site-wide."""
        return self._data.get("led", {}).get("enable")

    @property
    def remote_log_enabled(self) -> bool | None:
        """Whether remote logging is enabled."""
        return self._data.get("remoteLog", {}).get("enable")

    @property
    def remote_log_port(self) -> int | None:
        """Remote-logging destination port."""
        return self._data.get("remoteLog", {}).get("port")

    @property
    def mesh_enabled(self) -> bool | None:
        """Whether mesh networking is enabled."""
        return self._data.get("mesh", {}).get("meshEnable")

    @property
    def auto_failover_enabled(self) -> bool | None:
        """Whether mesh auto-failover is enabled."""
        return self._data.get("mesh", {}).get("autoFailoverEnable")


class OmadaWanPort(OmadaApiData):
    """A WAN/LAN port role assignment on the gateway."""

    @property
    def uuid(self) -> str | None:
        """Port UUID."""
        return self._data.get("portUuid")

    @property
    def name(self) -> str | None:
        """Port display name."""
        return self._data.get("portName")

    @property
    def type(self) -> int | None:
        """Port type (0: WAN, 1: LAN)."""
        return self._data.get("type")

    @property
    def mode(self) -> int | None:
        """Port mode flag."""
        return self._data.get("mode")

    @property
    def status(self) -> int | None:
        """Port status flag."""
        return self._data.get("status")


class OmadaRogueAp(OmadaApiData):
    """A detected rogue (non-managed) access point."""

    @property
    def ssid(self) -> str | None:
        """Advertised SSID."""
        return self._data.get("ssid", self._data.get("name"))

    @property
    def bssid(self) -> str | None:
        """Radio BSSID."""
        return self._data.get("bssid")

    @property
    def channel(self) -> int | str | None:
        """Radio channel."""
        return self._data.get("channel")

    @property
    def signal(self) -> int | None:
        """Signal strength indicator."""
        return self._data.get("signal", self._data.get("rssi"))
