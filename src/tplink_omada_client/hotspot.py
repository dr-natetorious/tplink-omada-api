"""Definitions for Omada hotspot data objects (portal usage)."""

from .definitions import OmadaApiData


class OmadaHotspotClient(OmadaApiData):
    """An authorized hotspot client. Field names are best-effort (no clients
    exist on the reference controller); use raw_data for the full record."""

    @property
    def mac(self) -> str | None:
        """Client MAC address."""
        return self._data.get("mac")

    @property
    def name(self) -> str | None:
        """Client name."""
        return self._data.get("name")

    @property
    def ssid(self) -> str | None:
        """SSID or network the client authorized on."""
        return self._data.get("ssid", self._data.get("ssidName"))

    @property
    def authorized_by(self) -> str | None:
        """Authorization method or authorizer."""
        return self._data.get("authorizedBy")

    @property
    def status(self) -> str | int | None:
        """Authorization status."""
        return self._data.get("status")


class OmadaHotspotDashboard(OmadaApiData):
    """Hotspot usage summary over a time range."""

    @property
    def total(self) -> int:
        """Total hotspot authorizations in range."""
        return self._data.get("hotspotDistribution", {}).get("total", 0)

    @property
    def voucher(self) -> int:
        """Voucher authorizations in range."""
        return self._data.get("hotspotDistribution", {}).get("voucher", 0)

    @property
    def local_user(self) -> int:
        """Local-user authorizations in range."""
        return self._data.get("hotspotDistribution", {}).get("localUser", 0)
