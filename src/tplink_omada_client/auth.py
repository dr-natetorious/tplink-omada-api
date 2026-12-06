"""Definitions for Omada authentication data objects (portal, 802.1X, MAC auth)."""

from .definitions import OmadaApiData


class OmadaPortal(OmadaApiData):
    """A captive-portal configuration."""

    @property
    def id(self) -> str | None:
        """Portal ID, when reported."""
        return self._data.get("id")

    @property
    def name(self) -> str | None:
        """Portal name."""
        return self._data.get("name")

    @property
    def enabled(self) -> bool | None:
        """Whether the portal is enabled."""
        return self._data.get("enable")


class OmadaDot1xConfig(OmadaApiData):
    """Site 802.1X authentication configuration."""

    @property
    def enabled(self) -> bool | None:
        """Whether 802.1X authentication is enabled."""
        return self._data.get("enable")

    @property
    def vlan_assign(self) -> bool | None:
        """Whether VLAN assignment is enabled."""
        return self._data.get("vlanAssign")

    @property
    def mab(self) -> bool | None:
        """Whether MAC authentication bypass is enabled."""
        return self._data.get("mab")


class OmadaMacAuthConfig(OmadaApiData):
    """Site MAC-based authentication configuration."""

    @property
    def enabled(self) -> bool | None:
        """Whether MAC authentication is enabled."""
        return self._data.get("enable")


# Writable 802.1X fields observed on 5.15.20.39.
DOT1X_BOOL_FIELDS = frozenset({"enable", "vlanAssign", "mab"})
DOT1X_INT_FIELDS = frozenset({"authMode", "authType", "macFormat"})
