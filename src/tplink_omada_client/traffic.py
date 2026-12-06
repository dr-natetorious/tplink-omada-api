"""Definitions for Omada traffic-management data objects (bandwidth, QoS)."""

from .definitions import OmadaApiData


class OmadaBandwidthStatus(OmadaApiData):
    """Global bandwidth-control switch and threshold state."""

    @property
    def control_enabled(self) -> bool | None:
        """Whether bandwidth control is enabled site-wide."""
        return self._data.get("bandwidthControlEnable")

    @property
    def threshold_enabled(self) -> bool | None:
        """Whether threshold control is enabled site-wide."""
        return self._data.get("thresholdControlEnable")

    @property
    def threshold_percent(self) -> int | None:
        """Threshold percentage applied when threshold control is enabled."""
        return self._data.get("thresholdValue")


class OmadaBandwidthRule(OmadaApiData):
    """One bandwidth-control rule. Row fields beyond name/enabled are unconfirmed
    (no rules exist on the reference controller); use raw_data for the rest."""

    @property
    def name(self) -> str | None:
        """Rule name."""
        return self._data.get("name")

    @property
    def enabled(self) -> bool | None:
        """Whether the rule is enabled."""
        return self._data.get("enabled")


class OmadaGatewayQosEntry(OmadaApiData):
    """One gateway QoS WAN entry. Row fields are unconfirmed (QoS is off on the
    reference controller); use raw_data for the rest."""

    @property
    def id(self) -> str | None:
        """Entry ID, when reported."""
        return self._data.get("id")
