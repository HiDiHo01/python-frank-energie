"""Domain-specific enumerations for the Frank Energie integration."""

# domain.py
# version 2026.8.29
import logging
from enum import StrEnum

_LOGGER = logging.getLogger(__name__)

# ``_missing_`` runs on every API poll, so an unrecognised status value would
# otherwise log the same warning every few minutes until the new value ships in
# a release. Remember which ``(enum, repr(value))`` pairs have already been
# reported and skip the warning after the first time (best effort - a race
# between threads seeing a brand-new value may log it twice, which is harmless).
_warned_unknown_enum_values: set[tuple[str, str]] = set()


class _FallbackStrEnum(StrEnum):
    """A ``StrEnum`` that resolves unrecognised values to its ``UNKNOWN`` member.

    Subclasses must define an ``UNKNOWN`` member. Lookup is case-insensitive; an
    unknown value is logged the first time it is seen (see
    ``_warned_unknown_enum_values``) and then falls back to ``UNKNOWN`` so a
    status added server-side degrades gracefully instead of raising ``ValueError``.
    """

    @classmethod
    def _missing_(cls, value: object) -> "_FallbackStrEnum":
        if isinstance(value, str):
            lowered = value.lower()
            for member in cls:
                if member.value.lower() == lowered:
                    return member
        # ``repr`` keeps the key hashable even for a non-string, non-hashable value.
        key = (cls.__name__, repr(value))
        if key not in _warned_unknown_enum_values:
            _warned_unknown_enum_values.add(key)
            _LOGGER.warning("Unknown %s encountered: %s", cls.__name__, value)
        return cls.__members__["UNKNOWN"]


class EnergyType(StrEnum):
    """Supported energy types."""

    ELECTRICITY = "electricity"
    GAS = "gas"


class CountryCode(StrEnum):
    """Supported country codes."""

    NL = "NL"
    BE = "BE"
    FR = "FR"


class Resolution(StrEnum):
    """Supported price resolutions."""

    PT15M = "PT15M"
    PT60M = "PT60M"


class SmartPvOperationalStatus(_FallbackStrEnum):
    """Operational status of a Smart PV system."""

    ON = "ON"
    OFF = "OFF"
    OPERATIONAL = "OPERATIONAL"
    NO_CONNECTION = "NO_CONNECTION"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"


class SmartPvSteeringStatus(_FallbackStrEnum):
    """Steering status of a Smart PV system."""

    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    STEERING = "STEERING"
    NO_STEERING = "NO_STEERING"
    UNKNOWN = "UNKNOWN"


class SmartPvOnboardingStatus(_FallbackStrEnum):
    """Onboarding status of a Smart PV system."""

    COMPLETED = "COMPLETED"
    COMPLETE_FINAL = "COMPLETE_FINAL"
    ACTIVE = "ACTIVE"
    UNKNOWN = "UNKNOWN"


class PowerDeliveryState(_FallbackStrEnum):
    """Power delivery state for EV chargers."""

    UNPLUGGED = "UNPLUGGED"
    PLUGGED_IN_CHARGING = "PLUGGED_IN:CHARGING"
    PLUGGED_IN_NOT_CHARGING = "PLUGGED_IN:NOT_CHARGING"
    PLUGGED_IN_FINISHED = "PLUGGED_IN:FINISHED"
    PLUGGED_IN_NO_POWER = "PLUGGED_IN:NO_POWER"
    PLUGGED_IN_STOPPED = "PLUGGED_IN:STOPPED"
    PLUGGED_IN_INITIALIZING = "PLUGGED_IN:INITIALIZING"
    PLUGGED_IN_COMPLETE = "PLUGGED_IN:COMPLETE"
    PLUGGED_IN_FAULT = "PLUGGED_IN:FAULT"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"


class SmartBatteryMode(_FallbackStrEnum):
    """Smart Battery mode."""

    CONGESTION = "congestion"
    IMBALANCE_TRADING = "imbalance_trading"
    SELF_CONSUMPTION = "self_consumption"
    SELF_CONSUMPTION_MIX = "self_consumption_mix"
    TRADING = "trading"
    UNKNOWN = "unknown"


class SmartBatteryImbalanceStrategy(_FallbackStrEnum):
    """Smart Battery imbalance trading strategy."""

    BALANCED = "balanced"
    CONSERVATIVE = "conservative"
    IMBALANCE_ONLY = "imbalance_only"
    AGGRESSIVE = "aggressive"
    STANDARD = "standard"
    UNKNOWN = "unknown"


class SmartBatteryTradingAlgorithm(_FallbackStrEnum):
    """Smart Battery trading algorithm generation.

    The Frank Energie app only lets the self-consumption threshold price be
    changed on ``T1`` batteries.
    """

    T1 = "t1"
    T2 = "t2"
    T3 = "t3"
    UNKNOWN = "unknown"


class SmartBatteryStatus(_FallbackStrEnum):
    """Smart Battery operational status."""

    STATUS_CHARGING = "status_charging"
    STATUS_DISCHARGING = "status_discharging"
    STATUS_IDLE = "status_idle"
    STATUS_UNRELIABLE_DATA = "status_unreliable_data"
    STATUS_OFFLINE = "status_offline"
    STATUS_STANDBY = "status_standby"
    SEPARATE_IMBALANCES = "separate_imbalances"
    IDLE_FULL = "idle_full"
    IDLE_PRICE = "idle_price"
    DISCHARGE_SELF_CONSUMPTION = "discharge_self_consumption"
    DISCHARGE_IMBALANCE = "discharge_imbalance"
    CHARGE_IMBALANCE = "charge_imbalance"
    DISCHARGE_INTRADAY = "discharge_intraday"
    CHARGE_INTRADAY = "charge_intraday"
    IDLE_INTRADAY = "idle_intraday"
    CHARGE_EPEX = "charge_epex"
    DISCHARGE_EPEX = "discharge_epex"
    IDLE_EPEX = "idle_epex"
    DISCHARGE_CONGESTION = "discharge_congestion"
    CHARGE_CONGESTION = "charge_congestion"
    DISCHARGE_SELF_CONSUMPTION_MIXED = "discharge_self_consumption_mixed"
    IDLE_CONGESTION = "idle_congestion"
    IDLE_EMPTY = "idle_empty"
    IDLE_FIFTEEN_PERCENT = "idle_fifteen_percent"
    IDLE_FIFTEEN_PERCENTAGE = "idle_fifteen_percentage"
    CHARGE_SELF_CONSUMPTION = "charge_self_consumption"
    CHARGE_SELF_CONSUMPTION_MIXED = "charge_self_consumption_mixed"
    STATUS_MAINTENANCE = "status_maintenance"
    STATUS_ERROR = "status_error"
    DISCHARGE_SMART_HOME = "discharge_smart_home"
    CHARGE_SMART_HOME = "charge_smart_home"
    IDLE_SMART_HOME = "idle_smart_home"
    UNKNOWN = "unknown"


class SmartBatteryActivityStatus(_FallbackStrEnum):
    """What a Smart Battery is doing right now, as reported by ``activityStatus``.

    Unlike ``SmartBatteryStatus`` (the steering plan), this is the observed
    state, so the two can disagree for a moment.
    """

    CHARGING = "CHARGING"
    DISCHARGING = "DISCHARGING"
    STANDBY = "STANDBY"
    UNKNOWN = "UNKNOWN"


class SmartBatteryConnectionStatus(_FallbackStrEnum):
    """Connection state of a Smart Battery, from the summary's ``status`` field.

    ``CONNECTED``, ``NO_RECENT_DATA`` and ``OFFLINE`` have been observed.
    ``NO_RECENT_DATA`` means the API has had no recent readings from the battery.
    It was seen with a null ``activityStatus`` and a stale ``lastUpdate`` before
    recovering to ``CONNECTED``, but that is an observation, not a guarantee.
    ``OFFLINE`` is a distinct reported value; its provider-specific semantics
    and transitions remain unverified. Other values fall back to ``UNKNOWN``
    (and are logged once) until they are added here.
    """

    CONNECTED = "CONNECTED"
    NO_RECENT_DATA = "NO_RECENT_DATA"
    OFFLINE = "OFFLINE"
    UNKNOWN = "UNKNOWN"


class SmartBatteryGridCongestionStatus(_FallbackStrEnum):
    """Whether a Smart Battery takes part in grid-congestion steering.

    ``NOT_ENROLLED`` and ``ENROLLED`` have been observed from the API;
    ``ENROLLED`` was returned by two Sessy batteries on 2026-11-24.
    ``ACTIVE`` is inferred from the Frank Energie app's translation keys and
    remains unverified. Any other value falls back to ``UNKNOWN`` and is
    logged once.
    """

    NOT_ENROLLED = "NOT_ENROLLED"
    ENROLLED = "ENROLLED"
    ACTIVE = "ACTIVE"
    UNKNOWN = "UNKNOWN"


class SessionStatus(_FallbackStrEnum):
    """Session status for trading/battery sessions."""

    COMPLETED = "COMPLETED"
    COMPLETE_FINAL = "COMPLETE_FINAL"
    COMPLETE_PRELIMINARY = "COMPLETE_PRELIMINARY"
    ACTIVE = "ACTIVE"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


class ServiceStatus(_FallbackStrEnum):
    """Generic service status."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    DELIVERY_ENDED = "delivery_ended"
    IN_DELIVERY = "in_delivery"
    READY = "ready"
    SWITCHED = "switched"
    LOSS = "loss"
    UNKNOWN = "unknown"
