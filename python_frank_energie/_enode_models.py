"""Models for Enode charger and vehicle inventories."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime  # noqa: TC003 - runtime resolution of dataclass annotations

from ._model_support import DictLikeMixin, _parse_datetime, _parse_iso_datetime, _safe_float
from .domain import PowerDeliveryState


@dataclass
class ChargeSettings(DictLikeMixin):
    """Represents the charge settings for an enode charger."""

    calculated_deadline: datetime | None
    capacity: float
    deadline: datetime | None
    hour_friday: int
    hour_monday: int
    hour_saturday: int
    hour_sunday: int
    hour_thursday: int
    hour_tuesday: int
    hour_wednesday: int
    id: str
    is_smart_charging_enabled: bool
    is_solar_charging_enabled: bool
    max_charge_limit: int
    min_charge_limit: int
    initial_charge: float = 0.0  # EnodeChargers
    initial_charge_timestamp: datetime | None = None  # EnodeChargers

    @classmethod
    def from_dict(cls, data: dict) -> ChargeSettings:
        calculated_deadline = _parse_datetime(data.get("calculatedDeadline"))

        return cls(
            calculated_deadline=calculated_deadline,
            capacity=data.get("capacity", 0.0),
            deadline=_parse_datetime(data.get("deadline")),
            hour_friday=data["hourFriday"],
            hour_monday=data["hourMonday"],
            hour_saturday=data["hourSaturday"],
            hour_sunday=data["hourSunday"],
            hour_thursday=data["hourThursday"],
            hour_tuesday=data["hourTuesday"],
            hour_wednesday=data["hourWednesday"],
            id=data["id"],
            initial_charge=data.get("initialCharge", 0.0),
            initial_charge_timestamp=_parse_datetime(data.get("initialChargeTimestamp")),
            is_smart_charging_enabled=data["isSmartChargingEnabled"],
            is_solar_charging_enabled=data.get("isSolarChargingEnabled", False),
            max_charge_limit=data["maxChargeLimit"],
            min_charge_limit=data["minChargeLimit"],
        )


@dataclass
class ChargeState(DictLikeMixin):
    """Represents the charge state for an enode charger.

    Several fields (battery_capacity, battery_level, charge_limit, range) are
    nullable because the Frank Energie API returns None for these when no
    vehicle is attached to the charger.
    """

    battery_capacity: float | None
    battery_level: int | None
    charge_limit: int | None
    charge_rate: float | None
    charge_time_remaining: int | None
    is_charging: bool
    is_fully_charged: bool | None
    is_plugged_in: bool
    last_updated: datetime | None
    power_delivery_state: PowerDeliveryState
    range: int | None

    @classmethod
    def from_dict(cls, data: dict) -> ChargeState:
        """
        Create a ChargeState instance from a dictionary.

        Args:
            data: Dictionary containing charge state information.

        Returns:
            ChargeState: Parsed ChargeState instance.

        Raises:
            ValueError: If required fields are missing or invalid.
        """
        if not isinstance(data, dict):
            raise ValueError("Expected data to be a dictionary.")

        # Convert timestamp to timezone-aware datetime
        last_updated_raw = data.get("lastUpdated")
        last_updated = _parse_iso_datetime(last_updated_raw, "lastUpdated")

        raw_battery_capacity = data.get("batteryCapacity")
        raw_battery_level = data.get("batteryLevel")
        raw_charge_limit = data.get("chargeLimit")
        raw_range = data.get("range")
        raw_is_fully_charged = data.get("isFullyCharged")

        return cls(
            battery_capacity=_safe_float(raw_battery_capacity) if raw_battery_capacity is not None else None,
            battery_level=int(raw_battery_level) if raw_battery_level is not None else None,
            charge_limit=int(raw_charge_limit) if raw_charge_limit is not None else None,
            charge_rate=_safe_float(data.get("chargeRate")),
            charge_time_remaining=(
                int(data["chargeTimeRemaining"]) if data.get("chargeTimeRemaining") is not None else None
            ),
            is_charging=bool(data["isCharging"]),
            is_fully_charged=bool(raw_is_fully_charged) if raw_is_fully_charged is not None else None,
            is_plugged_in=bool(data["isPluggedIn"]),
            last_updated=last_updated,
            power_delivery_state=(
                PowerDeliveryState(data["powerDeliveryState"])
                if data.get("powerDeliveryState")
                else PowerDeliveryState.UNKNOWN
            ),
            range=int(raw_range) if raw_range is not None else None,
        )


@dataclass
class VehicleInformation(DictLikeMixin):
    brand: str
    model: str
    vin: str
    year: int

    @classmethod
    def from_dict(cls, data: dict) -> VehicleInformation:
        return cls(
            brand=data["brand"],
            model=data["model"],
            vin=data["vin"],
            year=data["year"],
        )


@dataclass
class VehicleIntervention(DictLikeMixin):
    title: str
    description: str

    @classmethod
    def from_dict(cls, data: dict) -> VehicleIntervention:
        return cls(
            title=data["title"],
            description=data["description"],
        )


@dataclass
class Intervention:
    """Represents an intervention for an enode charger."""

    description: str
    title: str

    @classmethod
    def from_dict(cls, data: dict) -> Intervention:
        return cls(
            title=data["title"],
            description=data["description"],
        )


@dataclass
class EnodeVehicle(DictLikeMixin):
    """Represents a single enode vehicle."""

    id: str
    can_smart_charge: bool
    charge_settings: ChargeSettings
    charge_state: ChargeState
    information: VehicleInformation
    interventions: list[VehicleIntervention]
    is_reachable: bool
    last_seen: datetime | None

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> EnodeVehicle:
        charge_settings_raw = data["chargeSettings"]
        charge_state_raw = data["chargeState"]
        information_raw = data["information"]
        interventions_raw = data.get("interventions", [])
        last_seen_raw = data.get("lastSeen")

        return cls(
            id=str(data["id"]),
            can_smart_charge=bool(data["canSmartCharge"]),
            charge_settings=ChargeSettings.from_dict(
                charge_settings_raw if isinstance(charge_settings_raw, dict) else {}
            ),
            charge_state=ChargeState.from_dict(charge_state_raw if isinstance(charge_state_raw, dict) else {}),
            information=VehicleInformation.from_dict(information_raw if isinstance(information_raw, dict) else {}),
            interventions=(
                [VehicleIntervention.from_dict(i) for i in interventions_raw if isinstance(i, dict)]
                if isinstance(interventions_raw, list)
                else []
            ),
            is_reachable=bool(data["isReachable"]),
            last_seen=_parse_datetime(last_seen_raw) if isinstance(last_seen_raw, (str, type(None))) else None,
        )


@dataclass
class EnodeVehicles:
    """Represents a collection of enode vehicles."""

    """This class holds a list of EnodeVehicle instances."""
    vehicles: list[EnodeVehicle]

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> EnodeVehicles:
        inner = data.get("data")
        vehicle_dicts = inner.get("enodeVehicles", []) if isinstance(inner, dict) else []
        vehicles = [EnodeVehicle.from_dict(v) for v in vehicle_dicts if isinstance(v, dict)]
        return cls(vehicles=vehicles)


@dataclass
class EnodeCharger:
    """Represents a single enode charger with relevant information."""

    can_smart_charge: bool
    charge_settings: ChargeSettings
    charge_state: ChargeState
    id: str
    information: dict
    interventions: list[Intervention]
    is_reachable: bool
    last_seen: datetime | None

    @classmethod
    def from_dict(cls, data: dict) -> EnodeCharger:
        """Create an instance of EnodeCharger from a dictionary."""
        charge_settings_data = data["chargeSettings"]
        charge_state_data = data["chargeState"]
        interventions_data = data["interventions"]

        charge_settings = ChargeSettings.from_dict(charge_settings_data)

        charge_state = ChargeState.from_dict(charge_state_data)

        interventions = [
            Intervention(description=intervention["description"], title=intervention["title"])
            for intervention in interventions_data
        ]

        return cls(
            can_smart_charge=data["canSmartCharge"],
            charge_settings=charge_settings,
            charge_state=charge_state,
            id=data["id"],
            information=data["information"],
            interventions=interventions,
            is_reachable=data["isReachable"],
            last_seen=_parse_iso_datetime(data.get("lastSeen")),
        )


@dataclass
class EnodeChargers:
    """Represents a collection of enode chargers."""

    chargers: list[EnodeCharger]

    @classmethod
    def from_dict(cls, data: list[dict]) -> EnodeChargers:
        """Create an instance of EnodeChargers from a list of dictionaries."""
        chargers = [EnodeCharger.from_dict(item) for item in data]
        return cls(chargers=chargers)

    def old_as_dict(self) -> dict[str, EnodeCharger]:
        """Convert the charger list to a dictionary keyed by charger ID."""
        return {charger.id: charger for charger in self.chargers}

    def as_dict(self) -> dict[str, EnodeCharger]:
        """Return only chargers with smart charging enabled as a dict keyed by charger ID."""
        return {charger.id: charger for charger in self.chargers if charger.charge_settings.is_smart_charging_enabled}
