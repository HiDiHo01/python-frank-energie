"""Public import, serialization, and access contracts for extracted models."""

import json
import pickle
from dataclasses import asdict
from datetime import datetime
from typing import get_type_hints

import pytest

from python_frank_energie import _enode_models, _model_support, models

from . import load_fixtures


@pytest.mark.parametrize(
    "model_type",
    [
        _model_support.DictLikeMixin,
        _enode_models.ChargeSettings,
        _enode_models.ChargeState,
        _enode_models.EnodeCharger,
        _enode_models.EnodeChargers,
        _enode_models.EnodeVehicle,
        _enode_models.EnodeVehicles,
        _enode_models.Intervention,
        _enode_models.VehicleInformation,
        _enode_models.VehicleIntervention,
    ],
)
def test_models_facade_preserves_class_identity_and_pickle_path(model_type: type) -> None:
    """Expose the actual class at its original qualified name."""
    assert getattr(models, model_type.__name__) is model_type
    assert model_type.__module__ == "python_frank_energie.models"
    assert pickle.loads(pickle.dumps(model_type)) is model_type


def test_enode_inventory_preserves_nested_types_and_dictionary_access() -> None:
    """Keep nested model identities, field serialization, and legacy key access."""
    response = json.loads(load_fixtures("enode_vehicles.json"))
    response["data"]["enodeVehicles"][0]["chargeState"]["batteryLevel"] = None
    inventory = models.EnodeVehicles.from_dict(response)
    vehicle = inventory.vehicles[0]
    state = vehicle.charge_state

    assert type(vehicle) is models.EnodeVehicle
    assert type(state) is models.ChargeState
    assert isinstance(vehicle, models.DictLikeMixin)
    assert issubclass(models.Connection, models.DictLikeMixin)

    assert vehicle["chargeState"] is state
    assert vehicle["charge_state"] is state
    assert "batteryLevel" in state
    assert state.get("batteryLevel", 42) is None
    assert "missing" not in state
    assert state.get("missing", 42) == 42
    with pytest.raises(KeyError, match="missing"):
        state["missing"]

    restored = pickle.loads(pickle.dumps(inventory))
    assert type(restored) is models.EnodeVehicles
    assert type(restored.vehicles[0].charge_state) is models.ChargeState
    assert asdict(restored) == asdict(inventory)


def test_enode_annotations_resolve_from_the_legacy_class() -> None:
    """Keep runtime annotation lookups working on models and their constructors."""
    assert get_type_hints(models.EnodeVehicle)["charge_state"] is models.ChargeState
    assert get_type_hints(models.EnodeVehicle.__init__)["last_seen"] == datetime | None
