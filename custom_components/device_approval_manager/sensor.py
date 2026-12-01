"""Sensor entities reporting Device Approval Manager counts and Gateway health."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from homeassistant.components.sensor import SensorEntity, SensorEntityDescription, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import DeviceApprovalCoordinator


@dataclass(frozen=True, kw_only=True)
class ApprovalSensorDescription(SensorEntityDescription):
    """Describes a Device Approval Manager sensor."""

    value_fn: Callable[[dict[str, Any]], int | str]


SENSORS: tuple[ApprovalSensorDescription, ...] = (
    ApprovalSensorDescription(
        key="pending_requests",
        name="Pending Approval Requests",
        icon="mdi:shield-alert",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: int(data.get("counts", {}).get("pending", 0)),
    ),
    ApprovalSensorDescription(
        key="approved_devices",
        name="Approved Devices",
        icon="mdi:shield-check",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: int(data.get("counts", {}).get("approved", 0)),
    ),
    ApprovalSensorDescription(
        key="blocked_devices",
        name="Blocked Devices",
        icon="mdi:shield-off",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda data: int(data.get("counts", {}).get("rejected", 0))
        + int(data.get("counts", {}).get("revoked", 0)),
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Device Approval Manager sensors from config entry."""
    coordinator: DeviceApprovalCoordinator = hass.data[DOMAIN]["coordinator"]
    async_add_entities(
        DeviceApprovalSensor(coordinator, entry, desc) for desc in SENSORS
    )


class DeviceApprovalSensor(CoordinatorEntity[DeviceApprovalCoordinator], SensorEntity):
    """Sensor backed by the DeviceApprovalCoordinator."""

    entity_description: ApprovalSensorDescription
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: DeviceApprovalCoordinator,
        entry: ConfigEntry,
        description: ApprovalSensorDescription,
    ) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name="Device Approval Security Gateway",
            manufacturer="Device Approval Manager",
            model="Python Security Gateway",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def native_value(self) -> int | str | None:
        if not self.coordinator.data:
            return None
        return self.entity_description.value_fn(self.coordinator.data)
