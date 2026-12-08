"""Strict recursive input contracts for the governed ROMbuilder surface."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    model_validator,
)

type BoundedText = Annotated[StrictStr, Field(min_length=1, max_length=300)]
type OptionalText = Annotated[StrictStr, Field(max_length=4000)]
type NonNegative = Annotated[StrictInt, Field(ge=0)]
type Coordinate = Annotated[StrictInt, Field(ge=0)]
type TrainerLevel = Annotated[StrictInt, Field(ge=1, le=100)]
type EncounterRate = Annotated[StrictInt, Field(ge=0, le=100)]


def _optional_field(**constraints: Any) -> Any:
    return Field(default_factory=lambda: None, **constraints)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ObjectRecord(_StrictModel):
    id: BoundedText = _optional_field()
    localId: NonNegative = _optional_field()
    x: Coordinate = _optional_field()
    y: Coordinate = _optional_field()
    sprite: BoundedText = _optional_field()
    movementType: BoundedText = _optional_field()
    facing: BoundedText = _optional_field()
    scriptLabel: BoundedText = _optional_field()
    visibilityFlag: BoundedText = _optional_field()


class WarpRecord(_StrictModel):
    buildingEntrance: StrictBool = _optional_field()
    id: BoundedText = _optional_field()
    levelKind: BoundedText = _optional_field()
    localId: NonNegative = _optional_field()
    targetMap: BoundedText = _optional_field()
    targetName: BoundedText = _optional_field()
    targetWarp: NonNegative = _optional_field()
    x: Coordinate = _optional_field()
    y: Coordinate = _optional_field()


class TrainerPartyMember(_StrictModel):
    species: BoundedText
    level: TrainerLevel
    moves: list[BoundedText] = _optional_field(max_length=4)
    heldItem: BoundedText = _optional_field()
    ability: BoundedText = _optional_field()
    nature: BoundedText = _optional_field()
    gender: BoundedText = _optional_field()
    form: BoundedText = _optional_field()


class TrainerRecord(_StrictModel):
    id: BoundedText = _optional_field()
    localId: NonNegative = _optional_field()
    x: Coordinate = _optional_field()
    y: Coordinate = _optional_field()
    sprite: BoundedText = _optional_field()
    movementType: BoundedText = _optional_field()
    facing: BoundedText = _optional_field()
    scriptLabel: BoundedText = _optional_field()
    visibilityFlag: BoundedText = _optional_field()
    trainerClass: BoundedText = _optional_field()
    trainerClassId: NonNegative = _optional_field()
    trainerName: BoundedText = _optional_field()
    trainerId: BoundedText = _optional_field()
    party: list[TrainerPartyMember] = _optional_field(min_length=1, max_length=6)
    partyFlags: NonNegative = _optional_field()
    encounterMusic: NonNegative = _optional_field()
    gender: BoundedText = _optional_field()
    trainerPicId: NonNegative = _optional_field()
    battleItems: NonNegative = _optional_field()
    doubleBattle: StrictBool = _optional_field()
    aiFlags: NonNegative = _optional_field()
    defeatFlag: BoundedText = _optional_field()
    reward: NonNegative = _optional_field()
    rewardMultiplier: NonNegative = _optional_field()
    acknowledgeSharedReward: StrictBool = _optional_field()
    sightRange: NonNegative = _optional_field()
    preBattleDialogue: BoundedText = _optional_field()
    postBattleDialogue: BoundedText = _optional_field()
    rematchBehavior: BoundedText = _optional_field()


class EncounterRecord(_StrictModel):
    id: BoundedText = _optional_field()
    species: BoundedText = _optional_field()
    method: BoundedText = _optional_field()
    level: TrainerLevel = _optional_field()
    levelRange: list[TrainerLevel] = _optional_field(min_length=2, max_length=2)
    rate: EncounterRate = _optional_field()
    condition: BoundedText = _optional_field()
    tableType: BoundedText = _optional_field()
    slot: NonNegative = _optional_field()
    encounterRate: EncounterRate = _optional_field()


type ChangeType = Literal["add", "update", "move", "delete"]


class _TypedAuthoringBase(_StrictModel):
    changeType: ChangeType
    title: BoundedText
    summary: OptionalText = _optional_field()
    regionId: BoundedText
    mapId: BoundedText
    targetId: BoundedText


class ObjectAuthoringRequest(_TypedAuthoringBase):
    before: ObjectRecord | None = None
    updates: ObjectRecord | None = None


class WarpAuthoringRequest(_TypedAuthoringBase):
    before: WarpRecord | None = None
    updates: WarpRecord | None = None


class TrainerAuthoringRequest(_TypedAuthoringBase):
    before: TrainerRecord | None = None
    updates: TrainerRecord | None = None


class EncounterAuthoringRequest(_TypedAuthoringBase):
    before: EncounterRecord | None = None
    updates: EncounterRecord | None = None


class ProgressionUpdates(_StrictModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"minProperties": 1, "maxProperties": 1},
    )

    flag: BoundedText = _optional_field()
    value: Annotated[StrictInt, Field(ge=0, le=9999)] = _optional_field()

    @model_validator(mode="after")
    def require_one_update(self) -> ProgressionUpdates:
        if (self.flag is None) == (self.value is None):
            raise ValueError("exactly one progression update is required")
        return self


class ProgressionAuthoringRequest(_StrictModel):
    changeType: Literal["update"]
    title: BoundedText
    summary: OptionalText = _optional_field()
    targetId: BoundedText
    updates: ProgressionUpdates


class _DraftChangeBase(_StrictModel):
    type: Literal["add", "update", "edit", "move", "delete"]
    title: BoundedText
    summary: OptionalText = _optional_field()
    targetId: BoundedText
    regionId: BoundedText
    mapId: BoundedText


class ObjectDraftChange(_DraftChangeBase):
    targetType: Literal["object"]
    before: ObjectRecord | None = None
    after: ObjectRecord


class WarpDraftChange(_DraftChangeBase):
    targetType: Literal["warp"]
    before: WarpRecord | None = None
    after: WarpRecord


class TrainerDraftChange(_DraftChangeBase):
    targetType: Literal["trainer"]
    before: TrainerRecord | None = None
    after: TrainerRecord


class EncounterDraftChange(_DraftChangeBase):
    targetType: Literal["encounter"]
    before: EncounterRecord | None = None
    after: EncounterRecord


type DraftChange = Annotated[
    ObjectDraftChange | WarpDraftChange | TrainerDraftChange | EncounterDraftChange,
    Field(discriminator="targetType"),
]
DRAFT_CHANGE_ADAPTER: TypeAdapter[DraftChange] = TypeAdapter(DraftChange)


class DraftRevisionPatch(_StrictModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"minProperties": 1},
    )

    title: BoundedText = _optional_field()
    summary: OptionalText = _optional_field()
    after: ObjectRecord | WarpRecord | TrainerRecord | EncounterRecord = _optional_field()

    @model_validator(mode="after")
    def require_patch_value(self) -> DraftRevisionPatch:
        if all(value is None for value in (self.title, self.summary, self.after)):
            raise ValueError("draft revision patch must not be empty")
        return self


TYPED_AUTHORING_MODELS: dict[str, type[_StrictModel]] = {
    "object": ObjectAuthoringRequest,
    "warp": WarpAuthoringRequest,
    "trainer": TrainerAuthoringRequest,
    "encounter": EncounterAuthoringRequest,
}
TARGET_RECORD_MODELS: dict[str, type[_StrictModel]] = {
    "object": ObjectRecord,
    "warp": WarpRecord,
    "trainer": TrainerRecord,
    "encounter": EncounterRecord,
}
SOURCE_COLLECTION_TARGETS = {
    "object_events": "object",
    "warps": "warp",
    "trainer_events": "trainer",
    "trainers": "trainer",
    "wild_encounters": "encounter",
    "encounters": "encounter",
}


def model_schema(model: type[BaseModel]) -> dict[str, Any]:
    return model.model_json_schema(by_alias=True)


def input_schema(field_name: str, schema: dict[str, Any]) -> dict[str, Any]:
    nested_schema = dict(schema)
    definitions = nested_schema.pop("$defs", None)
    result = {
        "type": "object",
        "additionalProperties": False,
        "properties": {field_name: nested_schema},
        "required": [field_name],
    }
    if definitions:
        # Pydantic emits local references such as ``#/$defs/ObjectRecord``.
        # Promote the definitions to the wrapper document so those pointers
        # remain valid after the model schema is placed under ``field_name``.
        result["$defs"] = definitions
    return result


def model_mapping(value: object) -> dict[str, object]:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json", by_alias=True, exclude_none=True)
    if isinstance(value, Mapping) and all(isinstance(key, str) for key in value):
        return dict(value)
    raise TypeError("ROMbuilder input must be an object")


def validate_model_mapping(model: type[BaseModel], value: object) -> dict[str, object]:
    return model_mapping(model.model_validate(model_mapping(value)))
