"""Which fields of a record a caller may see, and in what form.

``Policy`` answers whether you may act. ``FieldPolicy`` answers what you see of a record once you
may. It is a separate type, keyed by capability, so a product that needs no field rules never meets
it.

A field has a rule: the capability that shows it in full, and optionally one that shows it reduced
(a date cut to its month, a name cut to initials). The library tells you the level. You cut the
value, because only you know what "reduced" means for that field.

A field with no rule is hidden. Rules are written in code, like a ``Policy``.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from enum import StrEnum

__all__ = ["FieldPolicy", "FieldRule", "Level"]


class Level(StrEnum):
    """How much of a field the caller sees."""

    FULL = "full"
    REDUCED = "reduced"
    HIDDEN = "hidden"


@dataclass(frozen=True, slots=True)
class FieldRule[C: StrEnum]:
    """The capabilities that show one field.

    ``full`` shows the whole value. ``reduced``, if set, shows the cut form. A caller with both
    sees the whole value.
    """

    full: C
    reduced: C | None = None


class FieldPolicy[C: StrEnum]:
    """The static map from record and field to a ``FieldRule``.

    Args:
        rules: Record name to field name to rule. Write it in code.
    """

    def __init__(self, rules: Mapping[str, Mapping[str, FieldRule[C]]]) -> None:
        self._rules = {record: dict(fields) for record, fields in rules.items()}

    def level(self, capabilities: Collection[C], record: str, field: str) -> Level:
        """Return how much of ``record.field`` a holder of ``capabilities`` sees.

        A record or field with no rule is ``HIDDEN``. ``capabilities`` is what
        ``Policy.capabilities_at`` returns for the caller at the scope of the record.
        """
        rule = self._rules.get(record, {}).get(field)
        if rule is None:
            return Level.HIDDEN
        if rule.full in capabilities:
            return Level.FULL
        if rule.reduced is not None and rule.reduced in capabilities:
            return Level.REDUCED
        return Level.HIDDEN

    def levels(self, capabilities: Collection[C], record: str) -> dict[str, Level]:
        """Return the level of every field that has a rule for ``record``."""
        return {
            field: self.level(capabilities, record, field) for field in self._rules.get(record, {})
        }

    def capabilities(self) -> frozenset[C]:
        """Every capability that some rule names. Check it against your ``Policy``."""
        named: set[C] = set()
        for fields in self._rules.values():
            for rule in fields.values():
                named.add(rule.full)
                if rule.reduced is not None:
                    named.add(rule.reduced)
        return frozenset(named)
