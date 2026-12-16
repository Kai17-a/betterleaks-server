"""Custom pattern recognizers loaded from a YAML file at startup.

recognizers:
  - entity: EMPLOYEE_ID      # entity type, upper case
    category: custom         # PII category for betterleaks-server (optional)
    context: [社員番号]       # words that raise the score nearby (optional)
    patterns:
      - name: employee id    # optional
        regex: 'EMP-[0-9]{6}'
        score: 0.8           # 0 < score <= 1

The patterns are compiled with the same flags as the built-in ones (see
recognizers.ASCII_REGEX_FLAGS). category is read by betterleaks-server; here
it is only checked. Any error names the file and the offending entry.
"""

from __future__ import annotations

import re

import regex
import yaml
from presidio_analyzer import Pattern, PatternRecognizer, RecognizerRegistry

from .recognizers import ASCII_REGEX_FLAGS, LANGUAGE

ENTITY_NAME = re.compile(r"[A-Z][A-Z0-9_]*\Z")
CATEGORY_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")
# Category names that betterleaks-server gives a meaning of its own.
RESERVED_CATEGORIES = {"all", "all_and_credentials", "credentials"}
# Entity types betterleaks-server reports for its own findings (credentials).
RESERVED_ENTITIES = {"PASSWORD"}

_TOP_KEYS = {"recognizers"}
_ENTRY_KEYS = {"entity", "category", "context", "patterns"}
_PATTERN_KEYS = {"name", "regex", "score"}


class ConfigError(Exception):
    """The custom recognizer file cannot be used."""


class CustomRecognizer(PatternRecognizer):
    """A recognizer from the custom file. Unlike the built-in ones, its values
    are blanked before NER only when its entity is requested (see
    engine.PiiAnalyzer._pattern_values)."""


def load_custom_recognizers(path: str) -> list[PatternRecognizer]:
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except OSError as e:
        raise ConfigError(f"{path}: {e.strerror or e}") from None
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        raise ConfigError(f"{path}: invalid YAML: {e}") from None
    try:
        return _parse(data)
    except ConfigError as e:
        raise ConfigError(f"{path}: {e}") from None


def add_custom_recognizers(registry: RecognizerRegistry, recognizers: list[PatternRecognizer]) -> None:
    """Adds recognizers next to the built-in ones. An entity type the built-in
    recognizers already report is an error, so that each type keeps one
    meaning and one category."""
    builtin = set(registry.get_supported_entities([LANGUAGE]))
    for r in recognizers:
        clash = builtin.intersection(r.supported_entities)
        if clash:
            raise ConfigError(f"entity {', '.join(sorted(clash))} is built in; use another name")
    for r in recognizers:
        registry.add_recognizer(r)


def _parse(data) -> list[PatternRecognizer]:
    if not isinstance(data, dict):
        raise ConfigError("recognizers: the file must be a mapping with a recognizers list")
    _check_keys(data, _TOP_KEYS, "top level")
    entries = data.get("recognizers")
    if not isinstance(entries, list) or not entries:
        raise ConfigError("recognizers: must be a non-empty list")

    out = []
    seen = set()
    for i, entry in enumerate(entries):
        where = f"recognizers[{i}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{where}: must be a mapping")
        _check_keys(entry, _ENTRY_KEYS, where)

        entity = entry.get("entity")
        if not isinstance(entity, str) or not ENTITY_NAME.match(entity):
            raise ConfigError(f"{where}.entity: must be upper case letters, digits and _ (e.g. EMPLOYEE_ID)")
        if entity in RESERVED_ENTITIES:
            raise ConfigError(f"{where}.entity: {entity} is reserved for credentials")
        if entity in seen:
            raise ConfigError(f"{where}.entity: {entity} is defined twice; put all its patterns in one entry")
        seen.add(entity)

        category = entry.get("category", "custom")
        if not isinstance(category, str) or not CATEGORY_NAME.match(category) or category in RESERVED_CATEGORIES:
            raise ConfigError(
                f"{where}.category: must be lower case letters, digits and _, "
                f"and not {', '.join(sorted(RESERVED_CATEGORIES))}"
            )

        context = entry.get("context", [])
        if not isinstance(context, list) or not all(isinstance(c, str) and c.strip() for c in context):
            raise ConfigError(f"{where}.context: must be a list of words")

        patterns = entry.get("patterns")
        if not isinstance(patterns, list) or not patterns:
            raise ConfigError(f"{where}.patterns: must be a non-empty list")
        parsed = [_parse_pattern(p, entity, f"{where}.patterns[{j}]", j) for j, p in enumerate(patterns)]

        out.append(
            CustomRecognizer(
                supported_entity=entity,
                name=f"Custom{entity.title().replace('_', '')}Recognizer",
                patterns=parsed,
                context=context or None,
                supported_language=LANGUAGE,
                global_regex_flags=ASCII_REGEX_FLAGS,
            )
        )
    return out


def _parse_pattern(p, entity, where, index) -> Pattern:
    if not isinstance(p, dict):
        raise ConfigError(f"{where}: must be a mapping")
    _check_keys(p, _PATTERN_KEYS, where)

    name = p.get("name", f"{entity} {index + 1}")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"{where}.name: must be a non-empty string")

    expr = p.get("regex")
    if not isinstance(expr, str) or not expr:
        raise ConfigError(f"{where}.regex: must be a non-empty string")
    try:
        compiled = regex.compile(expr, ASCII_REGEX_FLAGS)
    except regex.error as e:
        raise ConfigError(f"{where}.regex: invalid regex: {e}") from None
    if compiled.fullmatch(""):
        raise ConfigError(f"{where}.regex: must not match the empty string")

    score = p.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 < score <= 1:
        raise ConfigError(f"{where}.score: must be a number greater than 0 and at most 1")
    return Pattern(name, expr, float(score))


def _check_keys(mapping, allowed, where):
    unknown = sorted(str(k) for k in mapping if k not in allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown keys {', '.join(unknown)}")
