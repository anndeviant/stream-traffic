import csv
import fnmatch
import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class ArtifactBundle:
    model: Any
    scaler: Any
    label_mapping: dict[int, str]
    service_rules: list[dict[str, str]]
    service_provider_by_app: dict[str, str]


def normalize_pattern(raw_pattern: str) -> str:
    pattern = str(raw_pattern or "").strip().strip('"').lower()
    if pattern.endswith("."):
        pattern = pattern[:-1]
    return pattern


def load_service_rules(csv_path: Path) -> tuple[list[dict[str, str]], dict[str, str]]:
    rules: list[dict[str, str]] = []
    providers: dict[str, str] = {}

    if not csv_path.exists():
        return rules, providers

    with csv_path.open("r", encoding="utf-8", newline="") as file_obj:
        reader = csv.DictReader(file_obj)
        for row in reader:
            app = (row.get("Tag") or row.get("Service") or "unknown").strip().lower()
            category = (row.get("Service Category") or "unknown").strip()
            provider = (row.get("Service Provider") or "").strip().lower()
            domains = row.get("Domains") or ""

            if app and app != "unknown":
                providers[app] = provider

            for raw_domain in domains.split(","):
                pattern = normalize_pattern(raw_domain)
                if not pattern:
                    continue
                rules.append(
                    {
                        "pattern": pattern,
                        "app": app if app else "unknown",
                        "category": category if category else "unknown",
                    }
                )

    rules.sort(key=lambda item: (item["pattern"].count("*"), -len(item["pattern"])))
    return rules, providers


def domain_matches(host: str, pattern: str) -> bool:
    if not host or not pattern:
        return False

    host_low = host.lower()
    pattern_low = pattern.lower()

    if "*" in pattern_low:
        return fnmatch.fnmatch(host_low, pattern_low)

    return host_low == pattern_low or host_low.endswith("." + pattern_low)


def lookup_app_category(
    host: str,
    service_rules: list[dict[str, str]],
) -> tuple[str, str]:
    if not host:
        return "unknown", "unknown"

    for rule in service_rules:
        if domain_matches(host, rule["pattern"]):
            return rule["app"], rule["category"]

    return "unknown", "unknown"


def load_label_mapping(csv_path: Path) -> dict[int, str]:
    mapping: dict[int, str] = {}
    if not csv_path.exists():
        return mapping

    with csv_path.open("r", encoding="utf-8", newline="") as file_obj:
        reader = csv.DictReader(file_obj)
        for row in reader:
            encoded_label = row.get("encoded_label")
            category_name = row.get("category_name")
            if encoded_label is None or category_name is None:
                continue
            try:
                mapping[int(encoded_label)] = category_name.strip()
            except ValueError:
                continue

    return mapping


def _load_pickle(path: Path) -> Any:
    with path.open("rb") as file_obj:
        return pickle.load(file_obj)


def load_artifacts(base_dir: Path | None = None) -> ArtifactBundle:
    root = base_dir if base_dir is not None else Path(__file__).resolve().parent

    model_path = root / "artifacts" / "lightgbm_model.pkl"
    scaler_path = root / "artifacts" / "scaler_params.pkl"
    label_map_path = root / "data" / "label_mapping.csv"
    servicemap_path = root / "data" / "servicemap.csv"

    model = _load_pickle(model_path)
    scaler = _load_pickle(scaler_path)
    label_mapping = load_label_mapping(label_map_path)
    service_rules, service_provider_by_app = load_service_rules(servicemap_path)

    return ArtifactBundle(
        model=model,
        scaler=scaler,
        label_mapping=label_mapping,
        service_rules=service_rules,
        service_provider_by_app=service_provider_by_app,
    )
