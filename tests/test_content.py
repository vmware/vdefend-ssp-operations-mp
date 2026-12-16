"""Validates the shipped content against SDK schemas and the object model."""
import configparser
import json
import re
from pathlib import Path

import pytest
from lxml import etree
from PIL import Image

import gen_content  # noqa: E402 (added to the path below)
from conftest import ROOT
from test_definition import declared

ALERT_FILE = ROOT / "content/alertdefs/vdefend_ssp_alerts.xml"
TRAVERSAL_FILE = ROOT / "content/traversalspecs/traversal.xml"
VIEWS_FILE = ROOT / "content/reports/vdefend_ssp_views/vdefend_ssp_views.xml"
DASHBOARDS = sorted((ROOT / "content/dashboards").glob("*/*.json"))


def attribute_keys():
    return declared()


def test_generated_content_is_current(tmp_path):
    assert ALERT_FILE.read_text() == gen_content.render_alerts()
    assert TRAVERSAL_FILE.read_text() == gen_content.render_traversal()
    assert VIEWS_FILE.read_text() == gen_content.render_views()


def test_alerts_pass_the_sdk_schema():
    schema = etree.XMLSchema(etree.parse(str(ROOT / "content/alertdefs/alertDefinitionSchema.xsd")))
    document = etree.parse(str(ALERT_FILE))
    assert schema.validate(document), schema.error_log


def test_traversal_passes_the_sdk_schema():
    schema = etree.XMLSchema(etree.parse(str(ROOT / "content/traversalspecs/traversalSpecsSchema.xsd")))
    document = etree.parse(str(TRAVERSAL_FILE))
    assert schema.validate(document), schema.error_log


def test_symptoms_reference_real_metrics():
    model = attribute_keys()
    root = etree.parse(str(ALERT_FILE)).getroot()
    symptoms = root.findall("SymptomDefinitions/SymptomDefinition")
    assert symptoms
    for symptom in symptoms:
        kind = symptom.get("resourceKind")
        assert symptom.get("adapterKind") == "vDefendSSP"
        condition = symptom.find("State/Condition")
        assert condition.get("key") in model[kind]["metric"], condition.get("key")


def test_alert_references_resolve():
    root = etree.parse(str(ALERT_FILE)).getroot()
    symptom_ids = {s.get("id") for s in root.findall("SymptomDefinitions/SymptomDefinition")}
    recommendation_ids = {r.get("key") for r in root.findall("Recommendations/Recommendation")}
    used = set()
    for alert in root.findall("AlertDefinitions/AlertDefinition"):
        state = alert.find("State")
        symptom_set = state.find("SymptomSet")
        references = [symptom_set.get("ref")] if symptom_set.get("ref") else []
        references += [s.get("ref") for s in symptom_set.findall("Symptom")]
        assert references
        for reference in references:
            assert reference in symptom_ids
            used.add(reference)
        for recommendation in state.findall("Recommendations/Recommendation"):
            assert recommendation.get("ref") in recommendation_ids
    assert used == symptom_ids


def test_automatic_alerts_have_mixed_symptom_severities():
    for alert in gen_content.ALERTS:
        if alert["severity"] == "automatic":
            assert len({symptom[1] for symptom in alert["symptoms"]}) > 1


def alerts_firing(item):
    """Evaluates the shipped symptoms against one collected object."""
    root = etree.parse(str(ALERT_FILE)).getroot()
    kind = item["key"]["objectKind"]
    values = {m["key"]: m["numberValue"] for m in item.get("metrics", [])}
    operators = {
        "=": lambda a, b: a == b,
        ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b,
        "<": lambda a, b: a < b,
    }
    firing = set()
    for symptom in root.findall("SymptomDefinitions/SymptomDefinition"):
        if symptom.get("resourceKind") != kind:
            continue
        condition = symptom.find("State/Condition")
        key = condition.get("key")
        if key in values and operators[condition.get("operator")](values[key], float(condition.get("value"))):
            firing.add(symptom.get("id").rsplit("-", 1)[-1])
    return firing


def test_a_healthy_platform_fires_only_the_expected_symptoms(harness):
    harness.world.alarms = []
    harness.world.licenses = [{"license_id": "L", "expiration_date": harness.world.now + 300 * 86_400_000}]
    snapshot = harness.run(nsx=True)
    assert alerts_firing(snapshot.platform) == set()
    for kind in ("ssp_feature", "ssp_service", "ssp_node"):
        for item in snapshot.of_kind(kind):
            assert alerts_firing(item) == set()


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda w: setattr(w, "health", "DOWN"), "platform_down"),
        (lambda w: setattr(w, "health", "PARTIALLY_UP"), "platform_degraded"),
        (lambda w: setattr(w, "storage_used", 900.0), "platform_storage_warning"),
        (lambda w: setattr(w, "storage_used", 1000.0), "platform_storage_critical"),
        (lambda w: w.fail.update({"/ssp/cluster/monitor/platform/status": 500}), "api_unreachable"),
        (lambda w: setattr(w, "last_backup", None), "backup_missing"),
    ],
)
def test_platform_faults_fire_the_right_symptom(harness, mutate, expected):
    mutate(harness.world)
    assert expected in alerts_firing(harness.run().platform)


def test_unreachable_api_does_not_also_claim_the_platform_is_down(harness):
    harness.world.fail["/ssp/cluster/monitor/platform/status"] = 503
    firing = alerts_firing(harness.run().platform)
    assert "api_unreachable" in firing
    assert "platform_down" not in firing


def test_unused_rule_alert_fires_on_the_site(harness):
    snapshot = harness.run(nsx=True)
    assert "site_unused_rules" in alerts_firing(snapshot.get("ssp_site", "nsx-east"))


def test_traversal_paths_use_declared_kinds():
    model = attribute_keys()
    root = etree.parse(str(TRAVERSAL_FILE)).getroot()
    for path in root.iter("ResourcePath"):
        for node in path.get("path").split("||"):
            assert node.split("::")[1] in model


def view_definitions():
    return etree.parse(str(VIEWS_FILE)).getroot().findall("Views/ViewDef")


def test_views_reference_real_attributes():
    model = attribute_keys()
    views = view_definitions()
    assert len(views) == len(gen_content.VIEWS)
    for view in views:
        kinds = {subject.get("resourceKind") for subject in view.findall("SubjectType")}
        assert len(kinds) == 1
        kind = kinds.pop()
        for value in view.iter("Value"):
            fields = {p.get("name"): p.get("value") for p in value.findall("Property")}
            key = fields["attributeKey"]
            group = "property" if fields["isProperty"] == "true" else "metric"
            assert key in model[kind][group], f"{view.findtext('Title')}: {key}"


def test_unused_view_filters_on_the_unused_metric():
    view = next(v for v in view_definitions() if "Unused" in v.findtext("Title"))
    filters = json.loads(view.find("SubjectType").get("filter"))
    assert filters[0][0]["metricKey"] == "usage|is_unused"


def test_view_ids_are_unique():
    ids = [view.get("id") for view in view_definitions()]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.stem)
def test_dashboards_are_consistent(path):
    model = attribute_keys()
    view_ids = {view.get("id") for view in view_definitions()}
    document = json.loads(path.read_text())
    kinds = {
        entry["internalId"]: entry["resourceKindKey"]
        for entry in document["entries"]["resourceKind"]
    }
    dashboard = document["dashboards"][0]
    widgets = {widget["id"]: widget for widget in dashboard["widgets"]}
    assert len(widgets) == len(dashboard["widgets"])

    occupied = set()
    for widget in dashboard["widgets"]:
        grid = widget["gridsterCoords"]
        assert 1 <= grid["x"] and grid["x"] + grid["w"] - 1 <= 12
        for x in range(grid["x"], grid["x"] + grid["w"]):
            for y in range(grid["y"], grid["y"] + grid["h"]):
                assert (x, y) not in occupied, f"{widget['title']} overlaps"
                occupied.add((x, y))
        config = widget["config"]
        if widget["type"] == "View":
            assert config["viewDefinitionId"] in view_ids
        metrics = (config.get("metric") or {}).get("resourceKindMetrics") or []
        for entry in metrics:
            kind = kinds[entry["resourceKindId"]]
            assert entry["metricKey"] in model[kind]["metric"], entry["metricKey"]

    for link in dashboard["widgetInteractions"]:
        assert link["widgetIdProvider"] in widgets
        assert link["widgetIdReceiver"] in widgets


def test_two_dashboards_ship():
    assert len(DASHBOARDS) == 2


def test_manifest_is_consistent():
    manifest = json.loads((ROOT / "manifest.txt").read_text())
    assert manifest["adapter_kinds"] == ["vDefendSSP"]
    # CI appends the run number (1.0.0.<run>) to untagged builds.
    assert re.fullmatch(r"\d+\.\d+\.\d+(\.\d+)?", manifest["version"])
    assert (ROOT / manifest["eula_file"]).read_text().strip()
    icon = Image.open(ROOT / manifest["pak_icon"])
    assert icon.size == (256, 256) and icon.format == "PNG"


def test_resources_define_every_manifest_placeholder():
    manifest = json.loads((ROOT / "manifest.txt").read_text())
    text = (ROOT / "resources/resources.properties").read_text()
    for field in ("display_name", "description", "vendor"):
        assert re.search(rf"^{manifest[field]}=\S", text, re.M)


def test_commands_point_at_the_adapter():
    config = configparser.ConfigParser()
    config.read(ROOT / "commands.cfg")
    commands = config["Commands"]
    for key in ("test", "collect", "adapter_definition", "endpoint_urls"):
        assert commands[key].endswith(f"app/adapter.py {key}")


def test_object_kinds_have_icons():
    for kind in gen_content.KIND_LABELS:
        assert (ROOT / "conf/images/ResourceKind" / f"{kind}.png").exists()
    assert (ROOT / "conf/images/AdapterKind/vDefendSSP.png").exists()


def test_no_credentials_in_the_project():
    allowed = {"tests", "venv-build", "__pycache__", ".git"}
    pattern = re.compile(r"(password|secret)\s*[=:]\s*['\"][^'\"\n]{6,}['\"]", re.I)
    for path in Path(ROOT).rglob("*"):
        if path.is_file() and path.suffix in {".py", ".json", ".txt", ".md", ".cfg"}:
            if allowed & set(path.parts):
                continue
            text = path.read_text(errors="ignore")
            assert not pattern.search(text), path
