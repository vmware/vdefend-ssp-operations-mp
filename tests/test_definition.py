"""Everything the adapter emits must be declared, and the model must be valid."""
from pathlib import Path

import pytest
from lxml import etree

from conftest import ROOT
from definition import build_definition


def declared():
    """Returns {object kind: {"metric": keys, "property": keys, "identifiers": keys}}."""
    model = build_definition().to_json()
    result = {}
    for object_type in model["object_types"]:
        metrics, properties = set(), set()

        def walk(group, prefix=""):
            for attribute in group.get("attributes", []):
                target = properties if attribute.get("is_property") else metrics
                target.add(prefix + attribute["key"])
            for child in group.get("groups", []):
                walk(child, f"{prefix}{child['key']}|")

        walk(object_type)
        result[object_type["key"]] = {
            "metric": metrics,
            "property": properties,
            "identifiers": {i["key"] for i in object_type["identifiers"]},
        }
    return result


def test_every_emitted_attribute_is_declared(harness):
    model = declared()
    harness.world.sites["site-a"]["status"]["connection_status"] = "UNHEALTHY"
    first = harness.run(nsx=True)
    harness.world.advance(1)
    second = harness.run(nsx=True)

    emitted = set()
    for snapshot in (first, second):
        for item in snapshot.objects:
            kind = item["key"]["objectKind"]
            assert kind in model
            for metric in item.get("metrics", []):
                assert metric["key"] in model[kind]["metric"], f"{kind}: {metric['key']}"
                assert isinstance(metric["numberValue"], (int, float))
                emitted.add((kind, metric["key"]))
            for prop in item.get("properties", []):
                assert prop["key"] in model[kind]["property"], f"{kind}: {prop['key']}"
                emitted.add((kind, prop["key"]))
            identifiers = {i["key"] for i in item["key"]["identifiers"]}
            assert identifiers == model[kind]["identifiers"]

    missing = [
        (kind, key)
        for kind, sets in model.items()
        for key in sets["metric"] | sets["property"]
        if (kind, key) not in emitted
    ]
    # Each of these only appears in a specific situation.
    expected_quiet = {
        ("ssp_platform", "health|api_error"),
    }
    conditional = {
        ("ssp_site", "analysis|failure_reason"),
        ("dfw_rule", "config|notes"),
        ("dfw_rule", "config|is_default"),
    }
    assert set(missing) <= expected_quiet | conditional, missing


def test_collection_is_complete_for_required_identifiers():
    definition = build_definition().to_json()
    instance = definition["adapter_instance"]
    required = [i["key"] for i in instance["identifiers"] if i["required"]]
    assert "ssp_host" in required
    # Only the host defines the adapter instance, so thresholds can change freely.
    unique = [i["key"] for i in instance["identifiers"] if i["ident_type"] == 1]
    assert unique == ["ssp_host"]


def test_credentials_mark_passwords():
    definition = build_definition().to_json()
    fields = {f["key"]: f for f in definition["credential_types"][0]["fields"]}
    assert fields["ssp_password"]["password"] is True
    assert fields["nsx_password"]["password"] is True
    assert fields["ssp_password"]["required"] is True
    assert fields["nsx_password"]["required"] is False


def test_generated_describe_is_schema_valid(tmp_path):
    describe = pytest.importorskip("vmware_aria_operations_integration_sdk.describe")
    document, _ = describe.json_to_xml(build_definition().to_json())
    parsed = etree.fromstring(etree.tostring(document))
    tree = etree.parse(str(ROOT / "conf" / "describeSchema.xsd"))
    _strip_assertions(tree)
    schema = etree.XMLSchema(tree)
    if not schema.validate(parsed):
        pytest.fail(str(schema.error_log))
    kinds = parsed.findall(".//{*}ResourceKind")
    assert len(kinds) == 8  # Seven object types and the adapter instance.


def _strip_assertions(tree):
    """The SDK schema uses XSD 1.1 assertions, which libxml2 cannot parse."""
    xs = "{http://www.w3.org/2001/XMLSchema}"
    for assertion in list(tree.getroot().iter(f"{xs}assert")):
        assertion.getparent().remove(assertion)


def test_project_layout_matches_the_sdk():
    for path in (
        "Dockerfile",
        "commands.cfg",
        "manifest.txt",
        "eula.txt",
        "adapter_requirements.txt",
        "app/adapter.py",
        "conf/describeSchema.xsd",
        "resources/resources.properties",
    ):
        assert (Path(ROOT) / path).exists(), path
