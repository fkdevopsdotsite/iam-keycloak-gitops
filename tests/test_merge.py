from pathlib import Path

import pytest
import yaml

import merge_vault_policies as m


def frag(tmp_path: Path, name: str, doc: dict) -> Path:
    p = tmp_path / f"{name}.yaml"
    p.write_text(yaml.safe_dump(doc))
    return p


def test_roles_grouped_per_mount_and_rendered_as_json_patch(tmp_path):
    frag(tmp_path, "a", {"policies": [{"name": "app-a-dev", "rules": "path \"x\" {}"}],
                         "auth": [{"type": "kubernetes", "path": "kubernetes-dev",
                                   "roles": [{"name": "app-a", "policies": ["app-a-dev"]}]}]})
    frag(tmp_path, "b", {"policies": [{"name": "app-b-dev", "rules": "path \"y\" {}"}],
                         "auth": [{"type": "kubernetes", "path": "kubernetes-dev",
                                   "roles": [{"name": "app-b", "policies": ["app-b-dev"]}]}]})
    cfg = m.merge(m.load_fragments([tmp_path]))
    assert [a["path"] for a in cfg["auth"]] == ["kubernetes-dev"]
    assert [r["name"] for r in cfg["auth"][0]["roles"]] == ["app-a", "app-b"]

    ops = yaml.safe_load(m.render_patch(cfg).split("\n", 1)[1])
    assert all(o["op"] == "add" and o["path"].endswith("/-") for o in ops)
    assert {o["path"] for o in ops} == {"/spec/externalConfig/policies/-", "/spec/externalConfig/auth/-"}


def test_platform_owned_mount_rejected(tmp_path):
    frag(tmp_path, "bad", {"auth": [{"type": "kubernetes", "path": "kubernetes",
                                     "roles": [{"name": "x", "policies": []}]}]})
    with pytest.raises(ValueError, match="owned by hub-platform-gitops"):
        m.merge(m.load_fragments([tmp_path]))


@pytest.mark.parametrize("second, msg", [
    ({"policies": [{"name": "dup", "rules": "b"}]}, "duplicate policy 'dup'"),
    ({"auth": [{"type": "kubernetes", "path": "kubernetes-dev",
                "roles": [{"name": "r", "policies": ["missing"]}]}]}, "unknown policy 'missing'"),
])
def test_conflicts_detected(tmp_path, second, msg):
    frag(tmp_path, "a", {"policies": [{"name": "dup", "rules": "a"}]})
    frag(tmp_path, "b", second)
    with pytest.raises(ValueError, match=msg):
        m.merge(m.load_fragments([tmp_path]))


def test_repo_fragments_merge_and_component_is_current():
    rendered = m.render_patch(m.merge(m.load_fragments(m.FRAGMENT_DIRS)))
    assert rendered == m.OUTPUT.read_text()
