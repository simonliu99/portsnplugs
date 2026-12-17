from pathlib import Path
from typing import Any

import pytest

from scripts.check_dependency_advisories import CheckError
from scripts.dependency_licenses import Notice, is_notice, make_entry, wheel_entries

PLATFORM = "linux/amd64"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("copyright.js", False),
        ("copyright.js.map", False),
        ("license.py", False),
        ("notice.d.ts", False),
        ("CopyrightNotice.txt", True),
        ("LICENSE", True),
        ("LICENSE-MIT", True),
        ("LICENSE.md", True),
        ("COPYING", True),
        ("AUTHORS", True),
        ("License", True),
    ],
)
def test_notice_file_names(name: str, expected: bool) -> None:
    assert is_notice(name) is expected


def test_cryptography_choice_preserves_upstream() -> None:
    from scripts.dependency_licenses import POLICY, ROOT, load_json

    rule = load_json(ROOT / POLICY)["python"]["cryptography==51.0.1"]
    result = make_entry(
        "PyPI", "cryptography", "51.0.1", PLATFORM, "Apache-2.0 OR BSD-3-Clause",
        "locked cryptography wheel", [Notice("LICENSE.BSD", b"Test notice")], rule,
    )
    assert result.row.upstream == "Apache-2.0 OR BSD-3-Clause"
    assert result.row.selected == "BSD-3-Clause"


@pytest.mark.parametrize(
    ("upstream", "rule", "outcome"),
    [
        ("MIT AND BSD-2-Clause", {}, None),
        ("(MIT OR Apache-2.0) AND Unicode-3.0", {"selected": "MIT AND Unicode-3.0"}, None),
        ("MIT OR GPL-2.0-only", {"selected": "MIT"}, None),
        ("MIT OR GPL-2.0-only", {"selected": "GPL-2.0-only"}, "incompatible license GPL-2.0-only"),
        ("MIT AND GPL-2.0-only", {"selected": "MIT"}, "unresolved selection"),
        ("GPL-2.0-only", {}, "incompatible license GPL-2.0-only"),
        ("", {}, "unresolved license"),
        ("OtherTerms", {}, "unresolved license OtherTerms"),
    ],
)
def test_effective_terms(upstream: str, rule: dict[str, Any], outcome: str | None) -> None:
    def audit() -> str:
        return make_entry(
            "PyPI", "sample", "1", PLATFORM, upstream, "synthetic wheel",
            [Notice("LICENSE", b"Synthetic notice")], rule,
        ).row.selected

    if outcome is None:
        assert audit() == rule.get("selected", upstream)
    else:
        with pytest.raises(CheckError, match=r"sample==1 \[linux/amd64\]: " + outcome):
            audit()


def install(site: Path, name: str, version: str, *, extension: bool = False) -> None:
    directory = site / f"{name}-{version}.dist-info"
    directory.mkdir(parents=True)
    files = {
        f"{directory.name}/METADATA": (
            f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            "License-Expression: MIT\nLicense-File: LICENSE\n"
        ),
        f"{directory.name}/WHEEL": "Wheel-Version: 1.0\nTag: py3-none-any\n",
        f"{directory.name}/licenses/LICENSE": "Synthetic MIT notice\n",
    }
    if extension:
        files[f"{name}/_ext.so"] = "Synthetic extension payload"
    for relative, text in files.items():
        target = site / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    (directory / "RECORD").write_text("".join(f"{file},,\n" for file in files))


def test_installed_scope_and_unreviewed_native_path(tmp_path: Path) -> None:
    (tmp_path / "hub").mkdir()
    (tmp_path / "deploy").mkdir()
    (tmp_path / "hub/requirements.lock").write_text(f"pkg==1 --hash=sha256:{'1' * 64}\n")
    (tmp_path / "deploy/image-inputs.json").write_text(
        '{"wheels": {"linux/amd64": ["pkg-1-py3-none-any.whl"]}}'
    )
    site = tmp_path / "site"
    install(site, "pkg", "1")
    install(site, "pip", "1")
    policy: dict[str, Any] = {"python": {}, "native": {PLATFORM: {}}}

    assert [entry.row.name for entry in wheel_entries(tmp_path, site, PLATFORM, policy)] == ["pkg"]

    install(site, "extra", "1")
    with pytest.raises(CheckError, match=r"extra==1 \[linux/amd64\]: unlocked installed distribution"):
        wheel_entries(tmp_path, site, PLATFORM, policy)

    # A fresh site preserves the positive lock and metadata controls for the native refusal.
    native_site = tmp_path / "native-site"
    install(native_site, "pkg", "1", extension=True)
    with pytest.raises(CheckError, match=r"pkg==1 \[linux/amd64\]: no native policy for pkg/_ext\.so"):
        wheel_entries(tmp_path, native_site, PLATFORM, policy)
