"""Small projects generated outside the checkout for the compiler checks."""

from pathlib import Path
from shutil import copyfile

from scripts.python.common import ROOT

NAMES = ["rax-core", "rax-analysis", "rax-application", "rax-protocol", "rax-worker", "rax-ui"]
DEPS = {
    "rax-application": ["rax-core", "rax-analysis"],
    "rax-worker": ["rax-application", "rax-protocol"],
    "rax-ui": ["rax-protocol"],
}


def cargo_project(root):
    (root / ".cargo").mkdir(exist_ok=True)
    copyfile(ROOT / ".cargo/config.toml", root / ".cargo/config.toml")


def workspace(root: Path, names=NAMES):
    cargo_project(root)
    (root / "Cargo.toml").write_text(
        '[workspace]\nresolver="3"\nmembers=["crates/*"]\n'
        '[workspace.package]\nversion="0.1.0-dev"\n'
        "[workspace.metadata.ghidrarax]\nprotocol_version=1\nschema_version=1\n"
    )
    for name in names:
        path = root / "crates" / name
        (path / "src").mkdir(parents=True)
        (path / "Cargo.toml").write_text(
            f'[package]\nname="{name}"\nversion.workspace=true\nedition="2024"\n[dependencies]\n'
            + "".join(f'{dep}={{path="../{dep}"}}\n' for dep in DEPS.get(name, []))
        )
        (path / "src/lib.rs").write_text("pub fn marker() -> bool { true }\n")


def java_layers(root: Path):
    for layer, dependencies in {
        "domain": [],
        "application": ["domain"],
        "presentation": ["application"],
        "infrastructure": ["application"],
        "bootstrap": ["infrastructure", "presentation"],
    }.items():
        path = root / "ghidrarax" / layer
        path.mkdir(parents=True)
        (path / "Item.java").write_text(
            f"package ghidrarax.{layer};\npublic final class Item {{\n"
            + "".join(f"    public ghidrarax.{dep}.Item {dep};\n" for dep in dependencies)
            + "}\n"
        )
