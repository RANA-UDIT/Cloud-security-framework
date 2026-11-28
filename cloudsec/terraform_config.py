"""Read literal Azure resource settings from Terraform files without applying them."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


@dataclass(frozen=True)
class TerraformStorageAccount:
    resource_address: str
    source_file: str
    source_line: int
    location: str | None
    account_tier: str | None
    access_tier: str | None
    replication_type: str | None
    configured_fields: frozenset[str]


@dataclass(frozen=True)
class TerraformVmObservation:
    resource_address: str
    resource_type: str
    size: str | None


@dataclass(frozen=True)
class TerraformInputs:
    files: tuple[str, ...]
    storage_accounts: tuple[TerraformStorageAccount, ...]
    vm_resources: tuple[TerraformVmObservation, ...]
    module_notes: tuple[str, ...]


_AZURE_VM_RESOURCE_TYPES = {
    "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine",
    "azurerm_virtual_machine",
}
_IGNORED_DIRECTORY_NAMES = {".git", ".terraform", ".venv", "venv", "node_modules"}


def _terraform_files(paths: Sequence[str]) -> list[Path]:
    files: set[Path] = set()
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Terraform input does not exist: {path}")
        if path.is_file():
            if path.suffix.casefold() != ".tf":
                raise ValueError(f"Terraform input must be a .tf file or directory: {path}")
            files.add(path.resolve())
            continue
        if not path.is_dir():
            raise ValueError(f"Terraform input is not a file or directory: {path}")
        for candidate in path.rglob("*"):
            if (
                candidate.is_file()
                and candidate.suffix.casefold() == ".tf"
                and not any(
                    part.casefold() in _IGNORED_DIRECTORY_NAMES
                    for part in candidate.parts
                )
            ):
                files.add(candidate.resolve())

    if not files:
        raise ValueError("No .tf files were found in the supplied Terraform inputs.")
    return sorted(files)


def _literal(value: Any) -> str | None:
    if isinstance(value, list):
        if len(value) != 1:
            return None
        return _literal(value[0])
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or "${" in value or any(
        expression in value for expression in ("var.", "local.", "module.", "data.")
    ):
        return None
    return value


def parse_terraform_inputs(paths: Sequence[str]) -> TerraformInputs:
    """Extract direct Azure storage and VM resources; expressions are not evaluated."""
    try:
        import hcl2
        from lark.exceptions import UnexpectedInput
    except ImportError as exc:
        raise RuntimeError(
            "Terraform parsing requires bc-python-hcl2. Install project requirements."
        ) from exc

    files = _terraform_files(paths)
    parsed_files: set[Path] = set()
    accounts: list[TerraformStorageAccount] = []
    vm_resources: list[TerraformVmObservation] = []
    module_notes: list[str] = []

    for path in files:
        if path in parsed_files:
            continue
        parsed_files.add(path)
        try:
            with path.open(encoding="utf-8") as source:
                document = hcl2.load(source)
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"Could not read Terraform file {path}: {exc}") from exc
        except UnexpectedInput as exc:
            raise ValueError(f"Could not parse Terraform file {path}: {exc}") from exc

        for module_group in document.get("module", []):
            if not isinstance(module_group, dict):
                continue
            for module_name, attributes in module_group.items():
                if not isinstance(attributes, dict):
                    continue
                module_source = _literal(attributes.get("source"))
                if not module_source:
                    module_notes.append(
                        f"Module {module_name} in {path} has a non-literal source and was not traversed."
                    )
                    continue
                module_path = Path(module_source)
                if not (module_path.is_absolute() or module_source.startswith(".")):
                    module_notes.append(
                        f"Remote module {module_name} in {path} was not downloaded or evaluated."
                    )
                    continue
                resolved_module_path = (path.parent / module_path).resolve()
                if not resolved_module_path.exists():
                    module_notes.append(
                        f"Local module path for {module_name} in {path} does not exist: "
                        f"{resolved_module_path}"
                    )
                    continue
                for module_file in _terraform_files([str(resolved_module_path)]):
                    if module_file not in parsed_files and module_file not in files:
                        files.append(module_file)

        for resource_group in document.get("resource", []):
            if not isinstance(resource_group, dict):
                continue
            for resource_type, named_resources in resource_group.items():
                if not isinstance(named_resources, dict):
                    continue
                for resource_name, attributes in named_resources.items():
                    if not isinstance(attributes, dict):
                        continue
                    address = f"{resource_type}.{resource_name}"
                    if resource_type == "azurerm_storage_account":
                        fields = {
                            field
                            for field in (
                                "location",
                                "account_tier",
                                "access_tier",
                                "account_replication_type",
                            )
                            if field in attributes
                        }
                        accounts.append(
                            TerraformStorageAccount(
                                resource_address=address,
                                source_file=str(path),
                                source_line=int(attributes.get("__start_line__", 1)),
                                location=_literal(attributes.get("location")),
                                account_tier=_literal(attributes.get("account_tier")),
                                access_tier=_literal(attributes.get("access_tier")),
                                replication_type=_literal(
                                    attributes.get("account_replication_type")
                                ),
                                configured_fields=frozenset(fields),
                            )
                        )
                    elif resource_type in _AZURE_VM_RESOURCE_TYPES:
                        vm_resources.append(
                            TerraformVmObservation(
                                resource_address=address,
                                resource_type=resource_type,
                                size=_literal(
                                    attributes.get("size", attributes.get("vm_size"))
                                ),
                            )
                        )

    if not accounts:
        raise ValueError(
            "No azurerm_storage_account resource was found in the selected files or "
            "their literal local modules. Remote/dynamic modules are not downloaded "
            "or evaluated; select a file that declares the storage account and provide "
            "unresolved values through the scenario JSON."
        )

    return TerraformInputs(
        files=tuple(str(path) for path in files),
        storage_accounts=tuple(accounts),
        vm_resources=tuple(vm_resources),
        module_notes=tuple(module_notes),
    )
