from pathlib import Path

# Carpetas o archivos innecesarios
IGNORED_PATTERNS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "env",
    ".idea",
    ".vscode",
    ".DS_Store",
}

HEADER_APP = """arquitectura del proyecto (MODULAR POR DOMINIOS)
Nota: los archivos api.py de cada dominio corresponden a la aplicación de un patrón de diseño llamado fachada
con el objetivo de mantener bajo acoplamiento entre los diferentes dominios

"""

HEADER_TESTS = """estructura del directorio de pruebas (TESTS)

"""


def build_tree(dir_path: Path, prefix: str = "") -> list[str]:
    lines = []
    items = [
        item for item in dir_path.iterdir()
        if item.name not in IGNORED_PATTERNS
    ]
    # Carpetas primero, luego orden alfabético
    items.sort(key=lambda p: (not p.is_dir(), p.name.lower()))

    total = len(items)
    for idx, item in enumerate(items):
        is_last = (idx == total - 1)
        connector = "└── " if is_last else "├── "
        display_name = f"{item.name}/" if item.is_dir() else item.name

        lines.append(f"{prefix}{connector}{display_name}")

        if item.is_dir():
            extension = "    " if is_last else "│   "
            lines.extend(build_tree(item, prefix + extension))

    return lines


def export_directory_tree(target_dir_name: str, output_filename: str, header: str):
    target_path = Path.cwd() / target_dir_name

    if not target_path.exists() or not target_path.is_dir():
        print(f"Aviso: La carpeta '{target_dir_name}' no existe en {Path.cwd()}")
        return

    tree_lines = [f"{target_dir_name}/"] + build_tree(target_path)

    with open(output_filename, "w", encoding="utf-8") as f:
        f.write(header)
        f.write("\n".join(tree_lines) + "\n")

    print(f"Archivo generado: {output_filename}")


def main():
    export_directory_tree("app", "estructura_app.txt", HEADER_APP)
    export_directory_tree("tests", "estructura_tests.txt", HEADER_TESTS)


if __name__ == "__main__":
    main()