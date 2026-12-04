import ast
import re
from pathlib import Path

def limpiar_tipo(tipo_str):
    """Limpia tipos complejos de SQLAlchemy/Pydantic dejando solo el tipo básico."""
    if not tipo_str:
        return "Any"
    
    # Extrae el tipo dentro de Mapped[...] si existe
    match_mapped = re.search(r'Mapped\[(.*?)\]', tipo_str)
    if match_mapped:
        tipo_str = match_mapped.group(1)
        
    # Limpia Optional[T] o Union[T, None]
    tipo_str = re.sub(r'Optional\[(.*?)\]', r'\1', tipo_str)
    
    # Si viene con parámetros complejos, tomar la primera palabra limpia
    tipo_str = tipo_str.split('[')[0].split('(')[0].strip()
    return tipo_str if tipo_str else "Any"

def extraer_propiedades_limpias(nodo_clase):
    """Extrae únicamente (nombre, tipo) omitiendo valores por defecto o metadatos de ORM."""
    propiedades = []
    
    for elemento in nodo_clase.body:
        # Atributos anotados (ej: id: int = mapped_column(...))
        if isinstance(elemento, ast.AnnAssign) and isinstance(elemento.target, ast.Name):
            nombre = elemento.target.id
            tipo_raw = ast.unparse(elemento.annotation) if hasattr(ast, 'unparse') else "Any"
            tipo_limpio = limpiar_tipo(tipo_raw)
            propiedades.append((nombre, tipo_limpio))

        # Atributos asignados (ej: id = Column(Integer))
        elif isinstance(elemento, ast.Assign):
            for target in elemento.targets:
                if isinstance(target, ast.Name):
                    nombre = target.id
                    val_str = ast.unparse(elemento.value) if hasattr(ast, 'unparse') else ""
                    # Si es una columna de SQLAlchemy, intentar deducir el tipo del argumento
                    tipo_limpio = "Any"
                    match_col = re.search(r'Column\(([^,\)]+)', val_str)
                    if match_col:
                        tipo_limpio = match_col.group(1).replace('()', '').strip()
                    propiedades.append((nombre, tipo_limpio))

    return propiedades

def dibujar_cuadro_clase(nombre_clase, propiedades):
    """Genera un cuadro en formato ASCII para la clase."""
    titulo = f" CLASS: {nombre_clase} "
    
    # Calcular el ancho necesario para el cuadro
    lineas_props = [f"  {nombre}: {tipo}" for nombre, tipo in propiedades]
    ancho_max = max([len(titulo)] + [len(l) for l in lineas_props] + [25]) + 4
    
    # Construcción del cuadro
    borde_top = "┌" + "─" * (ancho_max - 2) + "┐"
    borde_mid = "├" + "─" * (ancho_max - 2) + "┤"
    borde_bot = "└" + "─" * (ancho_max - 2) + "┘"
    
    linea_titulo = f"│{titulo.center(ancho_max - 2)}│"
    
    cuadro = [borde_top, linea_titulo, borde_mid]
    
    if lineas_props:
        for prop in lineas_props:
            cuadro.append(f"│{prop.ljust(ancho_max - 2)}│")
    else:
        cuadro.append(f"│  (sin propiedades)".ljust(ancho_max - 1) + "│")
        
    cuadro.append(borde_bot)
    return "\n".join(cuadro)

def procesar_modelos(directorio_base="app", archivo_salida="modelos.txt"):
    ruta_app = Path(directorio_base)
    salida_path = Path(archivo_salida)

    if not ruta_app.exists():
        print(f"[X] Error: No se encontró la carpeta '{directorio_base}'.")
        return

    archivos_modelos = sorted(list(ruta_app.rglob("models.py")))

    if not archivos_modelos:
        print("[!] No se encontraron archivos 'models.py'.")
        return

    with open(salida_path, "w", encoding="utf-8") as out_file:
        out_file.write("===============================================================\n")
        out_file.write("             DIAGRAMA DE MODELOS DEL PROYECTO                  \n")
        out_file.write("===============================================================\n\n")

        for ruta_archivo in archivos_modelos:
            partes = ruta_archivo.parts
            dominio = partes[1] if len(partes) > 2 else "Raíz"

            try:
                contenido = ruta_archivo.read_text(encoding="utf-8")
                tree = ast.parse(contenido)
            except Exception:
                continue

            clases = [n for n in tree.body if isinstance(n, ast.ClassDef)]
            if not clases:
                continue

            out_file.write(f"▼ DOMINIO: {dominio.upper()}\n")
            out_file.write("=" * (len(dominio) + 13) + "\n\n")

            for clase in clases:
                props = extraer_propiedades_limpias(clase)
                cuadro = dibujar_cuadro_clase(clase.name, props)
                out_file.write(cuadro + "\n\n")

            out_file.write("\n")

    print(f"[✓] Cuadros generados con éxito en: {salida_path.resolve()}")

if __name__ == "__main__":
    procesar_modelos()