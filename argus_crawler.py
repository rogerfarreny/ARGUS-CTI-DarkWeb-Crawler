import requests
import json
import re
import time
import logging
import itertools
import os
from pathlib import Path
from groq import Groq

# ─── CONFIGURACIÓN DE INFRAESTRUCTURA ────────────────────────────────────────
PROXY_SOCKS = "socks5h://127.0.0.1:9052"
PROXIES = {"http": PROXY_SOCKS, "https": PROXY_SOCKS}
OUTPUT_FILE = Path("argus_alertas_ia.json")
CONFIG_FILE = Path("config_cliente.json")

# Configuración de Logs
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("ARGUS-CORE")

# ─── CARGA DE CLIENTE Y CLAVES (ROUND-ROBIN) ─────────────────────────────────
# Sustituye esto por tus 4 claves reales o cárgalas desde variables de entorno (.env)
KEYS_GROQ = [
    os.getenv("GROQ_KEY_1", "API_KEY"),
    os.getenv("GROQ_KEY_2", "API_KEY"),
    os.getenv("GROQ_KEY_3", "API_KEY"),
    os.getenv("GROQ_KEY_4", "API_KEY")
]
# Esto crea un iterador infinito: 1, 2, 3, 4, 1, 2, 3, 4...
key_pool = itertools.cycle([k for k in KEYS_GROQ if k != "API_KEY"])

def cargar_configuracion():
    if not CONFIG_FILE.exists():
        log.error(f"Falta el archivo {CONFIG_FILE}.")
        return None
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

# ─── NIVEL 2: EL CEREBRO IA (GROQ + LLAMA 3) ─────────────────────────────────
def analizar_con_ia(contexto_extraido: str, fuente: str, cliente_nombre: str) -> dict:
    """Envía el fragmento de texto a Groq usando una API Key rotativa."""
    try:
        current_key = next(key_pool)
        client = Groq(api_key=current_key)

        categorias = [
            "CREDENTIAL_LEAK",
            "SOURCE_CODE_EXPOSURE",
            "THREAT_INTELLIGENCE_MENTION",
            "BRAND_IMPERSONATION",
            "GENERAL_MENTION"
        ]

        prompt = (
            f"Eres el analista de seguridad de '{cliente_nombre}'. Analizando datos de la Dark Web ({fuente}).\n"
            "Clasifica la entrada siguiendo esta JERARQUÍA ESTRICTA:\n"
            "1. CREDENTIAL_LEAK: SOLO si ves un par Usuario:Password o una contraseña clara. Si solo hay un email, NO uses este tipo. [!!!] REGLA CRÍTICA: Solo quiero que me des el usuario, la contraseña censúrala o no me la des.\n"
            "2. SOURCE_CODE_EXPOSURE: Si ves código que parece pertenecer a la infraestructura interna de la empresa, IPs o bases de datos.\n"
            "3. THREAT_INTELLIGENCE_MENTION: Úsalo cuando el nombre de la empresa aparezca en repositorios de herramientas de hacking (como FISSURE), listas de objetivos, foros rusos o archivos de terceros.\n"
            "4. BRAND_IMPERSONATION: Si detectas dominios falsos o plantillas de phishing.\n"
            "5. GENERAL_MENTION: Si solo es una mención casual sin amenaza.\n\n"
            "Además, debes calcular un 'score' de riesgo numérico del 1 al 100 basado en la severidad:\n"
            "- 85-100 (CRÍTICO): Fugas de credenciales activas, contraseñas expuestas o código fuente con llaves privadas/tokens de producción.\n"
            "- 60-84 (ALTO): Menciones en herramientas de hacking, listas de objetivos activos o exposición de código interno sin credenciales.\n"
            "- 35-59 (MEDIO): Suplantación de marca, phishing potencial o hilos sospechosos discutiendo la infraestructura.\n"
            "- 1-34 (BAJO): Menciones generales, discusiones informativas o falsos positivos leves.\n\n"
            "Responde SOLO en formato JSON válido con comillas dobles:\n"
            "{\n"
            '  "alerta": true o false,\n'
            f'  "tipo": "Elegir de: {categorias}",\n'
            '  "score": int,\n'
            '  "claves_filtradas": ["solo datos reales encontrados, censurando contraseñas"]\n'
            "}"
        )

        chat_completion = client.chat.completions.create(
            messages=[
                {"role": "system", "content": prompt},
                {"role": "user", "content": f"FRAGMENTO A ANALIZAR:\n{contexto_extraido}"}
            ],
            model="llama-3.3-70b-versatile",
            response_format={"type": "json_object"},
            temperature=0,
        )

        return json.loads(chat_completion.choices[0].message.content)

    except Exception as e:
        log.error(f"Fallo en el motor de IA de Groq: {e}")
        return {"tipo": "ERROR_IA", "evidencia_encontrada": str(e), "gravedad": "DESCONOCIDA"}

# ─── NIVEL 1: EL CRAWLER Y MOTOR DE BÚSQUEDA ───────────────────────────
def buscar_y_extraer_contexto(texto_completo: str, temas: list, dominio: str) -> list:
    """Busca menciones en todo el texto, extrayendo bloques sin repetirse."""
    fragmentos_sospechosos = []
    texto_lower = texto_completo.lower()

    busquedas = [tema.lower() for tema in temas]
    busquedas.append(f"@{dominio.lower()}")
    busquedas = list(set(busquedas))

    # Memoria para no extraer el mismo párrafo 2 veces
    zonas_extraidas = []

    for termino in busquedas:
        for match in re.finditer(re.escape(termino), texto_lower):
            inicio_match = match.start()

            # 1. Comprobamos si esta parte del texto ya la hemos extraído antes
            solapa = any(inicio <= inicio_match <= fin for inicio, fin in zonas_extraidas)
            if solapa:
                continue # Si ya la tenemos, pasamos a la siguiente coincidencia

            # 2. Recortamos la ventana de contexto (400 caracteres por lado)
            inicio_ventana = max(0, inicio_match - 400)
            fin_ventana = min(len(texto_completo), inicio_match + 400)

            # 3. Guardamos las coordenadas para no repetir
            zonas_extraidas.append((inicio_ventana, fin_ventana))

            fragmento = texto_completo[inicio_ventana:fin_ventana]
            fragmento_limpio = " ".join(fragmento.split())
            fragmentos_sospechosos.append((termino, fragmento_limpio))

    return fragmentos_sospechosos

def rastrear_sitio(url: str) -> str:
    """Descarga el contenido de la Dark Web a través de Tor."""
    try:
        log.info(f"Rastreando (TOR): {url}")
        # Aumentamos timeout por si la red Onion va lenta
        resp = requests.get(url, proxies=PROXIES, timeout=45)
        if resp.status_code == 200:
            return resp.text
    except Exception as e:
        log.warning(f"Error al acceder a {url}: {e}")
    return ""

def procesar_alerta(alerta_ia: dict, url: str, termino: str, cliente_nombre: str):
    """Envía la respuesta de la IA directamente a la Base de Datos vía API PHP."""

    # 1. Filtramos las menciones inofensivas
    if alerta_ia.get("tipo") == "GENERAL_MENTION":
        log.info(f"La IA descartó el fragmento ('{termino}'): Solo es una mención general.")
        return

    log.warning(f"¡ALERTA CONFIRMADA POR IA! Amenaza: {alerta_ia.get('tipo')} | Riesgo: {alerta_ia.get('gravedad')}")

    # 2. Preparamos el Payload exacto que espera el PHP
    payload = {
        "cliente": cliente_nombre,
        "fuente": "Dark Web (Tor)",
        "amenaza": alerta_ia.get("tipo"),
        "url": url,
        "detalles": str(alerta_ia.get("claves_filtradas")),
        "score": alerta_ia.get("score")
    }

    # 3. LA CONEXIÓN A LA API
    API_URL = "http://127.0.0.1/api/Api_Argus.php?action=registrarHallazgoScraper"

    try:
        # El parámetro json=payload es el que convierte el diccionario en JSON y lo manda por POST
        response = requests.post(API_URL, json=payload, timeout=10)

        if response.status_code == 200:
            log.info(f"[V] Hallazgo enviado a la BD correctamente para {cliente_nombre}")
        else:
            log.error(f"[X] El servidor web rechazó el paquete. Código HTTP: {response.status_code}")
    except Exception as e:
        log.error(f"[X] Fallo de conexión con la API PHP: {e}")

# ─── ORQUESTADOR PRINCIPAL ───────────────────────────────────────────────────
def main():
    global CONFIG_FILE
    CONFIG_FILE = Path("config_cliente.json")

    clientes = cargar_configuracion()
    if not clientes:
        return

    log.info(f"Iniciando ARGUS CTI. Clientes cargados: {len(clientes)}")

    objetivos = [
        "http://DIRECCION_ONION.onion/leak_osvaldo.txt",
        "http://DIRECCION_ONION.onion/leak_petrogas.txt",
        "http://DIRECCION_ONION.onion/leak_cyberguard.txt"
    ]

    for url in objetivos:
        # 1. Descargamos la web
        texto_web = rastrear_sitio(url)

        if texto_web:
            # 2. Iteramos por cada cliente configurado
            for config in clientes:
                cliente = config.get("nombre")
                dominios = config.get("dominios", [])
                temas = config.get("temas_vigilancia", [])
                dominio_principal = dominios[0] if dominios else ""

                log.info(f"--- Analizando objetivos para: {cliente} ---")

                # 3. Extraemos TODOS los fragmentos
                fragmentos = buscar_y_extraer_contexto(texto_web, temas, dominio_principal)

                if fragmentos:
                    log.info(f"Se encontraron {len(fragmentos)} indicios para {cliente}. Enviando TODOS a la IA...")

                    # 4. Procesamos el 100% de lo encontrado sin saltarnos nada
                    for termino, contexto in fragmentos:
                        respuesta_ia = analizar_con_ia(contexto, url, cliente)
                        procesar_alerta(respuesta_ia, url, termino, cliente)
                        time.sleep(2) # Pausa para no saturar la API
                else:
                    log.info(f"[Limpio] No hay menciones a {cliente} en esta URL.")

        time.sleep(3)

if __name__ == "__main__":
    main()