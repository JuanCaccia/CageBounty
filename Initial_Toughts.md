# Proyecto: CageBounty

Objetivo: desarrollar un asistente de investigación de vulnerabilidades que combine agentes de IA con mecanismos deterministas de autorización, verificación y almacenamiento de evidencia.

No será un scanner autónomo que dispara payloads indiscriminadamente. Será un sistema controlado en el que la IA formula hipótesis y el software verifica los resultados.

1. Decisiones de arquitectura
Para la primera versión establecería estas restricciones:
- Especialización inicial: Broken Access Control e IDOR.
- Dos identidades controladas por el investigador (A y B).
- Python como lenguaje principal.
- SQLite para persistencia.
- httpx para comunicación HTTP.
- Pydantic para validación de datos.
- pytest para TDD.
- CLI como interfaz inicial.
- Modelos externos o locales intercambiables, sin acoplar la lógica al proveedor de IA.
Una decisión importante: el primer MVP debe funcionar sin IA. Después incorporaremos los agentes como una capa de razonamiento. Así podremos demostrar que la IA agrega valor y no es simplemente una dependencia innecesaria.

2. Archivos de referencia creados
Documentación del proyecto en Markdown en './cagebounty-source-of-truth'
- PROJECT_CHARTER.md
Propósito, objetivos y límites del producto.

- REQUIREMENTS.md
Requisitos funcionales, no funcionales y criterios de aceptación.

- ARCHITECTURE.md
Arquitectura, componentes e interfaces.

- SECURITY_AND_SCOPE.md
Políticas de seguridad y límites de ejecución.

- DATA_MODEL.md
Modelo de datos y almacenamiento de evidencias.

- TEST_STRATEGY.md
TDD, pruebas de integración y seguridad.

- ROADMAP.md
Fases de implementación.

- AGENTS.md
Responsabilidades y protocolos de los agentes.

- MEGA_PROMPT.md
Instrucción principal para iniciar el desarrollo.
