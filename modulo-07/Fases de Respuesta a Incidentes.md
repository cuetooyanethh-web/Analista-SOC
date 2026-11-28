# Informe de Respuesta a Incidentes · Fase Inicial (Ciclo IR)
**Caso de Estudio:** Caso Integrador - Ferretería El Martillo
**Analista de Seguridad:** Leslie Yaneth Cueto Yauri
**Fecha de Emisión:** 28/11/2026
**Estatus del Entregable:** Primer Insumo de Control del IR Report (C25)

---

## Parte 1: Las 6 Fases Aplicadas al Incidente

Se estructuró el despliegue analítico del ciclo de vida de Respuesta a Incidentes bajo los lineamientos del estándar NIST SP 800-61 Rev. 2, adaptando cada hito operativo a las evidencias físicas recolectadas en el mánager centralizado:

### 1.1 Matriz de Operaciones del Ciclo IR

| Fase | Objetivo de la fase | Acción concreta en este incidente | ¿Quién la ejecuta? |
| :--- | :--- | :--- | :--- |
| **1. Preparación** | Estar listos antes del incidente | Desarrollar playbooks específicos para mitigar ataques de fuerza bruta RDP, robustecer las directivas locales de auditoría de Windows y configurar las alarmas críticas avanzadas (como la regla 100107) en Wazuh. | Equipo de Ingeniería de Detección |
| **2. Detección y Análisis** | Identificar y dimensionar el incidente | Interrogar la interfaz Discover de srv-cuetona para aislar los Event IDs 4624 y 4688, verificando el inicio de sesión de red (Logon Type 3) de la cuenta backdoor soporte-ti-aprobado y convalidando el alcance local. | **Analista SOC L1 (Leslie Cueto)** |
| **3. Contención** | Limitar el daño y confinar la amenaza | **Corto Plazo:** Aplicar aislamiento lógico de red inmediato sobre el host win10 (IP: 192.168.0.5) mediante directivas del switch para cortar la persistencia interactiva y bloquear desplazamientos laterales. | Analista de Respuesta a Incidentes L2 |
| **4. Erradicación** | Eliminar de raíz la causa del incidente | Purgar y remover de manera permanente las identidades maliciosas soporte-ti-aprobado y soc-prueba del gestor SAM local y desmantelar las tareas programadas falsas de Edge en taskeng.exe. | Especialista de Remediación L3 / SysAdmin |
| **5. Recuperación** | Restaurar la operación de forma segura | Forzar una rotación mandatoria del secreto criptográfico de la credencial admin.ferre, reconectar el endpoint win10 al segmento de producción y habilitar auditorías granulares por 48 horas. | Administrador de Sistemas (SysAdmin) |
| **6. Lecciones Aprendidas** | Mejorar los controles para el futuro | Realizar la sesión de autopsia post-incidente, documentar el cierre formal en la plataforma Jira, optimizar las firmas de líneas de comando del SIEM e implementar MFA de forma obligatoria. | Coordinador del CSIRT / Analista L1 |

---

## Parte 2: Dónde Trabaja el Analista L1

Se delimitó el marco de actuación y responsabilidad operativa de la primera línea de defensa frente a los procesos de escalamiento del SOC:

### 2.1 Ubicación del Ticket C24 en el Ciclo IR
* **Fase de Encastre Operacional:** El desarrollo del portafolio técnico del Módulo 6 (triage analítico, enriquecimiento de IOCs y mapeo del framework en el Navigator) corresponde estrictamente a la **Fase 2: Detección y Análisis**.
* **Justificación de Enfoque:** El analista L1 concentra la totalidad de sus esfuerzos en este hito debido a que su misión central es el monitoreo continuo, el filtrado granular de eventos y el aislamiento expedito de falsos positivos en el SIEM. La ejecución directa de medidas en las fases de Contención o Erradicación exige permisos administrativos a nivel de kernel y modificaciones arquitectónicas sobre la infraestructura de red, capacidades lógicas restringidas para este nivel de triaje.

### 2.2 El Handoff y los Límites de Autoridad Jerárquica
Una vez que el analista L1 consolida la detección y orquesta el escalamiento del ticket, los equipos de analistas avanzados L2, L3 y la gerencia de ciberseguridad asumen el liderazgo estratégico sobre las fases de **Contención, Erradicación y Recuperación**. 

El analista L1 se encuentra estrictamente impedido de ejecutar de forma unilateral acciones de contención severas —como el aislamiento o apagado de un servidor de producción—. Desconectar un activo crítico de la infraestructura interrumpe de forma fulminante la continuidad del negocio y el flujo comercial de la Ferretería El Martillo, provocando un impacto financiero adverso. Por consiguiente, bajo las directivas del flujograma de control, este tipo de mitigación operativa demanda un análisis previo de riesgo-beneficio empresarial y requiere de una autorización formal firmada exclusivamente por la gerencia de TI o el líder del CSIRT.

---

## Parte 3: Contención a Corto y Largo Plazo

Se definieron las estrategias operativas de mitigación en sus dos dimensiones temporales, evaluando el impacto y los riesgos logísticos de la organización:

### 3.1 Las Dos Velocidades de la Contención

Se tabularon las acciones tácticas duales aplicadas para el confinamiento del compromiso en la estación de trabajo win10:

| Dimensión Temporal | Acción Concreta en el Incidente | Impacto Operativo / Restricciones |
| :--- | :--- | :--- |
| **Corto Plazo (Inmediato)** | Ejecutar el aislamiento de red lógico inmediato del endpoint win10 (IP: 192.168.0.5) a nivel de switch, y deshabilitar de forma temporal la cuenta comprometida admin.ferre. | **Riesgo Operativo:** Se detiene por completo la operatividad del terminal y las funciones del usuario legítimo (jeler), asumiendo este impacto controlado para frenar la persistencia activa del atacante y bloquear vectores latentes de movimiento lateral. |
| **Largo Plazo (Sostenible)** | Implementar de forma obligatoria la Autenticación de Múltiples Factores (MFA) para todas las conexiones perimetrales RDP y reestructurar las reglas de segmentación en los Firewalls internos. | **Por qué no se hace de inmediato:** Demanda una fase de planificación de arquitectura, adquisición de licencias, pruebas previas de compatibilidad técnica y ventanas de mantenimiento programadas para no interrumpir de golpe los servicios comerciales de la empresa. |

### 3.2 Justificación del Orden Secuencial de Respuesta

La contención de corto plazo se aplica en primer lugar debido a que actúa como un mecanismo de emergencia o "torniquete" diseñado para congelar la actividad hostil de manera inmediata y evitar la fuga de datos o el compromiso de nuevos activos. 

Si se invirtiera la secuencia, el operador de la amenaza mantendría su acceso Hands-on-Keyboard activo con privilegios elevados de SYSTEM (`S-1-5-18`) durante días o semanas. Esto le permitiría continuar enumerando la red local, alterando bitácoras forenses para borrar sus huellas, escalando hacia el Controlador de Dominio o desplegando cargas útiles destructivas (como el ransomware) mientras el equipo de TI implementa de forma lenta y progresiva las soluciones estructurales de largo plazo.

#### 🏁 ✅ Entregable del Laboratorio de la Clase 25 Concluido al 100%


