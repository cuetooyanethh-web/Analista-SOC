
# IR Report Preliminar — Incidente de Ransomware
## Ferretería El Martillo — 03/12/2026

**Autor:** Cueto Yauri, Leslie Yaneth  
**Curso:** SOC Analyst Bootcamp - Ciberseguridad L1  
**Borrador del Entregable 4 del portafolio**  

---

## 1. Resumen Ejecutivo
Se identificaron una serie de actividades anómalas en la infraestructura que son altamente consistentes con una intrusión dirigida mutando hacia una fase preparatoria de secuestro de datos (Ransomware). El vector inicial se asocia al compromiso de la credencial administrativa local `admin.ferre` mediante ráfagas de adivinación de contraseñas por red, seguido por la inyección de cuentas ocultas falsas y el abuso del programador de tareas para ejecutar subprocesos evadiendo los controles corporativos. La telemetría analizada sugiere un riesgo crítico sobre la privacidad del endpoint principal de la oficina (`win10`), aunque los sistemas de facturación e inventario permanecieron íntegros al no registrarse rutinas de encriptación masiva. Actualmente, el activo ha sido aislado de forma lógica de la red de la ferretería y se está ejecutando la purga permanente de los mecanismos de persistencia maliciosos.

---

## 2. Cronología del Incidente
Línea de tiempo ejecutiva que documenta la secuencia cronológica de la intrusión y los hitos del equipo de respuesta:

| Hora | Evento | Fase de IR |
| :--- | :--- | :--- |
| **13/11/2026 10:37:43** | Intercepción de múltiples autenticaciones fallidas de red perimetrales. | Detección y Análisis |
| **13/11/2026 10:45:12** | Identificación de creación de cuenta anómala en la base SAM local; escalamiento a L2. | Detección y Análisis |
| **13/11/2026 11:02:00** | Desconexión y aislamiento lógico del endpoint afectado del segmento de producción. | Contención |
| **13/11/2026 11:35:15** | Purgado de cuentas falsas y eliminación de tareas automáticas camufladas. | Erradicación |
| **13/11/2026 14:16:32** | Rotación criptográfica de contraseñas y validación de línea base segura. | Recuperación |

---

## 3. Respuesta por Fase (Modelo NIST SP 800-61)
Detalle operativo de las contramedidas aplicadas y asignación de responsabilidades dentro del SOC:

| Fase | Acción concreta aplicada al ransomware | Responsable (L1/L2/L3/gerencia) |
| :--- | :--- | :--- |
| **Preparación** | Implementación previa de reglas de correlación avanzadas en Wazuh (Regla 100107) y endurecimiento preventivo de políticas de auditoría en Windows. | Equipo de Ingeniería del SOC |
| **Detección y Análisis** | Interrogación forense de la interfaz Discover aislando los Event IDs 4624 y 4688, acotando el radio de impacto geográfico al host win10 . | **Analista SOC L1 (Leslie Cueto)** |
| **Contención** | **Corto Plazo:** Desconexión de red inmediata del host `192.168.0.5`. **Largo Plazo:** Reestructuración de zonas de Firewall y despliegue mandatorio de MFA . | Analista L2 / Administrador de Red |
| **Erradicación** | Purgado de las identidades soporte-ti-aprobado y soc-prueba; remoción de tareas en taskeng.exe que invocaban MicrosoftEdgeUpdate.exe . | Especialista L3 / SysAdmin |
| **Recuperación** | Rotación forzada de claves admin, auditoría manual de procesos e inspección del sistema con Wazuh por 48 horas antes de reconectar. | Administrador de Sistemas |
| **Lecciones Aprendidas** | Sesión de autopsia post-incidente con el equipo, generación del ticket de lecciones aprendidas en Jira y diseño de capacitaciones contra fuerza bruta. | Líder del CSIRT |

---

## 4. Plan de Continuidad (BCP/DRP)
Definición de las métricas de tolerancia de la Ferretería El Martillo ante una indisponibilidad crítica:

| Parámetro | Valor | Justificación |
| :--- | :--- | :--- |
| **RTO** (Recovery Time Objective) | **4 Horas** | Tiempo máximo tolerable para restaurar los puntos de venta de la ferretería antes de incurrir en pérdidas financieras críticas. |
| **RPO** (Recovery Point Objective) | **24 Horas** | Tolerancia máxima de pérdida de datos; los respaldos diarios resguardan las transacciones del día anterior de forma segura. |

**Plan mientras los sistemas están caídos (Operación mínima):** Despliegue de operaciones en modalidad degradada o manual, utilizando registros en físico de facturación con boletas de contingencia impresas autorizadas y consolidación diferida de inventarios al restablecer el software central.

---

## 5. Mapeo a Marcos de Governance

### NIST CSF (Cybersecurity Framework)

| Función | ¿Qué falló o funcionó? |
| :--- | :--- |
| **Identificar** | **Funcionó:** El mapa de activos de la ferretería permitió identificar al dueño del activo win10 (jeler) rápidamente . |
| **Proteger** | **Falló:** La cuenta admin.ferre no poseía políticas de bloqueo de cuenta ante fuerza bruta ni autenticación de doble factor . |
| **Detectar** | **Funcionó:** El mánager centralizado de Wazuh capturó e indexó de forma atómica la alerta crítica de persistencia de nivel 14. |
| **Responder** | **Funcionó:** Los playbooks del SOC facilitaron la escalación y contención del host antes de que se iniciara el cifrado destructivo . |
| **Recuperar** | **Funcionó:** La existencia de copias de seguridad de volumen intactas garantizaba la restauración sin pérdidas. |

### Controles ISO 27001 relevantes
*   **Control A.9.4.2 (Uso de programas utilitarios seguros):** Falló al permitir que el atacante ejecutara binarios net.exe y PowerShell con modificadores de evasión avanzados Living off the Land.
*   **Control A.12.4.1 (Registro de eventos):** Funcionó correctamente ya que la auditoría local de Windows registró de forma íntegra los Event IDs 4624 y 4688 enviados al SIEM.
*   **Control A.14.1.1 (Análisis de requisitos de seguridad):** Se requiere justificar su actualización mandatoria para forzar el uso de Autenticación Multifactor (MFA) en accesos perimetrales.

---

## 6. Impacto al Negocio
El análisis financiero y operativo determina que el impacto monetario directo derivado del incidente fue de **cero dólares ($0)** y el tiempo de inactividad de los servicios comerciales fue de **cero minutos (0 min)** [1.2]. Esto se debe a que las fases de respuesta se ejecutaron de manera temprana antes de que la intrusión progresara al cifrado de datos o la exfiltración de activos tangibles. El impacto reputacional quedó categorizado como bajo/interno, restringiéndose el riesgo de seguridad a un compromiso de confidencialidad controlado en el sistema operativo del activo win10 sin afectación a servidores de bases de datos de producción.

---

## 7. Lecciones Aprendidas y Recomendaciones
Para neutralizar la recurrencia de vectores similares y dar cumplimiento a los controles ISO enumerados en la sección 5, se dictaminan las siguientes directivas de cumplimiento obligatorio:
*   Desplegar una Directiva de Grupo (GPO) para activar la política de bloqueo de cuenta (Account Lockout Policy) tras un máximo de 3 intentos fallidos de autenticación perimetral.
*   Implementar una solución de Autenticación de Múltiples Factores (MFA) obligatoria en todas las conexiones remotas que vinculen puertos SMB o Escritorio Remoto (RDP).
*   Ajustar los umbrales de severidad analítica en el SIEM para disparar alarmas inmediatas de nivel alto ante ejecuciones del binario vssadmin.exe o eliminaciones de shadow copies.

---

### Anexo — Comunicación de crisis (Desafío Avanzado C28)
> **Comunicado Institucional:** Les informamos que nuestro equipo de ciberseguridad detectó y bloqueó a tiempo un intento de acceso no autorizado en una de las computadoras de nuestra oficina. Queremos darles total tranquilidad de que nuestros sistemas de ventas, cobros y la información de todos nuestros clientes se encuentran completamente seguros, íntegros y operando con total normalidad. Como medida de seguridad inmediata, hemos reforzado las contraseñas de toda la empresa e implementado nuevos candados digitales de doble verificación. No es necesario que realicen ninguna acción; el servicio continúa a su entera disposición sin interrupciones.
