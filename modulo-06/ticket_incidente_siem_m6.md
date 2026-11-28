# Ticket de Incidente SIEM · SOC Reporte Técnico
**Módulo 6 · Entregable 3: Consolidado General del SOC**

---

### 1 · Información general
* **ID Ticket:** INC-M6-001 (Jira: FERRE-MARTILLO-SOC-04)
* **Fecha/Hora de detección:** Nov 13, 2026 @ 10:37:43.438 UTC
* **Analista L1:** Leslie Yaneth Cueto Yauri
* **Sistema(s) afectado(s):** win10 (Agente ID: 002)
* **Severidad final:** CRÍTICA (Reevaluada tras el proceso de hunting debido a la validación de persistencia a nivel SYSTEM y el uso activo de las cuentas inyectadas)
* **Estado:** Escalado a L2

---

### 2 · Resumen ejecutivo
La telemetría analizada es altamente consistente con un compromiso de ciberseguridad multi-etapa de criticidad alta sobre la estación de trabajo win10 (IP: 192.168.0.5). Los indicadores recopilados sugieren un flujo de intrusión dirigido (Hands-on-Keyboard) que inició con ráfagas de adivinación de contraseñas por red contra la cuenta admin.ferre. Tras lograr el acceso perimetral, se evidencian fases consecutivas de descubrimiento de identidades locales, inyección de cuentas backdoor maliciosas (soporte-ti-aprobado) y la configuración de rutinas automatizadas persistentes que operan bajo los máximos privilegios del sistema operativo (SYSTEM). Aunque el análisis masivo descarta movimientos laterales hacia otros hosts, el uso activo del backdoor eleva la severidad a nivel crítico en la terminal afectada.

---

### 3 · Triage y clasificación (C21)
El triage inicial de la cola de eventos en srv-cuetona determinó la presencia de alertas críticas catalogadas como Verdaderos Positivos (True Positives). Se validó un ataque masivo de fuerza bruta RDP exitoso contra el perfil de administración admin.ferre. Adicionalmente, se confirmó el establecimiento de persistencia no autorizada mediante el disparo de la alerta de nivel de severidad 14 bajo la Regla Personalizada 100107, evidenciando la inyección de la cuenta soporte-ti-aprobado en el gestor de cuentas local para la retención remota de acceso.

---

### 4 · Evidencia (Event IDs)
El proceso de triage e interrogación forense en el mánager central srv-cuetona aisló los siguientes registros atómicos de Windows:
* **Event ID 4625 / 4624:** Registran las ráfagas consecutivas de adivinación de contraseñas y el subsecuente acceso por Escritorio Remoto (RDP Logon Type 10) a la cuenta admin.ferre.
* **Event ID 4720 / 4732:** Documentan la creación física de las identidades de respaldo soporte-ti-aprobado y soc-prueba en la base SAM, junto a su adición al grupo crítico de Administradores locales.
* **Event ID 4624 (Logon Type 3):** Certifica la autenticación por red remota exitosa utilizando las credenciales inyectadas, indexada por la Regla 100107.
* **Event ID 4688:** Captura el uso anómalo del binario administrativo net.exe (Línea de comandos: net user) bajo la Regla 100103 y la invocación periódica automatizada de MicrosoftEdgeUpdate.exe operada por taskeng.exe a nivel kernel (SYSTEM).

---

### 5 · IOCs enriquecidos (C22 + C24)
Se consolidó la tabla maestra unificada de Indicadores de Compromiso, integrando las trazas del triage perimetral con los artefactos recolectados en la fase de caza, corrigiendo el direccionamiento IP de origen según las alertas reales del agente:

| IOC | Tipo | Fuentes | Veredicto | Confianza |
| :--- | :--- | :--- | :--- | :--- |
| **127.0.0.1** | Dirección IPv4 | Alertas SIEM (Logon Tipo 3) / Conexiones locales tunelizadas | Malicioso (Origen de la simulación del ataque) | Alta |
| **admin.ferre** | Cuenta de Usuario | Log de Eventos de Seguridad de Windows (Event ID 4625 / 4624) | Comprometida | Alta |
| **soporte-ti-aprobado** | Cuenta de Usuario | Log de Auditoría de Cuentas y Procesos (Event ID 4720 / 4624 Tipo 3) | Malicioso (Backdoor Inyectado) | Alta |
| **soc-prueba** | Cuenta de Usuario | Log de Auditoría de Gestión de Cuentas (Event ID 4720) / Trazas de laboratorio | Malicioso (Backdoor de Respaldo) | Alta |
| **C:\Windows\System32\net.exe** | Archivo Ejecutable | Alerta SIEM Regla Personalizada 100103 (Event ID 4688) | Legítimo Abusado (Living off the Land) | Alta |
| **C:\Windows\System32\net1.exe** | Archivo Ejecutable | Alerta SIEM Regla Personalizada 100103 (Invocación encadenada) | Legítimo Abusado (Living off the Land) | Alta |
| **MicrosoftEdgeUpdate.exe** | Archivo Ejecutable | Alerta SIEM Regla 67027 (Ruta anómala Program Files) | Malicioso (Masquerading / Camuflado) | Alta |
| **C:\Windows\System32\taskeng.exe** | Archivo Ejecutable | Alerta SIEM Regla 67027 (Proceso Padre) | Legítimo Abusado | Alta |


---

### 6 · Mapeo MITRE ATT&CK (C23)
La progresión táctica identificada asocia las alertas con las siguientes sub-técnicas del framework:
* **T1110.001 — Password Guessing (Color Rojo):** Ataque por fuerza bruta RDP inicial contra el perfil admin.ferre.
* **T1078.003 — Local Accounts (Color Amarillo):** Abuso operativo de las identidades inyectadas por red para evadir controles (Regla 100107).
* **T1059.001 — PowerShell (Color Rojo):** Invocación de consolas con parámetros evasivos para ejecutar scripts LotL directamente en memoria.
* **T1087.001 — Account Discovery (Color Amarillo):** Uso del binario net.exe ejecutando "net user" para enumerar la base SAM de la ferretería (Regla 100103).
* **T1053.005 — Scheduled Task (Color Rojo):** Abuso de taskeng.exe para inyectar la persistencia oculta MicrosoftEdgeUpdate.exe a nivel SYSTEM.
* **T1016 — System Network Configuration Discovery (Color Verde):** Uso de ipconfig.exe para perfilar los segmentos locales de la ferretería.

---

### 7 · Bitácora de Threat Hunting (C24)
Se tabularon los criterios e interfecciones analíticas proactivas ejecutadas sobre la interfaz gráfica y los repositorios del SIEM, mostrando la estructuración correcta de las hipótesis:

| Hipótesis | Consulta | Resultado | Confirma/Refuta |
| :--- | :--- | :--- | :--- |
| **H1 (Movimiento Lateral)** | `data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND (data.win.eventdata.targetUserName: "soporte-ti-aprobado")` | **1 hit crítico bajo la Regla 100107.** Registros convalidan el uso del backdoor por red de forma interna bajo el origen loopback 127.0.0.1, acotando el flujo localmente. | **CONFIRMA** |
| **H2 (Account Discovery)** | `data.win.system.eventID: "4688" AND rule.id: "100103"` | **Múltiples alertas de severidad 8.** Refutada para lsass.exe, pero confirmada para reconocimiento local al recuperar la traza de net user por jeler en ossec-alerts-04.json.gz. | **CONFIRMA** |
| **H3 (Data Collection)** | `data.win.system.eventID: "4688" AND (data.win.eventdata.commandLine: "*zip*" OR data.win.eventdata.commandLine: "*rar*")` | **0 hits indexados concurrentes en el Dashboard.** Se demuestra de forma positiva que la amenaza quedó confinada antes de una fase de empaquetamiento. | **REFUTA** |


#### 📸 Evidencias Gráficas del Hunting Registradas
![Fase de Alerta Crítica Multi-Etapa](evidencias/lab24-hunting-hits.png)
*Figura 1: Despliegue de metadatos en Wazuh para la Regla 100107 (Severidad 14), evidenciando el inicio de sesión por red con la cuenta backdoor soporte-ti-aprobado.*

![Fase de Reconocimiento y Discovery LotL](evidencias/lab24-discovery-hits.png)
*Figura 2: Registro histórico en la interfaz Discover para la Regla 100103 (Severidad 8), capturando la ejecución del comando net user a nivel SYSTEM.*

---

### 8 · Hipótesis del incidente
Los indicios recopilados sugieren un escenario donde el adversario consolidó una fase de compromiso de credenciales perimetrales RDP, habilitándole una pasarela para interactuar con la consola de PowerShell en el host win10. Bajo este entorno, las evidencias apuntan a que el operador hostil abusó de utilitarios administrativos Living off the Land (net.exe user) para perfilar los usuarios locales e inyectó las cuentas backdoor soporte-ti-aprobado y soc-prueba. Finalmente, las trazas sugieren la configuración de tareas programadas persistentes (taskeng.exe) camufladas como actualizaciones de Microsoft Edge, diseñadas para otorgarle control bajo los máximos privilegios del sistema operativo (S-1-5-18 / SYSTEM). El análisis masivo descarta técnicamente la ejecución de Movimientos Laterales (T1021), declarando el incidente estrictamente LIMITADO y ACOTADO dentro de esta terminal.

---

### 9 · Recomendación de L1
* **Acción inmediata:** L2 debe proceder con la purga, remoción y eliminación inmediata de las identidades soporte-ti-aprobado y soc-prueba de la base SAM local, así como la revocación forzada de cualquier tarea programada en taskeng.exe que apunte a binarios en perfiles locales o directorios no corporativos.
* **Contención sugerida:** Aplicar aislamiento de red lógico inmediato sobre la estación de trabajo win10 (Agente 002) para cortar los canales persistentes activos de forma interna. Forzar la rotación del set de contraseñas de la cuenta admin.ferre.
* **Monitoreo adicional:** Supervisar en la interfaz Discover cualquier anomalía asociada a ráfagas sucesivas de autenticación fallida e implementar alertas de severidad alta ante comandos de inhabilitación de copias de seguridad de volumen corporativas (vssadmin.exe).
* **Escalamiento:** Derivar el reporte al Equipo de Respuesta a Incidentes (CSIRT) e Infraestructura con prioridad ALTA/URGENTE para coordinar el endurecimiento de directivas de bloqueo de cuenta (Account Lockout Policy) mediante GPO.

---
## Parte 5: Desafío Avanzado — Hipótesis Proactiva 

Se modeló el esquema predictivo para la contención proactiva del vector de máxima severidad de impacto empresarial ante técnicas finales de la Kill Chain:

### 5.1 Formulación del Modelo Predictivo de Ransomware
* **Táctica de Destino:** Impact (T1486 — Data Encrypted for Impact).
* **Enunciado de Hipótesis:** Si el atacante con persistencia escalara a la fase de Impact, ejecutaría ransomware (T1486). Las señales tempranas serían la creación de procesos anómalos (Event ID 4688) ejecutando comandos de sabotaje orientados a inhabilitar las opciones de restauración del sistema, específicamente mediante la remoción de Shadow Copies.
* **Indicadores Tempranos:** Event ID 4688 / Sysmon Event ID 1 rastreando la eliminación de Volume Shadow Copies mediante vssadmin.exe, wmic o wbadmin.exe.

### 5.2 Diseño Analítico de Detección Temprana en el SIEM
* **Filtro Estructurado WQL:** `data.win.system.eventID: "4688" AND (data.win.eventdata.commandLine: "*vssadmin*" OR data.win.eventdata.commandLine: "*shadowcopy*")`
* **Veredicto del Hunting Real:** REFUTA. El resultado de la consulta arroja de forma exitosa cero coincidencias (0 hits), certificando que el adversario fue contenido en la fase de persistencia previa, manteniendo los sistemas de recuperación locales e institucionales de la Ferretería El Martillo totalmente íntegros.
* **Justificación Táctica:** Capturar la anomalía en la fase de inhibición de la recuperación del sistema evita que el adversario destruya la última línea de defensa. Interceptarlo en este punto permite al SOC iniciar playbooks de contención táctica (aislamiento lógico inmediato de la red), preservando la integridad del almacenamiento físico e inventarios y aunando el impacto extorsivo del ransomware antes de un cifrado irreversible.
