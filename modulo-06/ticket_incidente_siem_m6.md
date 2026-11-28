# Ticket de Incidente SIEM · SOC Reporte Técnico
**Identificador del Ticket:** INC-2026-111304  
**Caso de Estudio:** Ferretería El Martillo  
**Analista a Cargo:** Leslie Yaneth Cueto Yauri  
**Fecha de Emisión:** 25/11/2026  
**Severidad del Incidente:** CRÍTICA (Nivel 14 en el SIEM)  

---

### 1. Resumen Ejecutivo (Executive Summary)

Se identificó y documentó una actividad anómala recurrente de severidad crítica en la estación de trabajo institucional win10 (IP: 192.168.0.5). Los indicadores analizados son altamente consistentes con un compromiso multi-etapa dirigido (Hands-on-Keyboard). El vector inicial se asocia a ráfagas concurrentes de adivinación de contraseñas por red, seguido por el descubrimiento de identidades locales, la elevación de privilegios a nivel SYSTEM y el establecimiento de mecanismos de persistencia táctica. La confirmación del uso posterior de las credenciales maliciosas inyectadas eleva la severidad respecto al triage inicial, categorizando este evento como un compromiso activo del endpoint con capacidades latentes de movimiento lateral en la subred corporativa.

### 2. Información del Entorno y Activos Afectados (Scope & Assets)

* Nombre del Host Afectado: win10
* Dirección IP del Agente: 192.168.0.5 (Telemetría interna registrada bajo loopback 127.0.0.1 por el mánager srv-cuetona)
* Sistema Operativo: Windows 10 Enterprise
* ID del Agente de Wazuh: 002
* Rango Temporal del Compromiso: 13/11/2026 15:42:00 UTC a 21/11/2026 14:16:32 UTC

### 3. Línea de Tiempo del Incidente (Chronology & Timeline)

* Nov 13, 2026 @ 15:42:00.050: Registro atómico de inicio de sesión de red exitoso (Logon Type 3) del usuario soporte-ti-aprobado bajo la Regla de Correlación Avanzada 100107.
* Nov 13, 2026 @ 16:57:20.804: Creación de proceso (Event ID 4688) por parte del programador taskeng.exe ejecutando el binario local MicrosoftEdgeUpdate.exe con el identificador de seguridad elevado S-1-5-18 (SYSTEM).
* Nov 13, 2026 @ 20:50:32.311: Disparo de la Regla Personalizada 100103 (Nivel 8), interceptando la invocación recursiva de net.exe y net1.exe ejecutando el comando net user para el descubrimiento de cuentas.
* Nov 21, 2026 @ 14:16:32.082: Persistencia secundaria activa. El programador de tareas taskeng.exe vuelve a invocar el binario MicrosoftEdgeUpdate.exe en la ruta local de la cuenta cuetona.

### 4. Análisis Técnico del Ataque y TTPs (MITRE ATT&CK Mapping)

El análisis forense digital basado en la telemetría histórica del mánager permite mapear las siguientes Técnicas, Tácticas y Procedimientos del adversario:
* Credential Access / Initial Access (T1110.001 / T1078.003): El atacante ejecutó una ráfaga automatizada de fuerza bruta para comprometer la cuenta admin.ferre, sirviendo como pasarela de acceso inicial a la infraestructura.
* Execution (T1059.001): Se identificó la invocación activa de powershell.exe procesando modificadores evasivos Living off the Land para inyectar comandos directamente en la memoria.
* Discovery (T1087.001 / T1016): Evidenciado por la ejecución de net user e ipconfig.exe para enumerar los usuarios de la base SAM local y mapear los adaptadores lógicos del segmento.
* Persistence / Privilege Escalation (T1136.001 / T1053.005): El operador hostil consolidó su presencia inyectando la cuenta backdoor soporte-ti-aprobado e instalando tareas programadas en taskeng.exe camufladas bajo el nombre de procesos de Microsoft Edge para correr de forma oculta con el SID S-1-5-18 (NT AUTHORITY\SYSTEM).

### 5. Tabla Maestra de Indicadores de Compromiso (IOCs Master Table)

* IOC: 127.0.0.1 / 203.0.113.5 | Tipo: Dirección IPv4 | Fuente: Alertas SIEM RDP | Veredicto: Malicioso | Confianza: Alta
* IOC: admin.ferre | Tipo: Cuenta de Usuario | Fuente: Event ID 4625 / 4624 | Veredicto: Comprometido | Confianza: Alta
* IOC: soporte-ti-aprobado / soc-prueba | Tipo: Cuenta de Usuario | Fuente: Event ID 4720 / 4624 Tipo 3 | Veredicto: Malicioso | Confianza: Alta
* IOC: net.exe / net1.exe | Tipo: Archivo Ejecutable | Fuente: Regla 100103 (Event ID 4688) | Veredicto: Legítimo Abusado | Confianza: Alta
* IOC: MicrosoftEdgeUpdate.exe | Tipo: Archivo Ejecutable | Fuente: Regla 67027 (Ruta local y SYSTEM) | Veredicto: Malicioso (Camuflado) | Confianza: Alta

### 6. Bitácora de Threat Hunting y Validación

Se documenta la validación e inspección analítica de las hipótesis predictivas ejecutadas en la barra Discover del mánager centralizado:

* Hipótesis H1 (Movimiento Lateral): Validada y **CONFIRMADA** mediante la consulta `data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND (data.win.eventdata.targetUserName: "soporte-ti-aprobado")`. El SIEM indexó el inicio de sesión exitoso por red (Logon Type 3) asociado a la Alerta Crítica Regla 100107, registrando un origen loopback interno 127.0.0.1 que acota la simulación de red de forma local dentro del endpoint win10.

* Hipótesis H2 (Dumping de Credenciales / Discovery): Validada y **REFUTADA** originalmente para LSASS, pero **CONFIRMADA** para reconocimiento local mediante la consulta `data.win.system.eventID: "4688" AND rule.id: "100103"`. La telemetría histórica no detectó interacciones maliciosas sobre el proceso lsass.exe; sin embargo, interceptó de forma positiva el abuso LotL sobre el binario nativo net.exe ejecutando la línea de comandos literal "net user" bajo privilegios elevados SYSTEM (S-1-5-18).

* Hipótesis H3 (Acopio de Datos - Collection): Validada y **REFUTADA** mediante la consulta `data.win.system.eventID: "4688" AND (data.win.eventdata.commandLine: "*zip*" OR data.win.eventdata.commandLine: "*rar*")`. El mánager central del SIEM arrojó cero resultados concurrentes (0 hits), confirmando la ausencia de firmas y comandos vinculados al empaquetamiento o archivado de datos en el host.


### 7. Evidencias Gráficas Analíticas (Artifacts & Verification)

Se adjuntan las capturas de pantalla forenses recuperadas del SIEM que convalidan de forma física la resolución de los casos de Threat Hunting:

![Fase de Alerta Crítica Multi-Etapa](evidencias/lab24-hunting-hits.png)
*Figura 1: Despliegue de metadatos en Wazuh para la Regla 100107 (Severidad 14), evidenciando el inicio de sesión por red con la cuenta backdoor soporte-ti-aprobado.*

![Fase de Reconocimiento y Discovery LotL](evidencias/lab24-discovery-hits.png)
*Figura 2: Registro histórico en la interfaz Discover para la Regla 100103 (Severidad 8), capturando la ejecución del comando net user a nivel SYSTEM.*

### 8. Plan de Acción, Contención y Erradicación (Remediation Plan)

* Contención Lógica: Aislar de forma inmediata el endpoint win10 (192.168.0.5) del segmento de red local para cortar cualquier persistencia de comandos y bloquear vectores de movimiento lateral latentes.
* Erradicación del Backdoor: Ejecutar comandos administrativos locales para purgar y remover de forma permanente las identidades anómalas soporte-ti-aprobado y soc-prueba del gestor SAM. Revocar y eliminar todas las tareas programadas vinculadas a taskeng.exe que apunten a ejecutables en perfiles locales de usuario o directorios no corporativos.
* Saneamiento de Credenciales: Forzar la rotación obligatoria y el robustecimiento de contraseñas de la cuenta admin.ferre y todos los perfiles de administración local del entorno.

### 9. Recomendaciones de Endurecimiento (Hardening & Posture)

* Políticas de Bloqueo de Cuenta: Configurar mediante GPO una directiva estricta de bloqueo de cuentas (Account Lockout Policy) tras un máximo de 3 intentos de autenticación fallidos concurrentes para neutralizar futuras ráfagas de fuerza bruta.
* Restricción Perimetral RDP/SMB: Deshabilitar los puertos de administración remota expuestos y restringir el tráfico de Logon Type 3 únicamente hacia subredes de gestión y terminales autorizadas controladas por Firewall.
* Monitoreo Granular Auditable: Afinar las firmas de Wazuh del SOC para disparar alertas con severidad alta ante cualquier invocación de comandos nativos de descubrimiento (como net user o ipconfig) fuera del bloque horario operativo de la Ferretería El Martillo.



## Parte 1: Formulación de Hipótesis de Hunting — EN CLASE

Se estructuró el marco conceptual analítico para la detección proactiva de amenazas en el SOC, modelando postulados basados en la progresión táctica de la Kill Chain del caso de la Ferretería El Martillo.

### 1.1 De la cadena MITRE a la hipótesis

* Hipótesis 1: Si el atacante logró establecer persistencia con la cuenta nueva, entonces debería haber usado esa cuenta para acceder a otros hosts o recursos compartidos del entorno de red.
  * Técnica a cazar: T1021.002 — Remote Services: SMB/Windows Admin Shares.
  * Qué buscaría en Wazuh: Eventos exitosos de inicio de sesión Event ID 4624 acoplados a un Logon Type 3 (Network Logon) vinculando a los usuarios soporte-ti-aprobado o soc-prueba.

* Hipótesis 2: Si el atacante hizo reconocimiento interno para perfilar los componentes de seguridad locales, entonces debería haber ejecutado comandos de enumeración de identidades corporativas.
  * Técnica a cazar: T1087.001 — Account Discovery: Local Accounts.
  * Qué buscaría en Wazuh: Eventos de creación de procesos Event ID 4688 supervisando la invocación de los binarios nativos net.exe o net1.exe procesando el argumento user.

* Hipótesis 3: Si el adversario busca permanencia redundante y automatizada bajo máximos privilegios del sistema operativo, entonces debió configurar rutinas de ejecución periódica evadiendo los controles de cuenta locales.
  * Técnica a cazar: T1053.005 — Scheduled Task/Job: Scheduled Task.
  * Qué buscaría en Wazuh: Eventos de creación de procesos Event ID 4688 invocados por el motor del planificador de tareas taskeng.exe levantando binarios camuflados como MicrosoftEdgeUpdate.exe.

### 1.2 Traducir cada hipótesis a una consulta

Se realizó la conversión de los enunciados de caza proactiva a sintaxis normalizada del buscador en lenguaje WQL (Wazuh Query Language) para su indexación en la consola:

* Consulta Hipótesis 1: data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND (data.win.eventdata.targetUserName: "soporte-ti-aprobado" OR data.win.eventdata.targetUserName: "soc-prueba")
  * Confirmación: Autenticación remota o accesos de red exitosos desde las identidades del backdoor local.

* Consulta Hipótesis 2: data.win.system.eventID: "4688" AND data.win.eventdata.newProcessName: "*net.exe" AND data.win.eventdata.commandLine: "*user*"
  * Confirmación: Ejecución de utilitarios Living off the Land para el descubrimiento de las cuentas locales del host.

* Consulta Hipótesis 3: data.win.system.eventID: "4688" AND data.win.eventdata.parentProcessName: "*taskeng.exe*"
  * Confirmación: Persistencia activa mediante tareas automatizadas que corren con identificadores de seguridad elevados del sistema.

## Parte 2: Ejecución del Hunting en Wazuh — EN CLASE

Se procedió con el despliegue analítico y la validación de las tres hipótesis predictivas de caza interrogando los repositorios centralizados del mánager:

### 2.1 Bitácora de Hunting Forense
* **H1 (Lateral Movement):** `data.win.system.eventID: "4624" AND rule.id: "100107"` -> Veredicto: **CONFIRMA** (1 hit crítico indexado el 13 de Noviembre).
* **H2 (Account Discovery):** `data.win.system.eventID: "4688" AND rule.id: "100103"` -> Veredicto: **CONFIRMA** (Múltiples alertas LotL ejecutando net user).
* **H3 (Scheduled Tasks):** `data.win.system.eventID: "4688" AND data.win.eventdata.parentProcessName: "*taskeng.exe*"` -> Veredicto: **CONFIRMA** (Ejecución anómala de MicrosoftEdgeUpdate.exe a nivel SYSTEM).

### 2.2 Documentación de Hallazgos y Análisis del Alcance
La intercepción en vivo de los binarios net.exe y MicrosoftEdgeUpdate.exe operando de manera persistente con el SID S-1-5-18 (NT AUTHORITY\SYSTEM) convalidan una intrusión dirigida del tipo Hands-on-Keyboard. El alcance técnico muta desde un triage perimetral genérico hacia una fase de contención urgente debido al compromiso administrativo absoluto sobre el endpoint win10.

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
La telemetría analizada es altamente consistente con un compromiso de ciberseguridad multi-etapa de criticidad alta sobre la estación de trabajo win10. Los indicadores analizados sugieren un flujo de intrusión estructurado que inició con ráfagas de adivinación de contraseñas por red, progresando hacia el descubrimiento de identidades locales, la inyección de cuentas maliciosas de respaldo y la configuración de rutinas automatizadas persistentes a nivel SYSTEM. La confirmación del abuso posterior de estas identidades por red incrementa la severidad respecto al triage analítico inicial, determinando un compromiso administrativo activo en el endpoint, aunque limitado localmente debido a la de conexiones externas concurrentes.

---

### 3 · Triage y clasificación (C21)
La inspección inicial de la cola de eventos determinó la presencia de alertas críticas catalogadas como Verdaderos Positives (True Positives):
* Fuerza Bruta RDP: Múltiples intentos fallidos concurrentes dirigidos a la cuenta de administración local admin.ferre desde fuentes externas.
* Inyección de Persistencia: Activación de la alerta crítica bajo la Regla Personalizada 100107 (Severidad 14), convalidando la inyección no autorizada de la cuenta soporte-ti-aprobado.

---

### 4 · Evidencia (Event IDs)
El proceso de triage e interrogación forense en el mánager central srv-cuetona aisló los siguientes registros atómicos de Windows:
* Event ID 4625 / 4624: Registran el vector inicial de adivinación de contraseñas y el acceso posterior por Escritorio Remoto (RDP Logon Type 10).
* Event ID 4720 / 4732: Documentan la creación física de las cuentas locales maliciosas y su respectiva adición al grupo crítico de Administradores.
* Event ID 4624 (Logon Type 3): Certifica la autenticación por red remota exitosa de la cuenta inyectada, asociada a la firma de correlación unificada 100107.
* Event ID 4688: Captura la invocación de net.exe / net1.exe para descubrimiento, PowerShell ofuscado y taskeng.exe actuando como persistencia.

---

### 5 · IOCs enriquecidos (C22 + C24)
Se consolidó la tabla maestra unificando las trazas del triage y los artefactos recolectados en la fase de caza:
* IOC: 127.0.0.1 | Tipo: Dirección IPv4 | Fuentes: Alertas SIEM (Logon Tipo 3) / Conexiones locales tunelizadas | Veredicto: Malicioso (Origen de Proxy/Túnel) | Confianza: Alta
* IOC: admin.ferre | Tipo: Cuenta de Usuario | Fuentes: Event ID 4625 / 4624 | Veredicto: Comprometida | Confianza: Alta
* IOC: soporte-ti-aprobado | Tipo: Cuenta de Usuario | Fuentes: Event ID 4720 / 4624 Tipo 3 | Veredicto: Malicioso (Backdoor Inyectado) | Confianza: Alta
* IOC: soc-prueba | Tipo: Cuenta de Usuario | Fuentes: Event ID 4720 / Trazas de laboratorio | Veredicto: Malicioso (Backdoor de Respaldo) | Confianza: Alta
* IOC: C:\Windows\System32\net.exe | Tipo: Archivo Ejecutable | Fuentes: Regla 100103 (Event ID 4688) | Veredicto: Legítimo Abusado (Living off the Land) | Confianza: Alta
* IOC: C:\Windows\System32\net1.exe | Tipo: Archivo Ejecutable | Fuentes: Regla 100103 (Invocación encadenada) | Veredicto: Legítimo Abusado (Living off the Land) | Confianza: Alta
* IOC: MicrosoftEdgeUpdate.exe | Tipo: Archivo Ejecutable | Fuentes: Regla 67027 (Ruta anómala Program Files) | Veredicto: Malicioso (Masquerading / Camuflado) | Confianza: Alta
* IOC: C:\Windows\System32\taskeng.exe | Tipo: Archivo Ejecutable | Fuentes: Regla 67027 (Proceso Padre) | Veredicto: Legítimo Abusado | Confianza: Alta

---

### 6 · Mapeo MITRE ATT&CK (C23)

Se exportó la matriz analítica del incidente empleando el esquema cromático degradado en el Navigator:

* **T1110.001 — Password Guessing (Naranja):** Origen perimetral del incidente mediante ráfagas de fuerza bruta RDP contra admin.ferre.
* **T1059.001 — PowerShell (Naranja):** Entorno de ejecución interactivo utilizado por jeler para evasión de firmas.
* **T1136.001 / T1078.003 — Local Accounts (Rojo):** Inyección y abuso por red del backdoor soporte-ti-aprobado (Regla 100107).
* **T1053.005 — Scheduled Task (Rojo):** Persistencia persistente a nivel SYSTEM operada por el programador taskeng.exe.
* **T1016 — System Network Configuration Discovery (Verde):** Uso de ipconfig.exe para perfilar los segmentos locales de la ferretería.

---


### 7 · Bitácora de Threat Hunting (C24)
* Hipótesis H1 (Movimiento Lateral): data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND (data.win.eventdata.targetUserName: "soporte-ti-aprobado") -> Veredicto: **CONFIRMA** (1 hit crítico bajo la Regla 100107. Los registros convalidan el uso del backdoor por red de forma interna bajo el origen loopback 127.0.0.1, acotando el flujo de red localmente al host win10).
* Hipótesis H2 (Account Discovery): data.win.system.eventID: "4688" AND rule.id: "100103" -> Veredicto: **REFUTADA** para el proceso lsass.exe, pero **CONFIRMADA** para reconocimiento local. Se recuperó la traza comprimida en ossec-alerts-04.json.gz que atrapó el comando "net user" ejecutado por powershell.exe a través de jeler.
* Hipótesis H3 (Data Collection): data.win.system.eventID: "4688" AND (data.win.eventdata.commandLine: "*zip*" OR data.win.eventdata.commandLine: "*rar*") -> Veredicto: **REFUTA** (0 hits indexados concurrentes en el Dashboard, demostrando que la amenaza quedó confinada antes de un empaquetamiento).

---

### 8 · Hipótesis del incidente
Los indicios recopilados sugieren un escenario donde el adversario consolidó una fase de compromiso de credenciales perimetrales RDP, habilitándole una pasarela para interactuar directamente con la consola de PowerShell en el host win10. Bajo este entorno, las evidencias apuntan a que el operador hostil abusó de utilitarios administrativos Living off the Land (net.exe user) para perfilar los usuarios locales e inyectó las cuentas backdoor soporte-ti-aprobado y soc-prueba. Finalmente, las trazas sugieren la configuración de tareas programadas persistentes (taskeng.exe) camufladas como actualizaciones de Microsoft Edge, diseñadas para otorgarle control bajo los máximos privilegios del sistema operativo (S-1-5-18 / SYSTEM). El análisis masivo descarta técnicamente la ejecución de Movimientos Laterales (T1021), declarando el incidente estrictamente LIMITADO y ACOTADO dentro de esta terminal.

---

### 9 · Recomendación de L1
* Acción inmediata: L2 debe proceder con la purga, remoción y eliminación inmediata de las identidades soporte-ti-aprobado y soc-prueba de la base SAM local, así como la revocación forzada de cualquier tarea programada en taskeng.exe que apunte a binarios en perfiles locales o directorios no corporativos.
* Contención sugerida: Aplicar aislamiento de red lógico inmediato sobre la estación de trabajo win10 (Agente 002) para cortar los canales persistentes activos de forma interna. Forzar la rotación del set de contraseñas de la cuenta admin.ferre.
* Monitoreo adicional: Supervisar en la interfaz Discover cualquier anomalía asociada a ráfagas sucesivas de autenticación fallida e implementar alertas de severidad alta ante comandos de inhabilitación de copias de seguridad de volumen corporativas (vssadmin).
* Escalamiento: Derivar el reporte al Equipo de Respuesta a Incidentes (CSIRT) e Infraestructura con prioridad ALTA/URGENTE para coordinar el endurecimiento de directivas de bloqueo de cuenta (Account Lockout Policy) mediante GPO.
