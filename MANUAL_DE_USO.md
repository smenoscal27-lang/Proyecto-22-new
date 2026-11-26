# MANUAL DE USUARIO, OPERACIÓN Y GUION DE DEFENSA TÉCNICA
## AURUM BPM Credit Core - Motor Inteligente de Aprobación de Créditos de Consumo
**Versión:** 2.1.0 Institutional Edition | **Fecha:** Noviembre 2026 | **Clasificación:** Confidencial - Apto para Exportar a PDF

---

> [!NOTE]
> **Resumen Ejecutivo:**
> El presente documento constituye el manual operativo, conceptual y de sustentación técnica de **AURUM BPM Credit Core**. Este sistema implementa un motor de procesos de negocio desacoplado sobre arquitectura monolítica modular en Node.js y SQLite en modo WAL, incorporando el patrón de concurrencia **Fork-Join**, mecanismo de **Cortocircuito Fail-Fast**, control de acceso basado en roles criptográfico (**RBAC** con firmas HMAC-SHA256), cifrado en reposo **AES-256-GCM** y bitácora forense inmutable **WORM** (Write Once, Read Many).

---

## 1. ARQUITECTURA Y CONCEPTOS BPM (GUÍA PARA LA DEFENSA)

### 1.1 ¿Qué es el Flujo BPM Desacoplado?
En la banca tradicional, las reglas de aprobación suelen estar "quemadas" (hardcoded) en sentencias `if-else` dentro del código fuente. **AURUM BPM Credit Core** rompe este antipatrón:
* Las políticas crediticias residen en la base de datos relacional (tabla `reglas_negocio`), expresadas en formato declarativo JSON.
* El motor lee las condiciones en tiempo real (`< 15 ms`) y evalúa el expediente contra Score Bureau, Monto Solicitado, Ratio DTI e Ingresos Netos.
* Modificar una política en la pestaña **Motor de Reglas** actualiza el comportamiento de originación al instante sin necesidad de desplegar código ni reiniciar el servidor.

---

### 1.2 Patrón de Concurrencia Fork-Join (Bifurcación y Sincronización)
Cuando un crédito se clasifica como **Riesgo Medio** (`RULE_02_TAREAS_PARALELAS`, créditos entre \$500 y \$15,000 con DTI $\le 45\%$), el proceso se bifurca en paralelo:

```mermaid
flowchart TD
    A([Solicitud de Crédito Originada]) --> B{Motor de Reglas BRE}
    B -- "Riesgo Bajo (Score >= 700, DTI <= 35%)" --> C[Auto-Aprobación Inmediata]
    B -- "Riesgo Medio (Score >= 600, DTI <= 45%)" --> D[Compuerta Fork: Tareas Paralelas]
    B -- "Riesgo Alto (Score < 600 o DTI > 45%)" --> E[Escalar a Gerencia de Riesgos]

    subgraph "Sub-flujo Paralelo Fork-Join"
        D --> D1[Rama 1: Verificación Domiciliaria<br/><b>VERIFICADOR</b>]
        D --> D2[Rama 2: Validación Telefónica<br/><b>ANALISTA_JUNIOR</b>]
        D1 & D2 --> J{Compuerta Join<br/>Sincronización}
        J -- "Ambas Favorables (2/2)" --> C
        J -- "Cualquiera Desfavorable" --> K[⚡ Cortocircuito Fail-Fast<br/>Cancelación de Tarea Restante]
        K --> R[Crédito Rechazado]
    end

    E --> G{Comité de Riesgos}
    G -- Dictamen Favorable --> C
    G -- Dictamen Desfavorable --> R

    C --> H([Emisión de Pagaré, Notificaciones SMS/Email & Cifrado AES-256-GCM])
    R --> H
```

1. **Bifurcación (Fork):** El sistema instancia dos tareas simultáneas en la tabla `tareas_paralelas`:
   * **Rama 1 (`Verificacion_Domicilio`):** Asignada al rol `VERIFICADOR` (inspección física en terreno, medidor de servicios básicos y solvencia patrimonial).
   * **Rama 2 (`Referencias_Telefonicas`):** Asignada al rol `ANALISTA_JUNIOR` (llamada a empresa empleadora y contacto con aval o garante).
2. **Convergencia (Join):** Cada vez que un operador dictamina una tarea, la compuerta Join evalúa si el conjunto de tareas ha completado su ciclo. Solo cuando **ambas ramas (2/2)** culminan con dictamen favorable, la solicitud pasa automáticamente a estado `Aprobado`.

---

### 1.3 Cortocircuito Fail-Fast: Justificación Financiera y Operativa
> [!IMPORTANT]
> **Punto Clave para la Defensa Técnica:**
> ¿Por qué enviar a un oficial a realizar una visita domiciliaria que tarda 4.5 horas y cuesta \$85 USD si la verificación telefónica previa ya constató que el solicitante no labora en la empresa declarada?

El **Cortocircuito Fail-Fast** es un principio de resiliencia y optimización financiera implementado en la compuerta Join de AURUM:
* En cuanto una de las ramas emite un dictamen **`Rechazada`**, la compuerta Join **no espera** a la segunda tarea.
* En una ventana de **30 milisegundos**, el motor transiciona el expediente a **`Rechazado`**.
* La tarea paralela restante que se encontraba en estado `Pendiente` o `En_Proceso` es cancelada automáticamente (`Cancelado por Cortocircuito`), liberando la carga del segundo operador.
* **Ahorro Cuantificable:** Se evita un costo operativo directo estimado en **\$85.00 USD** (viáticos, combustible y horas-hombre de campo) y **4.5 horas de latencia innecesaria**.

---

### 1.4 Seguridad Criptográfica Institucional
1. **Cifrado en Reposo AES-256-GCM:** Cédulas e ingresos se persisten cifrados con Vector de Inicialización (IV) aleatorio de 12 bytes y Authentication Tag (128 bits). En disco no existe texto plano.
2. **Firmas de Rol HMAC-SHA256:** Las cabeceras `x-user-id` y `x-user-role` se validan contra una firma criptográfica con verificación en tiempo constante (`crypto.timingSafeEqual`) para prevenir ataques de temporización.
3. **Bitácora Inmutable WORM:** Triggers a nivel de SQLite abortan cualquier sentencia `UPDATE` o `DELETE` sobre `audit_logs`, encadenando los registros con hashes criptográficos SHA-256.

---

## 2. CREDENCIALES OPERATIVAS Y DIRECTORES DE ACCESO

El sistema incluye 5 identidades preconfiguradas con segregación estricta de funciones bancarias:

| Rol Operativo | Identificador | Correo Institucional | Contraseña | Funcionario Asignado | Responsabilidad Primaria |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ADMIN`** | `usr_admin_01` | `admin@aurum.com` | `Admin2026*` | Ing. Carlos D'Alessandro | Parametrización BRE, métricas SLA y bitácora WORM |
| **`ASESOR`** *(Solicitante)* | `usr_asesor_01` | `asesor@aurum.com` | `Venta2026*` | Lcda. Valeria Alarcón | Originación de expedientes, cálculo DTI y tabla amortización |
| **`ANALISTA_JUNIOR`** *(Analista)* | `usr_analista_01` | `analista@aurum.com` | `Analista2026*` | Abg. Javier Morales | Validación telefónica de referencias y empleo |
| **`VERIFICADOR`** | `usr_verificador_01` | `verificador@aurum.com` | `Verif2026*` | Sr. Marcos Villalba | Inspección domiciliaria y verificación de garantías en terreno |
| **`GERENTE_RIESGOS`** *(Supervisor)* | `usr_gerente_01` | `gerencia@aurum.com` | `Gerencia2026*` | Dr. Santiago Morales | Dictamen de expedientes de alto riesgo escalados a gerencia |

> [!TIP]
> **Acceso en 1 Clic para Demostraciones:**
> En la pantalla de inicio de sesión (`Login`), existen 5 botones que completan automáticamente el correo y contraseña del perfil deseado sin necesidad de digitación manual.

---

## 3. MANUAL PASO A PASO POR ROL OPERATIVO

### 3.1 Rol: Asesor Comercial (`ASESOR` / `SOLICITANTE`)

#### Paso 1: Inicio de Sesión
1. Abra el aplicativo en su navegador web (`http://localhost:3000` o la URL publicada en GitHub Pages).
2. Haga clic en el botón de acceso rápido **Asesor** (o digite `asesor@aurum.com` / `Venta2026*`).
3. Presione **Ingresar al Core Bancario**.

#### Paso 2: Creación de Solicitud de Crédito
1. En la barra lateral o superior, pulse sobre la pestaña **Nueva Solicitud**.
2. Complete los campos obligatorios del formulario:
   * **Nombre Completo:** Caracteres alfabéticos sin caracteres especiales (ej. *Carlos Mendoza*).
   * **Cédula de Identidad:** Cédula ecuatoriana de 10 dígitos o documento alfanumérico válido (6-15 caracteres).
   * **Empresa Empleadora & Antigüedad:** Empresa donde labora el solicitante y meses continuos (ej. *Corporación Favorita*, *24 meses*).
   * **Ingresos Mensuales:** Valor numérico positivo (ej. *\$2,200*).
   * **Gastos Fijos:** Valor numérico mayor o igual a cero (ej. *\$400*).
   * **Monto Solicitado & Plazo:** Entre \$50 y \$500,000 USD, y entre 1 y 120 meses.
   * **Teléfono Celular & Referencia Personal:** Para despacho de notificaciones SMS y asignación de la tarea de validación telefónica.

#### Paso 3: Simulación de Cuota y Tabla de Amortización Francesa
1. Al ingresar el monto y plazo, el panel derecho recalculará de forma reactiva la **Cuota Base**, el **Ratio DTI** y el semáforo de riesgo:
   * **Verde ($\le 35\%$):** Nivel óptimo.
   * **Amarillo ($35.1\% - 45\%$):** Moderado (dispara Fork-Join).
   * **Rojo ($> 45\%$):** Crítico (escalamiento obligatorio).
2. Presione el botón **Simular Tabla de Amortización**:
   * Se abrirá el modal con el desglose cuota por cuota bajo el **método francés**.
   * Verifique que el saldo insoluto en la última fila cierre exactamente en **`$0.00`**.
   * Observe el desglose de capital, interés (TEA 16.00%), seguro de desgravamen (0.05% mensual) y TCEA (17.20%).
   * Puede exportar la tabla a CSV o cerrar el modal.

#### Paso 4: Carga Documental y Envío
1. Adjunte los 3 archivos de respaldo (Copia de Cédula, Comprobante de Ingresos y Certificado Laboral). Para agilizar la demostración, el sistema precarga los documentos de muestra.
2. Haga clic en **Enviar Solicitud a Evaluación BPM**.
3. El motor evaluará las reglas en milisegundos (`~15 ms`), registrará el evento en la bitácora cifrada y mostrará el estado resultante.

---

### 3.2 Rol: Analista Junior (`ANALISTA_JUNIOR` / `ANALISTA`)

#### Paso 1: Acceso a la Bandeja de Tareas
1. Inicie sesión como `analista@aurum.com` / `Analista2026*`.
2. Diríjase a la pestaña **Flujos & Tareas**.
3. La vista filtrará las solicitudes que se encuentran en estado **`Tareas_Paralelas`**.

#### Paso 2: Dictamen de Referencias Telefónicas
1. Ubique la tarjeta de la solicitud (ej. `SOL-1002`).
2. En la sección de tareas paralelas, el analista tiene habilitados los botones para su tarea designada: **`ANALISTA_JUNIOR - Validación Telefónica de Referencias`**.
3. Acciones disponibles:
   * **Aprobar:** Si las referencias laborales y personales confirmaron los ingresos y estabilidad.
   * **Rechazar:** Si los teléfonos son falsos o las referencias desmienten el vínculo laboral.
4. Al hacer clic en **Aprobar**, la tarea se marcará con check verde (`✔ Aprobada`) y el indicador mostrará `Progreso Fork-Join: 1/2 completadas`.

---

### 3.3 Rol: Oficial Verificador (`VERIFICADOR`)

#### Paso 1: Inspección de Campo
1. Inicie sesión como `verificador@aurum.com` / `Verif2026*`.
2. Acceda a la pestaña **Flujos & Tareas**.
3. En el expediente en verificación, el verificador tiene el control sobre la tarea: **`VERIFICADOR - Visita Domiciliaria en Terreno`**.

#### Paso 2: Resolución de la Tarea Domiciliaria
* **Escenario de Aprobación:**
  * Presione **Aprobar**. Si la tarea telefónica ya fue aprobada previamente, la compuerta Join detectará la convergencia **2/2** y transicionará el crédito de inmediato a **`Aprobado`**.
* **Escenario de Rechazo con Cortocircuito:**
  * Presione **Rechazar**. La compuerta Join activará el **Cortocircuito Fail-Fast**, pasando la solicitud a **`Rechazado`**, cancelando la tarea telefónica complementaria y ahorrando \$85 USD.

---

### 3.4 Rol: Gerente de Riesgos (`GERENTE_RIESGOS` / `SUPERVISOR`)

#### Paso 1: Revisión de Expedientes Escalados
1. Inicie sesión como `gerencia@aurum.com` / `Gerencia2026*`.
2. Ingrese a la pestaña **Flujos & Tareas** o filtre por estado **`Revision_Riesgo`**.
3. Estos expedientes corresponden a montos superiores a \$15,000 o perfiles con DTI $> 45\%$.

#### Paso 2: Emisión del Dictamen Colegiado
1. Haga clic en **Revisión de Riesgo** en la tarjeta de la solicitud.
2. Analice los indicadores: Score Crediticio, DTI calculado y documentación adjunta.
3. Dicte la resolución:
   * **Aprobar por Excepción:** Registra la justificación técnica colegiada y transiciona el crédito a `Aprobado`.
   * **Rechazar:** Cierra negativamente el expediente por incapacidad de pago.

---

### 3.5 Rol: Administrador (`ADMIN`)

#### Paso 1: Gobierno de Reglas Dinámicas (BRE)
1. Inicie sesión como `admin@aurum.com` / `Admin2026*`.
2. Ingrese a la pestaña **Motor de Reglas**.
3. Puede ajustar los umbrales de las 3 políticas del sistema:
   * `RULE_01_AUTO_APROBACION`: Monto máximo, score mínimo y DTI tope.
   * `RULE_02_TAREAS_PARALELAS`: Rangos de riesgo medio para bifurcación concurrente.
   * `RULE_03_ESCALAR_GERENCIA`: Umbrales de comité.
4. Los cambios se guardan directamente en SQLite y aplican en caliente sin reiniciar el backend.

#### Paso 2: Auditoría Forense Inmutable WORM
1. Ingrese a la pestaña **Auditoría WORM**.
2. Visualice la cadena de bloques relacional de auditoría.
3. Para cada registro observe:
   * Sello de tiempo exacto (`timestamp`).
   * Operador responsable y rol institucional.
   * Transición de estado (`NUEVA -> Aprobado`, `Tareas_Paralelas -> Rechazado`).
   * Latencia de procesamiento en milisegundos (`tiempo_ms`).
   * Firma criptográfica **HMAC-SHA256**.
4. Presione **Verificar Hash**:
   * El sistema recalcula el hash canónico a partir del payload y el hash previo.
   * Confirma visualmente que la firma coincide al 100% y no ha sufrido manipulaciones.

---

## 4. GUION DE DEMOSTRACIÓN EN VIVO (PARA EL EVALUADOR)

Siga este guion exacto de 4 casos durante la presentación o defensa técnica para evidenciar la cobertura de todas las capacidades del sistema:

```mermaid
flowchart LR
    subgraph "Demostración en Vivo (4 Casos de Prueba)"
        C1["Caso 1: Auto-Aprobación<br/>Score 780, DTI 22.1%<br/>⏱ < 20 ms -> Aprobado"]
        C2["Caso 2: Fork-Join Paralelo<br/>Monto $7,500, DTI 38.5%<br/>2/2 Tareas -> Aprobado"]
        C3["Caso 3: Cortocircuito Fail-Fast<br/>Rechazo Domiciliario<br/>⚡ Aborta Teléfono ($85 Ahorro)"]
        C4["Caso 4: Escalamiento Comité<br/>Monto $22,000, DTI 58%<br/>Dictamen Gerencial"]
    end
```

### Caso de Prueba 1: Auto-Aprobación Inmediata (Riesgo Bajo)
* **Objetivo:** Demostrar la ejecución del motor de reglas desacoplado en milisegundos sin intervención humana.
* **Procedimiento:**
  1. Inicie sesión como **`ASESOR`**.
  2. Vaya a **Nueva Solicitud**.
  3. Pulse el botón de atajo superior **`Caso 1: Auto-aprobación ($490)`**.
  4. Observe los parámetros: Monto \$490, Ingresos \$2,200, DTI $\approx 22.1\%$, Score Bureau 780.
  5. Pulse **Enviar Solicitud a Evaluación**.
* **Resultado Esperado frente al Evaluador:**
  * La solicitud se crea con ID nuevo y transiciona instantáneamente a **`Aprobado`**.
  * Latencia de resolución visible: **`< 20 ms`**.
  * Regla aplicada: `RULE_01_AUTO_APROBACION`.
  * En el Diagrama BPM, todos los nodos (KYC, Score, DTI y BRE) lucen en verde.
  * Se genera automáticamente el botón para visualizar el **Pagaré Digital** con firma criptográfica.

---

### Caso de Prueba 2: Fork-Join Paralelo Aprobado (Riesgo Medio)
* **Objetivo:** Demostrar la bifurcación de tareas paralelas y la compuerta de sincronización Join 2/2.
* **Procedimiento:**
  1. Manteniendo sesión como **`ASESOR`**, pulse en **Nueva Solicitud**.
  2. Pulse el botón de atajo **`Caso 2: Tareas Paralelas ($1,450)`** (o digite Monto \$7,500 / Ingresos \$1,800).
  3. Envíe la solicitud. El crédito entra en estado **`Tareas_Paralelas`**.
  4. Vaya a la pestaña **Flujos & Tareas**. Abra el expediente y muestre el Diagrama BPM:
     * Ambas ramas (Verificación Domicilio y Validación Telefónica) figuran en estado `En Proceso`.
     * La compuerta Join muestra `Esperando Sincronización (0/2)`.
  5. Cambie al rol **`ANALISTA_JUNIOR`** (usando el conmutador superior de Roles):
     * En la tarea telefónica, presione **Aprobar**.
     * Muestre al evaluador que el contador avanza a `Progreso Fork-Join: 1/2 completadas`. El crédito aún NO se aprueba (Join espera la segunda rama).
  6. Cambie al rol **`VERIFICADOR`**:
     * En la tarea domiciliaria, presione **Aprobar**.
* **Resultado Esperado frente al Evaluador:**
  * Al completar la segunda tarea, la compuerta Join sincroniza en **`45 ms`**.
  * La solicitud transiciona automáticamente a **`Aprobado`**.
  * Se emiten las notificaciones simultáneas por Email y SMS: *"¡Verificaciones completadas (2/2)! Su crédito ha sido APROBADO"*.

---

### Caso de Prueba 3: Rechazo con Cortocircuito Fail-Fast en Tiempo Real
* **Objetivo:** Demostrar la activación del cortocircuito de seguridad, la cancelación automática de la tarea restante y el ahorro de \$85 USD.
* **Procedimiento:**
  1. Como **`ASESOR`**, ingrese una solicitud de riesgo medio (ej. Monto \$8,000, Plazo 24m, Ingresos \$1,800, Score 650).
  2. Envíe la solicitud. Se crearán las 2 tareas paralelas (`Verificacion_Domicilio` y `Referencias_Telefonicas`).
  3. Cambie al rol **`VERIFICADOR`**.
  4. En la tarea de visita domiciliaria, presione el botón **Rechazar**.
* **Resultado Esperado frente al Evaluador:**
  * **Transición Inmediata:** La solicitud cambia en **30 ms** a estado **`Rechazado`**.
  * **Cancelación de Rama Concurrente:** La tarea de validación telefónica cambia automáticamente a **`⚡ Cancelada por Cortocircuito`** sin que el analista tenga que llamarla.
  * **Banner Forense en el Diagrama BPM:** Se despliega la tarjeta con el motivo explícito:
    > *"Causa Raíz: Verificación Domiciliaria No Conforme. La compuerta Join ejecutó el cortocircuito inmediato en 30 ms. Ahorro Directo: \$85.00 USD • Tiempo Operativo Ahorrado: 4.5 Horas."*
  * **Bitácora Inmutable:** Vaya a la pestaña **Auditoría WORM** y señale el evento registrado: `CORTOCIRCUITO_FAIL_FAST` con latencia de 30 ms.

---

### Caso de Prueba 4: Escalamiento a Comité de Riesgos (Riesgo Alto)
* **Objetivo:** Demostrar la gestión de excepciones y transiciones gerenciales controladas por RBAC.
* **Procedimiento:**
  1. Como **`ASESOR`**, cargue el **`Caso 3: Escalar a Gerencia`** (Monto \$22,000, Ingresos \$3,500, DTI $> 45\%$).
  2. Al enviar, el motor deriva el crédito al estado **`Revision_Riesgo`** bajo la política `RULE_03_ESCALAR_GERENCIA`.
  3. Muestre que los roles Asesor, Analista y Verificador NO tienen permisos para dictaminar este expediente.
  4. Cambie al rol **`GERENTE_RIESGOS`**:
     * En la tarjeta del expediente, presione **Dictaminar**.
     * Seleccione **Aprobar por Excepción** o **Rechazar**.
* **Resultado Esperado frente al Evaluador:**
  * La solicitud se actualiza con la resolución gerencial y queda auditada con el usuario `Dr. Santiago Morales (GERENTE_RIESGOS)`.

---

## 5. ANEXO FINANCIERO Y FÓRMULAS MATEMÁTICAS

### 5.1 Fórmulas de Amortización Francesa (Cuota Fija)
Para un monto financiado $M$ a un plazo de $n$ meses:

1. **Tasa de Interés Periódica Mensual ($i$):**
   $$i = \frac{\text{TEA}}{12} = \frac{0.16}{12} \approx 0.01333333 \quad (1.3333\% \text{ mensual})$$

2. **Cuota Base Fija ($C$):**
   $$C = M \times \frac{i \times (1 + i)^n}{(1 + i)^n - 1}$$

3. **Desglose Periódico para cada mes $k$ ($1 \le k \le n$):**
   * **Interés del período:** $I_k = \text{round}_2(\text{SaldoInicial}_k \times i)$
   * **Seguro de Desgravamen:** $S_k = \text{round}_2(\text{SaldoInicial}_k \times 0.0005) \quad (0.05\% \text{ mensual})$
   * **Capital Amortizado ($k < n$):** $A_k = \text{round}_2(C - I_k)$
   * **Saldo Insoluto Final ($k < n$):** $\text{SaldoFinal}_k = \text{round}_2(\text{SaldoInicial}_k - A_k)$
   * **Cuota Total a Pagar:** $\text{CuotaTotal}_k = A_k + I_k + S_k$

4. **Cierre Exacto en la Última Cuota ($k = n$):**
   $$A_n = \text{SaldoInicial}_n, \quad \text{SaldoFinal}_n = 0.00$$
   $$\sum_{k=1}^n A_k \equiv M \quad (\text{Exactitud al centavo sin discrepancias de punto flotante})$$

---

### 5.2 Ratio de Capacidad de Pago (DTI - Debt-to-Income)
$$\text{DTI} = \left( \frac{\text{Gastos Fijos Mensuales} + \text{Cuota Base Estimada}}{\text{Ingresos Mensuales Netos}} \right) \times 100$$

* $\text{DTI} \le 35\% \implies$ Nivel de endeudamiento saludable (elegible para aprobación automática).
* $35.1\% < \text{DTI} \le 45\% \implies$ Endeudamiento medio (requiere validación concurrente 2/2).
* $\text{DTI} > 45\% \implies$ Capacidad de pago comprometida (escalamiento a Comité de Riesgos).

---

## 6. VERIFICACIÓN Y PRUEBAS AUTOMATIZADAS

El repositorio cuenta con 5 suites de pruebas integrales para certificar la estabilidad de la plataforma:

```bash
# 1. Verificación de Integridad de Base de Datos y Triggers WORM
npm run test:db

# 2. Auditoría del modo WAL y concurrencia SQLite
npm run test:wal

# 3. Suite de Ciberseguridad Ofensiva/Defensiva (XSS, SQLi, Fail2Ban, RBAC, HPP)
npm run test:security

# 4. Pruebas de API y Motor BPM de Créditos
npm run test:api

# 5. Auditoría Matemática, Financiera y Cortocircuito Fail-Fast
npm run test:finance
```

**Resultado Certificado:** `100% de pruebas aprobadas (0 fallos)`.

---
*Fin del Manual de Usuario, Operación y Guion de Defensa Técnica - AURUM BPM Credit Core v2.1*
