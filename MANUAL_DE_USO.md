# MANUAL DE USUARIO Y OPERACIÓN TÉCNICA
## AURUM BPM Credit Core - Motor Inteligente de Aprobación de Créditos de Consumo
**Versión:** 2.0.0 Enterprise | **Fecha:** Noviembre 2026 | **Clasificación:** Confidencial - Uso Institucional

---

## 1. INTRODUCCIÓN Y ARQUITECTURA DEL SISTEMA

### 1.1 Propósito del Documento
El presente manual proporciona una guía detallada y estandarizada para la operación, administración y auditoría del sistema **AURUM BPM Credit Core**. Este aplicativo ha sido diseñado bajo los más altos estándares de la industria bancaria y fintech, implementando un motor desacoplado de flujos dinámicos, control de acceso basado en roles (RBAC), orquestación de tareas paralelas (patrón Fork-Join), bitácora inmutable WORM y cifrado de datos en reposo con AES-256-GCM.

### 1.2 Perfiles y Actores del Flujo
El sistema segrega funciones de acuerdo a la normativa bancaria internacional y de control interno:
1. **Asesor Comercial (`ASESOR`):** Originación y registro de solicitudes, cálculo de capacidad de endeudamiento (DTI) y validación preliminar de documentos.
2. **Oficial de Verificación de Campo (`VERIFICADOR`):** Ejecución y dictamen de visitas domiciliarias e inspecciones de garantías.
3. **Analista Junior de Riesgo (`ANALISTA_JUNIOR`):** Validación telefónica de referencias laborales y personales, y consultas preliminares de solvencia.
4. **Gerente de Riesgos (`GERENTE_RIESGOS`):** Evaluación colegiada y dictamen definitivo de solicitudes de alto riesgo escaladas a gerencia.
5. **Administrador del Sistema (`ADMIN`):** Gestión de políticas en caliente, visualización de métricas SLA y control de auditoría forense inmutable.

```mermaid
flowchart TD
    A([Asesor Comercial: Solicitud de Crédito]) --> B{Motor de Reglas Desacopladas SQLite}
    B -- "Riesgo Bajo (Score >= 700, DTI <= 35%)" --> C[Auto-Aprobación Inmediata]
    B -- "Riesgo Medio (Score >= 600, DTI <= 45%)" --> D[Bifurcación Fork-Join]
    B -- "Riesgo Alto (Score < 600 o DTI > 45%)" --> E[Escalar a Gerencia de Riesgos]

    subgraph "Orquestación Fork-Join (Riesgo Medio)"
        D --> D1[Verificación de Domicilio: VERIFICADOR]
        D --> D2[Validación Telefónica: ANALISTA_JUNIOR]
        D1 & D2 --> D3{¿Ambas Favorables?}
        D3 -- Sí (2/2) --> C
        D3 -- No (Cortocircuito) --> F[Rechazado]
    end

    E --> G{Comité / Gerente de Riesgos}
    G -- Dictamen Favorable --> C
    G -- Dictamen Desfavorable --> F

    C --> H([Notificación SMS / Email & Cifrado AES-256-GCM])
    F --> H
```

---

## 2. CONTROL DE ACCESO Y GESTIÓN DE SESIÓN (LOGIN & RBAC)

### 2.1 Acceso al Sistema
1. Abra su navegador web e ingrese a `http://localhost:3000` (o a través de TLS seguro en `https://localhost:3443`).
2. Se presentará la pantalla minimalista de inicio de sesión institucional con certificación de seguridad activa.
3. Ingrese su **Correo Institucional** y **Contraseña Bancaria** asignada.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Pantalla de Login minimalista con botones de Acceso Rápido por Rol y badges de seguridad]
```

### 2.2 Botones de Acceso Rápido (Demostración Técnica)
Para fines de evaluación académica y defensa técnica, la pantalla de Login incorpora 5 botones discretos de acceso en 1 clic:
* **Admin:** Autocompleta `admin@aurum.com` / `Admin2026*`.
* **Asesor:** Autocompleta `asesor@aurum.com` / `Venta2026*`.
* **Analista Jr:** Autocompleta `analista@aurum.com` / `Analista2026*`.
* **Verificador:** Autocompleta `verificador@aurum.com` / `Verif2026*`.
* **Gerencia:** Autocompleta `gerencia@aurum.com` / `Gerencia2026*`.

Al hacer clic en cualquiera de estos perfiles, el sistema validará las credenciales contra la base de datos bancaria, emitirá el token de sesión y registrará el evento en la bitácora inmutable.

### 2.3 Barra Superior de Navegación y Cierre de Sesión
Una vez autenticado, la barra superior reflejará:
* La identidad del funcionario activo y su insignia de rol.
* La campana de **Notificaciones Automáticas** (SMS / Email).
* El botón **Cerrar Sesión** para revocar el acceso de forma segura.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Barra superior de navegación con usuario activo, rol bancario y campana de notificaciones]
```

---

## 3. MÓDULO DEL ASESOR COMERCIAL (`ASESOR`)

### 3.1 Originación de Solicitudes de Crédito
El Asesor Comercial es responsable del ingreso fidedigno de los datos del cliente.
1. Haga clic en la pestaña superior **Nueva Solicitud**.
2. Complete las siguientes secciones del formulario estructurado:
   * **Datos Personales:** Nombre completo del cliente, número de cédula de identidad y teléfono celular (indispensable para la notificación SMS).
   * **Información Laboral (Exigencia Oficial):** Nombre de la empresa empleadora y antigüedad laboral en meses continuos.
   * **Datos Financieros:** Ingresos netos mensuales declarados y gastos fijos mensuales familiares.
   * **Referencia Personal:** Nombre de un familiar o garante y su número de contacto telefónico.
   * **Detalle del Crédito:** Bien o servicio a financiar (ej. Computador, Motocicleta, Electrodomésticos), monto solicitado y plazo en meses.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Formulario de Solicitud de Crédito con datos laborales y personales completos]
```

### 3.2 Simulador Dinámico de Cuota y Capacidad de Endeudamiento (DTI)
A medida que el Asesor digita el monto, plazo, ingresos y gastos, el motor efectúa un recálculo dinámico en el panel lateral:
* **Cuota Mensual Estimada:** Aplicación de amortización con tasa referencial del 16% anual.
* **Ratio DTI (Debt-To-Income):**
  $$\text{DTI} = \left( \frac{\text{Gastos Fijos} + \text{Cuota Nueva}}{\text{Ingresos Mensuales}} \right) \times 100$$
* **Semáforo Visual de Riesgo:**
  * **Verde ($\le 35\%$):** Nivel de endeudamiento óptimo.
  * **Amarillo ($35.1\% - 45\%$):** Nivel de endeudamiento moderado (requiere tareas paralelas).
  * **Rojo ($> 45\%$):** Nivel de sobreendeudamiento crítico (escalamiento obligatorio a Gerencia).

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Barra interactiva de relación Deuda/Ingreso (DTI) y cálculo de cuota mensual en tiempo real]
```

### 3.3 Carga de los 3 Documentos de Respaldo Obligatorios
Para cumplir con la política crediticia bancaria, el formulario exige la carga obligatoria de 3 archivos en formato PDF o imagen:
1. **Cédula de Identidad:** Documento de identidad del titular por ambos lados.
2. **Comprobante de Ingresos:** Rol de pagos firmado o mecanizado del seguro social.
3. **Certificado Laboral:** Carta patronal actualizada indicando cargo, sueldo y antigüedad.

El sistema valida el tipo de archivo, calcula el tamaño y estampa una marca de verificación verde.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Sección de carga documental con los 3 archivos adjuntos validados]
```

### 3.4 Botones de Demostración Rápida
En la parte superior del formulario, el asesor puede presionar uno de los 3 botones de relleno rápido:
* **Caso 1: Auto-aprobación:** Carga automáticamente los datos de un cliente de bajo riesgo ($490 / DTI 22.1%).
* **Caso 2: Tareas Paralelas:** Carga un cliente de riesgo medio ($1,450 / DTI 38.5%).
* **Caso 3: Escalar a Gerencia:** Carga un cliente de riesgo alto ($4,800 / DTI 62.8%).

Al hacer clic en **Enviar Solicitud a Evaluación**, el motor BPM procesará la solicitud en milisegundos y presentará un banner de confirmación con el dictamen asignado.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Directorio de solicitudes originadas con etiquetas de estado y riesgo]
```

---

## 4. MÓDULO DE VERIFICADORES Y ANALISTAS (`VERIFICADOR` Y `ANALISTA_JUNIOR`)

### 4.1 Orquestación Asíncrona Fork-Join (Riesgo Medio)
Cuando una solicitud es clasificada en riesgo medio (`RULE_02_TAREAS_PARALELAS`), el motor BPM bifurca el proceso de forma concurrente en dos tareas independientes:
* **Sub-flujo A:** `Verificación de Domicilio` -> Asignado a `VERIFICADOR`.
* **Sub-flujo B:** `Validación de Referencias Telefónicas` -> Asignado a `ANALISTA_JUNIOR`.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Bandeja de Tareas Paralelas con indicador de progreso '0/2 completadas']
```

### 4.2 Operación del Verificador de Campo (`VERIFICADOR`)
1. Inicie sesión con la cuenta `verificador@aurum.com` / `Verif2026*`.
2. Diríjase a la pestaña **Tareas de Verificación**.
3. Localice la tarea `Verificación de Domicilio` correspondiente al expediente.
4. Presione el botón **Completar Verificación**:
   * Ingrese las observaciones de campo (ej. *"Se constató vivienda propia, medidor de luz a nombre del titular y buena estabilidad en la zona"*).
   * Seleccione el dictamen: **Favorable** o **Desfavorable**.
5. Al guardar, el indicador de avance global del crédito cambiará inmediatamente a **`Progreso: 1/2 completadas`**.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Modal de gestión de Verificación Domiciliaria para el Oficial de Campo]
```

### 4.3 Operación del Analista Junior (`ANALISTA_JUNIOR`)
1. Inicie sesión con la cuenta `analista@aurum.com` / `Analista2026*`.
2. En la bandeja de tareas, localice `Validación de Referencias Telefónicas`.
3. Presione el botón **Completar Validación**:
   * Llame al número patronal y a la referencia personal registrada.
   * Digite las observaciones de la llamada (ej. *"Llamada confirmada con Recursos Humanos. Sueldo y tiempo laboral verificados con la empresa"*).
   * Seleccione el dictamen: **Favorable** o **Desfavorable**.
4. Al guardar, el progreso alcanzará el **`Progreso: 2/2 completadas`**.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Modal de gestión de Validación de Referencias Telefónicas para el Analista Junior]
```

### 4.4 Convergencia Automática (Join) y Cortocircuito
* **Convergencia Positiva (Join):** En cuanto ambas tareas alcanzan el estado *Favorable*, el motor BPM ejecuta la sincronización y cambia de forma autónoma el crédito a **`Aprobado`**, enviando las notificaciones correspondientes.
* **Cortocircuito de Rechazo:** Si cualquiera de las dos verificaciones es marcada como *Desfavorable*, el motor no espera la otra y transiciona el crédito inmediatamente a **`Rechazado`**, optimizando los tiempos operativos.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Estado de convergencia Join exitoso con indicador '2/2 completadas' y transición a Aprobado]
```

---

## 5. MÓDULO DE GERENCIA DE RIESGOS (`GERENTE_RIESGOS`)

### 5.1 Atención de Solicitudes Escaladas (`Revision_Riesgo`)
Aquellos créditos que sobrepasen el umbral máximo de endeudamiento ($DTI > 45\%$) o posean un score crediticio deficiente ($<600$) no pueden ser autorizados por asesores ni oficiales; el motor los transiciona al estado **`Revision_Riesgo`**.

1. Inicie sesión como `gerencia@aurum.com` / `Gerencia2026*`.
2. Ingrese a la pestaña **Expedientes en Riesgo**.
3. El panel presentará la lista de créditos en espera de dictamen superior, destacando las alertas rojas de sobreendeudamiento.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Bandeja de Solicitudes de Alto Riesgo escaladas a Gerencia con alertas de sobreendeudamiento]
```

### 5.2 Emisión del Dictamen Colegiado
1. Haga clic en **Dictaminar Expediente**.
2. Revise el expediente financiero completo: ingresos netos, gastos fijos, cuota estimada y ratio DTI exacto.
3. El Gerente dispone de dos opciones resolutivas:
   * **Aprobar por Excepción:** Se utiliza cuando el cliente cuenta con activos no declarados, garantía prendaria sobre el bien o patrimonio comprobado. Requiere ingresar una justificación técnica obligatoria (ej. *"Aprobado por comité tras adjuntar garantía hipotecaria adicional"*).
   * **Rechazar Solicitud:** Se deniega formalmente el financiamiento por incapacidad de pago probada.
4. Al confirmar la acción, el sistema transiciona el estado general a `Aprobado` o `Rechazado`, notifica al solicitante y sella la decisión en la bitácora forense inmutable.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Modal de dictamen resolutivo del Gerente con campo de justificación y condiciones]
```

---

## 6. MÓDULO DEL ADMINISTRADOR DEL SISTEMA (`ADMIN`)

### 6.1 Motor de Reglas Dinámicas Desacopladas (Sin Hardcoding)
El sistema cumple estrictamente con el principio de desacoplamiento de arquitectura de software. Ninguna política de crédito está quemada en el código fuente; todo reside en la tabla `reglas_negocio` de SQLite.

1. Inicie sesión como `admin@aurum.com` / `Admin2026*`.
2. Diríjase a la pestaña **Reglas de Negocio**.
3. Podrá visualizar y editar en tiempo real las 3 políticas del sistema:
   * **RULE_01_AUTO_APROBACION:** Modifique monto máximo ($5,000), ingreso mínimo ($900), score mínimo (700) y DTI máximo (35%).
   * **RULE_02_TAREAS_PARALELAS:** Modifique monto máximo ($15,000), ingreso mínimo ($600), score mínimo (600) y DTI máximo (45%).
   * **RULE_03_ESCALAR_GERENCIA:** Umbrales de desborde y sobreendeudamiento crítico.
4. **Asignación del Rol Autorizador:** El administrador puede cambiar en caliente el rol responsable (`SISTEMA_AUTO`, `ANALISTA + VERIFICADOR`, `GERENTE_RIESGOS`).
5. Haga clic en **Guardar Cambios**. La nueva política entrará en vigor de inmediato para todas las solicitudes entrantes sin requerir reinicio del servidor.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Panel de Control del Administrador con el editor dinámico de Reglas de Negocio en SQLite]
```

### 6.2 Dashboard Ejecutivo de Tiempos de Resolución (SLA)
1. En la pestaña **Métricas SLA**, el Administrador y la Gerencia pueden auditar la eficiencia operativa de la institución:
   * **Tiempo Promedio de Auto-Aprobación:** Latencia del motor de reglas (generalmente entre $1\text{ ms}$ y $15\text{ ms}$).
   * **Tiempo Promedio en Tareas Paralelas:** Duración promedio de las verificaciones de campo y telefónicas.
   * **Tiempo Promedio en Decisión Gerencial:** Lapso de atención de expedientes complejos.
2. Cada tarjeta cuenta con un indicador semafórico que alerta si alguna etapa está sobrepasando el tiempo objetivo pactado.
3. **Exportación de Reporte CSV:** Haga clic en **Descargar Reporte CSV** para obtener una sábana de datos analítica con todas las solicitudes, montos, estados, tiempos de atención y roles intervinientes.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Dashboard Ejecutivo de Tiempos de Resolución SLA por etapa con métricas en tiempo real]
```

### 6.3 Bitácora Inmutable WORM (Write Once, Read Many)
Para dar cumplimiento a normativas bancarias (SOX-404, Basilea y Ley de Protección de Datos Personales):
1. Ingrese a la pestaña **Bitácora Inmutable**.
2. Cada evento registrado contiene:
   * **Timestamp:** Fecha y hora exacta de la transacción.
   * **Responsable:** Nombre y correo del operador bancario autenticado.
   * **Tiempo de Procesamiento (`tiempo_ms`):** Milisegundos exactos invertidos por el backend.
   * **Transición de Estado:** Flujo formal del ciclo de vida (ej. `NUEVA -> Aprobado`, `NUEVA -> Tareas_Paralelas`).
   * **Integridad Criptográfica SHA-256:** Hash SHA-256 generado con la firma del registro anterior, garantizando que ninguna fila ha sido alterada o manipulada.
3. La base de datos cuenta con triggers SQLite activos que rechazan a nivel de motor cualquier intento de `UPDATE` o `DELETE`.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Bitácora Forense Inmutable WORM con verificación de firma SHA-256 y latencia ms]
```

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Reporte de auditoría exportado en formato CSV abierto en hoja de cálculo]
```

---

## 7. CENTRO DE NOTIFICACIONES Y SEGURIDAD BANCARIA

### 7.1 Notificaciones Automáticas (Email y SMS)
Cada vez que una solicitud cambia de estado, el sistema emite automáticamente dos canales de comunicación simulados hacia el cliente:
* **Correo Electrónico:** Notificación formal detallando el número de solicitud, monto, resolución y siguientes pasos.
* **Mensaje de Texto SMS:** Alerta instantánea despachada al celular registrado del solicitante.

Para visualizarlas:
1. Haga clic en el icono de la **Campana** en la barra superior.
2. Se desplegará el panel con el historial de notificaciones en tiempo real, indicando el canal (Email/SMS), destinatario, hora y mensaje íntegro.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Panel flotante de la Campana de Notificaciones con alertas de Correo y SMS]
```

### 7.2 Inspección del Expediente Cifrado en Reposo (AES-256-GCM)
En cumplimiento de la legislación de protección de datos:
1. En la tabla de solicitudes, haga clic en el icono del **Escudo / Llave** de cualquier expediente.
2. Se presentará el modal técnico con la evidencia forense de cifrado:
   * Valor en claro descifrado únicamente en memoria de la sesión autenticada.
   * Vector de Inicialización (IV) aleatorio de 12 bytes.
   * Texto cifrado en hexadecimal persistido en SQLite.
   * Etiqueta de Autenticación (Auth Tag) de 128 bits que garantiza la autenticidad del dato en reposo.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Modal de visualización de datos sensibles cifrados con AES-256-GCM y vector IV]
```

### 7.3 Transmisión Cifrada TLS / HTTPS
Para la defensa técnica presencial, el servidor puede ser accedido a través de:
* `https://localhost:3443`

El navegador reflejará la conexión cifrada bajo protocolo TLS 1.3 con certificados X.509 de 2048 bits ubicados en la carpeta `/certs`.

```
[INSERTAR CAPTURA DE PANTALLA AQUÍ: Conexión segura HTTPS activa en el navegador mostrando el candado TLS 1.3]
```

---
*Fin del Manual de Usuario y Operación Técnica - AURUM BPM Credit Core v2.0*
