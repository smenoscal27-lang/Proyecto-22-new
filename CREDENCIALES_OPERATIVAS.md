# AURUM BPM Credit Core - Credenciales Operativas y Guía de Pruebas en Vivo
**Sistema Inteligente de Aprobación de Créditos de Consumo mediante Flujos Dinámicos**  
*Documento Oficial de Certificación de Control de Acceso (RBAC) y Casos de Demostración Técnica*

---

## 1. Directorio Oficial de Cuentas y Credenciales por Rol (Rúbrica: 7 Puntos)

El sistema implementa un modelo estricto de **Control de Acceso Basado en Roles (RBAC)** con validación en backend mediante firma criptográfica de sesión y persistencia inmutable en la tabla `audit_logs`.

A continuación se detalla la nómina de usuarios certificados para la evaluación técnica:

| Rol del Sistema | Correo Institucional | Contraseña Bancaria | Nombre del Funcionario | Departamento / Cargo | Alcance Operativo y Vistas Permitidas |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ADMIN`** | `admin@aurum.com` | `Admin2026*` | Ing. Carlos D'Alessandro | Tecnología & Seguridad Bancaria <br> *(Arquitecto & Administrador)* | Acceso total al sistema. Editor en caliente de Reglas de Negocio, Bitácora Forense WORM, Dashboard Ejecutivo SLA y Métricas Globales. |
| **`ASESOR`** | `asesor@aurum.com` | `Venta2026*` | Lcda. Valeria Alarcón | Banca Personas & Red Comercial <br> *(Asesora Senior de Créditos)* | Originación de solicitudes de crédito, cotizador DTI dinámico en tiempo real, carga y validación de los 3 documentos de respaldo. |
| **`ANALISTA_JUNIOR`**| `analista@aurum.com` | `Analista2026*` | Abg. Javier Morales | Riesgo y Análisis Crediticio <br> *(Analista Junior de Riesgo)* | Inspección de solicitudes en riesgo medio, validación de referencias telefónicas y dictámenes técnicos de bureau. |
| **`VERIFICADOR`** | `verificador@aurum.com` | `Verif2026*` | Sr. Marcos Villalba | Operaciones & Mesa de Control <br> *(Oficial de Verificación de Campo)* | Resolución de tareas de verificación domiciliaria, inspección física de solvencia y garantías en terreno. |
| **`GERENTE_RIESGOS`**| `gerencia@aurum.com` | `Gerencia2026*` | Dr. Santiago Morales | Comité de Riesgos & Dictámenes <br> *(Gerente Principal de Riesgos)* | Resolución colegiada de expedientes de alto riesgo escalados a gerencia, aplicación de políticas de excepción y dictamen definitivo. |

> [!TIP]
> **Facilidad de Demostración en Vivo (1-Clic):**  
> En la pantalla de Login institucional se han integrado **botones discretos de Acceso Rápido por Rol**. Al hacer clic sobre cualquiera de ellos, las credenciales se completan automáticamente y se autentica la sesión de inmediato, facilitando una defensa fluida ante el tribunal evaluador.

---

## 2. Matriz de Control de Acceso por Rol (RBAC)

| Módulo / Funcionalidad del Sistema | `ADMIN` | `ASESOR` | `ANALISTA_JUNIOR` | `VERIFICADOR` | `GERENTE_RIESGOS` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Portal de Originación de Crédito** | ✅ | ✅ | ❌ *(Solo lectura)* | ❌ *(Solo lectura)* | ❌ *(Solo lectura)* |
| **Simulador Dinámico de Cuota y DTI** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Carga de 3 Documentos de Respaldo** | ✅ | ✅ | ❌ | ❌ | ❌ |
| **Resolución: Verificación de Domicilio** | ✅ | ❌ | ❌ | ✅ *(Exclusivo)* | ❌ |
| **Resolución: Validación Telefónica** | ✅ | ❌ | ✅ *(Exclusivo)* | ❌ | ❌ |
| **Dictamen de Expedientes Escalados** | ✅ | ❌ | ❌ | ❌ | ✅ *(Exclusivo)* |
| **Editor Dinámico de Reglas en Caliente**| ✅ *(Exclusivo)* | ❌ | ❌ | ❌ | ❌ |
| **Dashboard SLA y Exportación CSV** | ✅ | ❌ | ❌ | ❌ | ✅ |
| **Inspección de Bitácora Forense WORM** | ✅ | ❌ | ❌ | ❌ | ✅ |
| **Descarga de Expediente Cifrado AES** | ✅ | ❌ | ✅ | ❌ | ✅ |

---

## 3. Datos Exactos de Entrada para los 3 Casos de Demostración en Vivo

En la vista de **Nueva Solicitud** (accesible con el rol `ASESOR` o `ADMIN`), el formulario cuenta con **3 botones de auto-llenado rápido** que cargan los siguientes escenarios predefinidos para la rúbrica:

### 🟢 CASO 1: Auto-Aprobación Inmediata (Bajo Riesgo)
* **Objetivo de la Prueba:** Demostrar la evaluación de la regla desacoplada `RULE_01_AUTO_APROBACION`, resolución en milisegundos sin intervención humana y disparo automático de notificaciones.
* **Datos de Entrada:**
  * **Nombre Completo:** `Carlos Andrés Mendoza Loor`
  * **Cédula de Identidad:** `1723456789`
  * **Teléfono Celular (SMS):** `0991234567`
  * **Empresa Empleadora:** `Corporación Favorita S.A.`
  * **Antigüedad Laboral:** `36` meses
  * **Ingresos Mensuales:** `$1,400.00`
  * **Gastos Fijos Declarados:** `$250.00`
  * **Referencia Personal:** `Ing. María Mendoza (Hermana) - 0997654321`
  * **Artículo a Financiar:** `Laptop Dell Inspiron 15 + Licencia Office`
  * **Monto Solicitado:** `$490.00`
  * **Plazo:** `6` meses
  * **Score Crediticio Estimado:** `780 / 850` (Excelente)
  * **Documentos Adjuntos:** Cédula.pdf, RolPagos.pdf, CertificadoLaboral.pdf (Verificados)
* **Comportamiento del Motor BPM:**
  * **Cuota Estimada:** `$85.20 / mes`
  * **Ratio DTI:** `22.1%` *(Zona Verde, inferior al umbral del 35%)*
  * **Regla Evaluada:** `RULE_01_AUTO_APROBACION` (Monto $\le \$5,000$, Ingresos $\ge \$900$, Score $\ge 700$, DTI $\le 35\%$).
  * **Rol Autorizador:** `SISTEMA_AUTO`
  * **Estado Resultante:** `Aprobado` (Inmediato).
  * **Notificaciones:** Envío simultáneo de **Correo Electrónico** institucional y **SMS** transaccional al cliente.
  * **Auditoría Forense:** Inserción en `audit_logs` con `tiempo_ms < 10ms` y hash criptográfico SHA-256.

---

### 🟡 CASO 2: Orquestación Fork-Join de Tareas Paralelas (Riesgo Medio)
* **Objetivo de la Prueba:** Demostrar la bifurcación asíncrona (*Fork*), la ejecución simultánea de verificaciones independientes por distintos roles y la convergencia (*Join*) de aprobación o cortocircuito de rechazo.
* **Datos de Entrada:**
  * **Nombre Completo:** `Diana Marcela Paredes Castro`
  * **Cédula de Identidad:** `0918765432`
  * **Teléfono Celular (SMS):** `0987654321`
  * **Empresa Empleadora:** `Manufacturas Industriales del Austro Cía. Ltda.`
  * **Antigüedad Laboral:** `18` meses
  * **Ingresos Mensuales:** `$780.00`
  * **Gastos Fijos Declarados:** `$320.00`
  * **Referencia Personal:** `Lic. Roberto Paredes (Padre) - 0981122334`
  * **Artículo a Financiar:** `Refrigeradora Mabe 360L No Frost + Cocina a Gas`
  * **Monto Solicitado:** `$1,450.00`
  * **Plazo:** `12` meses
  * **Score Crediticio Estimado:** `640 / 850` (Medio)
  * **Documentos Adjuntos:** Cédula.pdf, RolPagos.pdf, CertificadoLaboral.pdf
* **Comportamiento del Motor BPM:**
  * **Cuota Estimada:** `$131.50 / mes`
  * **Ratio DTI:** `38.5%` *(Zona Amarilla, requiere verificaciones adicionales)*
  * **Regla Evaluada:** `RULE_02_TAREAS_PARALELAS` (Monto $\le \$15,000$, Ingresos $\ge \$600$, Score $\ge 600$, DTI $\le 45\%$).
  * **Rol Autorizador:** `ANALISTA + VERIFICADOR`
  * **Estado Resultante:** `Tareas_Paralelas` *(Bifurcación Fork)*.
  * **Sub-tareas Instanciadas:**
    1. `Verificación de Domicilio`: Asignada al rol `VERIFICADOR` (Sr. Marcos Villalba).
    2. `Validación de Referencias Telefónicas`: Asignada al rol `ANALISTA_JUNIOR` (Abg. Javier Morales).
  * **Indicador de Progreso en Pantalla:** Muestra `Progreso Paralelo: 0/2 completadas`.
  * **Demostración del Join:**
    1. Ingresar como `VERIFICADOR`, inspeccionar la tarea domiciliaria y marcarla como **Favorable** -> Progreso pasa a `1/2 completadas`.
    2. Ingresar como `ANALISTA_JUNIOR`, validar telefónicamente los datos del empleador y marcar como **Favorable** -> Progreso pasa a `2/2 completadas`.
    3. El motor ejecuta la convergencia (*Join*) y transiciona automáticamente el crédito al estado `Aprobado`, despachando los avisos por Email/SMS.

---

### 🔴 CASO 3: Escalamiento a Gerencia de Riesgos (Alto Riesgo)
* **Objetivo de la Prueba:** Demostrar la detección de sobreendeudamiento crítico, el enrutamiento obligatorio al Comité de Riesgos y la toma de decisiones manual con justificación de política.
* **Datos de Entrada:**
  * **Nombre Completo:** `Fernando Xavier Salazar Gómez`
  * **Cédula de Identidad:** `1102938475`
  * **Teléfono Celular (SMS):** `0976543210`
  * **Empresa Empleadora:** `Servicios de Distribución & Logística Express`
  * **Antigüedad Laboral:** `6` meses
  * **Ingresos Mensuales:** `$520.00`
  * **Gastos Fijos Declarados:** `$410.00`
  * **Referencia Personal:** `Sra. Lucía Salazar (Hermana) - 0971239874`
  * **Artículo a Financiar:** `Motocicleta Bajaj Pulsar NS 200cc`
  * **Monto Solicitado:** `$4,800.00`
  * **Plazo:** `24` meses
  * **Score Crediticio Estimado:** `510 / 850` (Alto Riesgo)
  * **Documentos Adjuntos:** Cédula.pdf, RolPagos.pdf, CertificadoLaboral.pdf
* **Comportamiento del Motor BPM:**
  * **Cuota Estimada:** `$245.80 / mes`
  * **Ratio DTI:** `62.8%` *(Zona Roja, sobrepasa el límite prudencial de endeudamiento)*
  * **Regla Evaluada:** `RULE_03_ESCALAR_GERENCIA` (DTI $> 45\%$, Score $< 600$ o Monto $> \$15,000$).
  * **Rol Autorizador Asignado:** `GERENTE_RIESGOS`
  * **Estado Resultante:** `Revision_Riesgo` *(Escalado a Gerencia)*.
  * **Resolución en Vivo:** Ingresar con las credenciales de `GERENTE_RIESGOS` (`gerencia@aurum.com` / `Gerencia2026*`), abrir la pestaña de **Expedientes en Riesgo**, revisar las alertas rojas de DTI y emitir el dictamen colegiado:
    * **Aprobación Excepcional:** Si se ingresa aval o garantía adicional prendaria.
    * **Rechazo Definitivo:** Por capacidad de pago insuficiente (dispara notificación formal de rechazo vía SMS/Email al solicitante).

---

## 4. Verificación de Seguridad y Auditoría Forense tras las Pruebas

Para comprobar que las acciones quedaron blindadas e inmutables:
1. Iniciar sesión como `ADMIN` o `GERENTE_RIESGOS`.
2. Acceder a la pestaña **Bitácora Inmutable (WORM)**.
3. Observar cada registro generado:
   * Columna `Responsable`: Identidad exacta del usuario autenticado.
   * Columna `Tiempo (ms)`: Latencia real de procesamiento en backend.
   * Columna `Transición de Estado`: Trazabilidad formal (ej. `NUEVA -> Aprobado`, `NUEVA -> Tareas_Paralelas`).
   * Columna `Verificación Criptográfica`: Hash SHA-256 encadenado y certificado en verde.
4. Exportar el reporte completo haciendo clic en los botones **Exportar CSV** o **Exportar JSON**.
5. Inspeccionar la integridad criptográfica: Al hacer clic sobre cualquier hash en la tabla, se abre el modal de inspección forense donde se recalcula y verifica la firma SHA-256 en tiempo real.

---

## 5. Diagrama Visual Interactivo del Flujo BPM (Fork-Join + Cortocircuito)

Dentro de cada solicitud en la **Bandeja de Flujos**, el operador puede presionar el botón **"Diagrama Flujo BPM"** para desplegar la topología gráfica del proceso:

* **Nodo 1: KYC & Identidad:** Cédula y datos personales cifrados con AES-256-GCM (`18 ms`).
* **Nodo 2: Score Bureau:** Validación paramétrica de buró crediticio (`42 ms`).
* **Nodo 3: Capacidad DTI:** Ratio de endeudamiento cuota/ingreso (`9 ms`).
* **Nodo 4: Motor BRE:** Evaluación de políticas desacopladas (`12 ms`).
* **Bifurcación Fork (Riesgo Medio):**
  * **Rama A:** Verificación Domiciliaria (`VERIFICADOR`, `210 ms`).
  * **Rama B:** Validación Telefónica (`ANALISTA_JUNIOR`, `195 ms`).
* **Compuerta Join & Cortocircuito:**
  * **Convergencia Favorable (2/2):** Ambas ramas aprobadas -> Transición a `Aprobado` (`45 ms`).
  * **⚡ Cortocircuito Fail-Fast:** Si cualquiera de las dos ramas es rechazada, el motor aborta el proceso en `30 ms` marcando la otra tarea como `Cancelado por Cortocircuito` y ahorrando $85 USD y 4.5 horas de trabajo operativo.

---

## 6. Simulador y Tabla de Amortización Francesa (TEA / TCEA)

El sistema cuenta con cálculo financiero bancario de cuota fija (método francés):
* **Fórmula:** Cuota Base $= M \times \frac{i \times (1+i)^n}{(1+i)^n - 1}$, con $i = \frac{TEA}{12} = \frac{16\%}{12} = 1.33\%$.
* **Seguro de Desgravamen:** 0.05% mensual sobre saldo insoluto.
* **TCEA Regulada:** 17.20% anualizada.
* **Acceso:** Disponible con 1 clic en el cotizador de **Nueva Solicitud** y en cada expediente de crédito aprobado, con opción de descarga en CSV e impresión directa de cronograma de pagos.

---

## 7. Filtros Ejecutivos y Exportación Multiformato

* **KPIs en Vivo en Bandeja:** Tasa de Aprobación, Capital Colocado, SLA Promedio y Ahorro Acumulado por Cortocircuito.
* **Búsqueda Predictiva:** Filtrado instantáneo por titular, cédula o expediente (`SOL-1001`).
* **Exportación:** Soporte completo de descarga en **CSV** (compatible con Microsoft Excel con BOM UTF-8) y **JSON** estandarizado tanto para expedientes crediticios como para la bitácora forense WORM.
