# AURUM BPM Credit Core 💳🏛️

> **Motor Inteligente de Aprobación de Créditos de Consumo mediante Flujos Dinámicos (BPM)**  
> Plataforma bancaria y fintech de alta disponibilidad con orquestación paralela (*Fork-Join*), motor desacoplado de reglas de negocio en caliente, diagrama visual interactivo de nodos en tiempo real, simulación y amortización francesa detallada, control de acceso basado en roles (RBAC), auditoría forense inmutable (WORM) y cifrado de datos en reposo con AES-256-GCM.

---

## 📋 Tabla de Contenidos

1. [Descripción General](#-descripción-general)
2. [Características Principales](#-características-principales)
3. [Topología y Diagrama de Nodos del Flujo BPM](#-topología-y-diagrama-de-nodos-del-flujo-bpm)
4. [Simulador Financiero y Amortización Francesa](#-simulador-financiero-y-amortización-francesa)
5. [Trazabilidad Criptográfica e Inmutabilidad WORM](#-trazabilidad-criptográfica-e-inmutabilidad-worm)
6. [Filtros Ejecutivos, KPIs y Exportación Multiformato](#-filtros-ejecutivos-kpis-y-exportación-multiformato)
7. [Requisitos del Sistema](#-requisitos-del-sistema)
8. [Instalación y Puesta en Marcha](#-instalación-y-puesta-en-marcha)
9. [Batería de Pruebas Automatizadas](#-batería-de-pruebas-automatizadas)
10. [Matriz de Roles y Credenciales Certificadas](#-matriz-de-roles-y-credenciales-certificadas)
11. [Estructura del Repositorio](#-estructura-del-repositorio)

---

## 🚀 Descripción General

**AURUM BPM Credit Core** es una solución enterprise para instituciones financieras que automatiza el ciclo de vida completo de solicitudes de crédito de consumo. Implementa separación estricta entre la lógica de negocio, la máquina de estados BPM y la persistencia de datos bajo normativa bancaria (Basilea III, SOX-404 y LOPDP).

El motor clasifica cada solicitud de acuerdo a la capacidad de endeudamiento (*Debt-to-Income* / DTI) y al puntaje de buró crediticio:
- **Bajo Riesgo (Score ≥ 700, DTI ≤ 35%):** Auto-aprobación instantánea en milisegundos (`~138 ms`) sin intervención humana (`RULE_01`).
- **Riesgo Medio (Score ≥ 600, DTI ≤ 45%):** Orquestación paralela concurrente (*Fork-Join*) que despacha simultáneamente una visita de verificación domiciliaria y una validación telefónica de referencias (`RULE_02`).
  - **⚡ Cortocircuito Fail-Fast:** Si cualquiera de las dos verificaciones dictamina rechazo, el motor interrumpe el flujo en `30 ms` y cancela automáticamente la otra tarea, ahorrando recursos y horas operativas.
- **Alto Riesgo (Score < 600 o DTI > 45%):** Escalamiento obligatorio a la Gerencia de Riesgos para dictamen colegiado con justificación de políticas excepcionales (`RULE_03`).

---

## ✨ Características Principales

- **Diagrama Visual Interactivo de Nodos BPM:** Inspección gráfica en vivo dentro de cada solicitud, con estados dinámicos (`Pendiente`, `En Proceso`, `Aprobado`, `Rechazado`, `Cancelado por Cortocircuito`) y tiempo exacto de resolución en milisegundos para cada rama.
- **Simulador y Tabla de Amortización Francesa:** Generador dinámico de cronogramas de pago con cuota fija periódica, desglose de capital amortizado, interés compensatorio, seguro de desgravamen (0.05%), cálculo de TEA (16.00%) y TCEA (17.20%), con opción de exportación a CSV e impresión.
- **Ciberseguridad Bancaria Defensiva:**
  - Cifrado simétrico autenticado **AES-256-GCM** para documentos de identidad y declaraciones financieras en reposo.
  - Firma criptográfica **HMAC-SHA256** para validación de roles y emisión de tokens bancarios.
  - Hardening HTTP con **Helmet** (CSP estricta, HSTS, `X-Frame-Options: DENY`, `noSniff`).
  - Middleware **Fail2Ban lógico** con mitigación de DoS, rate limiting por ruta y bloqueo temporal de IPs.
- **Bitácora Forense Inmutable WORM (Write Once, Read Many):** Registro estricto en tabla `audit_logs` blindada por disparadores SQLite que prohíben operaciones `UPDATE` y `DELETE`. Incluye verificación criptográfica de firma SHA-256 interactiva con 1 clic.
- **Base de Datos SQLite en Modo WAL:** Modo *Write-Ahead Logging* activo para soporte de alta concurrencia y lecturas/escrituras no bloqueantes.
- **Filtros Avanzados y Exportación Multiformato:** Búsqueda predictiva en tiempo real por cliente, cédula o expediente, KPIs de efectividad en cabecera y exportación completa a **CSV** y **JSON**.

---

## 🔄 Topología y Diagrama de Nodos del Flujo BPM

```mermaid
flowchart TD
    A([Asesor Comercial: Solicitud de Crédito]) --> N1[1. KYC & Identidad: AES-256 ~18ms]
    N1 --> N2[2. Score Bureau: 300-999 ~42ms]
    N2 --> N3[3. Capacidad DTI: Cuota/Ingresos ~9ms]
    N3 --> N4{4. Motor BRE Desacoplado ~12ms}

    N4 -- "Riesgo Bajo (Score >= 700, DTI <= 35%)" --> C[⚡ Auto-Aprobación Inmediata ~138ms]
    N4 -- "Riesgo Medio (Score >= 600, DTI <= 45%)" --> D[Bifurcación Fork Concurrente]
    N4 -- "Riesgo Alto (Score < 600 o DTI > 45%)" --> E[Escalar a Gerencia de Riesgos ~28.5m]

    subgraph "Orquestación Fork-Join (Riesgo Medio)"
        D --> D1[Rama A: Verificación Domicilio - VERIFICADOR ~210ms]
        D --> D2[Rama B: Validación Telefónica - ANALISTA_JUNIOR ~195ms]
        D1 & D2 --> D3{Compuerta Join}
        D3 -- "Convergencia Favorable (2/2)" --> C
        D3 -- "⚡ Dictamen Desfavorable (1 falla)" --> F[Rechazado: Cortocircuito Fail-Fast ~30ms]
    end

    E --> G{Comité de Riesgos}
    G -- "Dictamen Favorable" --> C
    G -- "Dictamen Desfavorable" --> F

    C --> H([Pagaré Digital, Notificación SMS/Email & Cifrado AES])
    F --> H
```

---

## 📊 Simulador Financiero y Amortización Francesa

El sistema incorpora un motor matemático financiero basado en el **Método Francés de Cuota Fija**:

$$\text{Cuota Base} = M \times \frac{i \times (1 + i)^n}{(1 + i)^n - 1}$$

Donde:
* $M$ = Monto del capital solicitado.
* $i = \frac{\text{TEA}}{12} = \frac{16\%}{12} = 1.3333\%$ (Tasa periódica mensual regulada).
* $n$ = Plazo en meses ($6, 12, 18, 24, 36$).
* **Seguro de Desgravamen:** $0.05\%$ sobre el saldo deudor insoluto de cada periodo.
* **Tasa de Costo Efectivo Anual (TCEA):** $17.20\%$, incluyendo cargos administrativos normativos.

La tabla genera de manera transparente el saldo inicial, cuota periódica, amortización a capital, intereses devengados, seguro y saldo insoluto final, con ajuste exacto de centavos en la cuota final.

---

## 🔒 Trazabilidad Criptográfica e Inmutabilidad WORM

Cada transición del crédito dispara un registro atómico en la tabla `audit_logs` con las siguientes garantías:
1. **Sello de Tiempo ISO de Alta Precisión:** Registro con fecha, hora y microsegundos.
2. **Encadenamiento Criptográfico SHA-256:** Cada bloque incorpora el hash del bloque previo (`GENESIS_BLOCK_AURUM_BPM_CREDIT_CORE`).
3. **Botón de Inspección Forense en Vivo:** Al hacer clic sobre cualquier hash en la vista de auditoría, se abre el modal de verificación donde el operador puede recalcular el payload canónico y certificar el estado de no-repudio.
4. **Triggers SQLite Activos:** Todo intento de ejecución de sentencias `UPDATE` o `DELETE` sobre la bitácora es abortado a nivel de base de datos (`WORM_AUDIT_TAMPER_TRIGGER_BLOCKED`).

---

## 📈 Filtros Ejecutivos, KPIs y Exportación Multiformato

En la cabecera de la **Bandeja de Flujos** se presentan 4 indicadores clave:
1. **Tasa de Aprobación Global (%):** Porcentaje de créditos autorizados sobre el total evaluado.
2. **Capital Total Colocado ($ USD):** Sumatoria de financiamientos formalizados en cartera.
3. **Tiempo Promedio SLA (ms):** Tiempo medio de resolución frente a los estándares de Basilea.
4. **Ahorro por Cortocircuito:** Monto económico (\$85 USD por expediente) y horas-hombre evitadas al cancelar tempranamente solicitudes inviables.

### Descarga de Reportes:
* **Exportar CSV:** Descarga con codificación `UTF-8 con BOM` para compatibilidad nativa con Microsoft Excel.
* **Exportar JSON:** Estructura completa de solicitudes o bitácora de auditoría para integración con data lakes o herramientas BI.

---

## 💻 Requisitos del Sistema

- **Node.js:** Versión 18.x LTS o superior.
- **npm:** Versión 9.x o superior.
- **Sistema Operativo:** Windows, Linux o macOS.
- Navegador web moderno con soporte para CSS Grid y Flexbox.

---

## 📦 Instalación y Puesta en Marcha

1. **Clonar el repositorio:**
   ```bash
   git clone https://github.com/smenoscal27-lang/proyecto-22.git
   cd proyecto-22
   ```

2. **Instalar dependencias del proyecto:**
   ```bash
   npm install
   ```

3. **Configurar las variables de entorno:**
   Copiar la plantilla `.env.example` a `.env`:
   - En Windows (PowerShell / CMD):
     ```cmd
     copy .env.example .env
     ```
   - En Linux / macOS:
     ```bash
     cp .env.example .env
     ```

4. **Ejecutar el servidor:**
   * **Modo Producción:** `npm start`
   * **Modo Desarrollo:** `npm run dev`
   * **Acceso Rápido en Windows:** Doble clic en `iniciar_proyecto.bat`

5. **Abrir en el navegador:**
   * `http://localhost:3000`

---

## 🧪 Batería de Pruebas Automatizadas

El proyecto incluye suites completas de verificación de datos, concurrencia y seguridad:

| Comando | Alcance de la Prueba |
| :--- | :--- |
| `npm run test:db` | Prueba la conexión SQLite, esquemas y bloqueo estricto de triggers WORM. |
| `npm run test:wal` | Audita que el modo WAL (*Write-Ahead Logging*) y llaves foráneas estén activos. |
| `npm run test:security` | Ejecuta pruebas contra vectores XSS, SQLi, Parameter Pollution (HPP), RBAC con HMAC y enjaulamiento Fail2Ban. |
| `npm run test:api` | Valida el ciclo de vida del crédito, la orquestación de tareas y los códigos de respuesta REST. |

---

## 👥 Matriz de Roles y Credenciales Certificadas

La pantalla de inicio de sesión dispone de **botones de acceso rápido en 1 clic** con las siguientes identidades:

| Rol del Sistema | Correo Institucional | Contraseña | Alcance Operativo Principal |
| :--- | :--- | :--- | :--- |
| **`ADMIN`** | `admin@aurum.com` | `Admin2026*` | Acceso global, edición en caliente del motor de reglas BRE, observabilidad y WORM. |
| **`ASESOR`** | `asesor@aurum.com` | `Venta2026*` | Originación digital, cotizador DTI dinámico y tabla de amortización francesa. |
| **`ANALISTA_JUNIOR`** | `analista@aurum.com` | `Analista2026*` | Validación de referencias telefónicas en tareas paralelas (Fork-Join). |
| **`VERIFICADOR`** | `verificador@aurum.com` | `Verif2026*` | Verificación domiciliaria e inspección física en terreno (Fork-Join). |
| **`GERENTE_RIESGOS`** | `gerencia@aurum.com` | `Gerencia2026*` | Dictamen colegiado y resolución de solicitudes escaladas por alto riesgo. |

---

## 📂 Estructura del Repositorio

```text
proyecto-22/
├── .env.example                   # Plantilla de variables de entorno seguras
├── .gitignore                      # Reglas de exclusión para control de versiones
├── package.json                    # Manifiesto de paquetes y scripts de prueba
├── server.js                       # Servidor Express HTTP/HTTPS con Helmet y Fail2Ban
├── database.js                     # Conector SQLite con modo WAL y triggers WORM
├── security.middleware.js          # Middlewares defensivos (RBAC, HMAC, Rate Limiters)
├── security.logger.js              # Logger forense de incidentes de seguridad
├── credit.controller.js            # Controlador del ciclo de vida del crédito
├── credit.routes.js                # Rutas REST para /api/v1/creditos
├── task.controller.js              # Controlador de tareas paralelas (Fork-Join)
├── task.routes.js                  # Rutas REST para /api/v1/tasks
├── rule.controller.js              # Controlador de reglas de negocio en caliente
├── rule.routes.js                  # Rutas REST para /api/v1/rules
├── audit.controller.js             # Controlador de auditoría, SLA y exportación CSV/JSON
├── audit.routes.js                 # Rutas REST para /api/v1/auditoria
├── src/
│   └── services/
│       ├── crypto.service.js       # Módulo criptográfico AES-256-GCM y SHA-256
│       ├── ruleEngine.js           # Motor de evaluación de reglas de negocio
│       ├── workflowEngine.js       # Máquina de estados y orquestador BPM
│       └── auditService.js         # Servicio de bitácora WORM inmutable
├── public/
│   └── index.html                  # Aplicación SPA institucional con diagrama BPM interactivo
├── tests/
│   └── e2e_completo.spec.js        # Suite de pruebas E2E con Playwright
├── test-credit-api.js              # Pruebas funcionales de endpoints crediticios
├── test-security.js                # Pruebas de ciberseguridad ofensiva y defensiva
├── test-db.js                      # Pruebas de inmutabilidad y esquemas relacionales
├── verify-db-wal.js                # Certificación de modo WAL en base de datos
├── iniciar_proyecto.bat            # Script de arranque en 1 clic para Windows
├── CREDENCIALES_OPERATIVAS.md      # Guía de casos de prueba y demostración técnica
├── MANUAL_DE_USO.md                # Manual operativo para usuarios finales
└── README.md                       # Documentación técnica oficial del repositorio
```

---

## 📄 Licencia

Distribuido con fines de evaluación técnica, certificación académica y desarrollo profesional.
