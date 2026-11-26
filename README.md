# AURUM BPM Credit Core 💳🏛️

> **Motor Inteligente de Aprobación de Créditos de Consumo mediante Flujos Dinámicos (BPM)**  
> Sistema integral de evaluación de riesgo crediticio con orquestación paralela (Fork-Join), motor desacoplado de reglas de negocio, control de acceso basado en roles (RBAC), auditoría forense inmutable (WORM) y cifrado de datos en reposo con AES-256-GCM.

---

## 📋 Tabla de Contenidos

1. [Descripción General](#-descripción-general)
2. [Características Principales](#-características-principales)
3. [Arquitectura del Flujo BPM](#-arquitectura-del-flujo-bpm)
4. [Requisitos del Sistema](#-requisitos-del-sistema)
5. [Instalación y Configuración](#-instalación-y-configuración)
6. [Ejecución del Proyecto](#-ejecución-del-proyecto)
7. [Scripts Disponibles y Pruebas](#-scripts-disponibles-y-pruebas)
8. [Matriz de Roles y Credenciales de Demostración](#-matriz-de-roles-y-credenciales-de-demostración)
9. [Estructura del Proyecto](#-estructura-del-proyecto)
10. [Seguridad y Buenas Prácticas](#-seguridad-y-buenas-prácticas)

---

## 🚀 Descripción General

**AURUM BPM Credit Core** es una solución bancaria y fintech orientada a la originación, simulación y aprobación automatizada de créditos de consumo. Su arquitectura implementa separación estricta de responsabilidades entre el motor de flujo de trabajo, las reglas de negocio dinámicas y la capa de almacenamiento criptográfico.

El sistema clasifica las solicitudes según su nivel de riesgo y capacidad de endeudamiento (DTI):
- **Bajo Riesgo (Score ≥ 700, DTI ≤ 35%):** Auto-aprobación instantánea en milisegundos sin intervención manual.
- **Riesgo Medio (Score ≥ 600, DTI ≤ 45%):** Bifurcación paralela (*Fork-Join*) que despacha simultáneamente una verificación domiciliaria (oficial de campo) y una validación telefónica (analista junior).
- **Alto Riesgo (Score < 600 o DTI > 45%):** Escalamiento automático al Comité / Gerencia de Riesgos para dictamen colegiado.

---

## ✨ Características Principales

- **Flujos Dinámicos BPM (Fork-Join):** Orquestación desacoplada con sincronización asíncrona de tareas paralelas y mecanismo de cortocircuito ante dictamen desfavorable.
- **Motor de Reglas en Caliente:** Configuración y modificación dinámica de umbrales y políticas de crédito en tiempo de ejecución.
- **Ciberseguridad Bancaria:**
  - Cifrado simétrico autenticado **AES-256-GCM** para datos personales y financieros en reposo.
  - Firma criptográfica **HMAC-SHA256** para validación de roles y emisión de tokens.
  - Hardening HTTP con **Helmet** (CSP estricta, HSTS, `X-Frame-Options: DENY`, `noSniff`).
  - Middleware **Fail2Ban lógico** con tasa de solicitudes límite (Rate Limiting) y mitigación de ataques DoS o fuerza bruta.
- **Bitácora Inmutable WORM (Write Once, Read Many):** Registro estricto de auditoría con encadenamiento criptográfico SHA-256 para prevenir manipulaciones.
- **Base de Datos SQLite en Modo WAL:** Soporte de alta concurrencia mediante *Write-Ahead Logging* y acceso transaccional optimizado.
- **Interfaz Web Integrada:** Panel interactivo minimalista con cotizador DTI dinámico, carga y previsualización de documentos, y accesos rápidos por rol.

---

## 🔄 Arquitectura del Flujo BPM

```mermaid
flowchart TD
    A([Asesor Comercial: Solicitud de Crédito]) --> B{Motor de Reglas Desacopladas}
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

    C --> H([Notificación & Cifrado AES-256-GCM])
    F --> H
```

---

## 💻 Requisitos del Sistema

- **Node.js:** Versión 18.x LTS o superior.
- **npm:** Versión 9.x o superior.
- **Sistema Operativo:** Windows, Linux o macOS.
- Navegador web moderno (Chrome, Edge, Firefox, Safari).

---

## 📦 Instalación y Configuración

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
   - En Linux / macOS / PowerShell:
     ```bash
     cp .env.example .env
     ```
   - En Windows (CMD):
     ```cmd
     copy .env.example .env
     ```

4. **Variables de entorno disponibles:**
   | Variable | Descripción | Valor Predeterminado |
   | :--- | :--- | :--- |
   | `PORT` | Puerto HTTP principal | `3000` |
   | `HTTPS_PORT` | Puerto HTTPS seguro (opcional) | `3443` |
   | `NODE_ENV` | Entorno de ejecución (`development` / `production`) | `production` |
   | `DB_PATH` | Ruta de la base de datos SQLite | `./creditos.db` |
   | `AUTH_SECRET` | Clave secreta para firmas HMAC-SHA256 | *Cadena de alta entropía* |
   | `ENCRYPTION_KEY` | Clave simétrica para cifrado AES-256-GCM | *Cadena secreta* |

---

## ⚡ Ejecución del Proyecto

### Opción 1: Modo Producción
```bash
npm start
```

### Opción 2: Modo Desarrollo (con recarga automática)
```bash
npm run dev
```

### Opción 3: Ejecución Rápida en Windows
Doble clic en el archivo automatizado:
```cmd
iniciar_proyecto.bat
```

Una vez iniciado el servidor, abrir el navegador en:
- **HTTP:** `http://localhost:3000`
- **HTTPS (si se habilitan certificados TLS):** `https://localhost:3443`

---

## 🧪 Scripts Disponibles y Pruebas

El proyecto cuenta con un conjunto de pruebas automatizadas para verificar integridad, ciberseguridad y rendimiento:

| Comando | Descripción |
| :--- | :--- |
| `npm start` | Inicia el servidor backend en modo normal. |
| `npm run dev` | Inicia el servidor con supervisión de cambios (`--watch`). |
| `npm run test:api` | Ejecuta pruebas funcionales sobre los endpoints de la API REST. |
| `npm run test:security` | Ejecuta la batería de pruebas de ciberseguridad (RBAC, Rate Limiting, Fail2Ban). |
| `npm run test:wal` | Valida el modo de concurrencia WAL (*Write-Ahead Logging*) en SQLite. |
| `npm run test:db` | Prueba la conexión y esquemas relacionales de la base de datos. |
| `npm run test:e2e` | Ejecuta las pruebas integradas de extremo a extremo (E2E). |

---

## 👥 Matriz de Roles y Credenciales de Demostración

Para fines de evaluación, pruebas y defensa técnica, la pantalla de inicio de sesión incorpora botones de **acceso rápido en 1 clic** con las siguientes credenciales preconfiguradas:

| Rol del Sistema | Correo Institucional | Contraseña | Alcance Operativo |
| :--- | :--- | :--- | :--- |
| **`ADMIN`** | `admin@aurum.com` | `Admin2026*` | Acceso global, edición de reglas de negocio en caliente, métricas SLA y bitácora WORM. |
| **`ASESOR`** | `asesor@aurum.com` | `Venta2026*` | Originación de créditos, cotizador DTI dinámico y carga documental. |
| **`ANALISTA_JUNIOR`** | `analista@aurum.com` | `Analista2026*` | Validación de referencias telefónicas en tareas de riesgo medio (Fork-Join). |
| **`VERIFICADOR`** | `verificador@aurum.com` | `Verif2026*` | Verificación domiciliaria e inspección en terreno (Fork-Join). |
| **`GERENTE_RIESGOS`** | `gerencia@aurum.com` | `Gerencia2026*` | Resolución y dictamen colegiado de expedientes escalados por alto riesgo. |

> [!NOTE]  
> Para una guía completa paso a paso con los 3 casos de prueba en vivo (Aprobación Inmediata, Fork-Join Paralelo y Escalamiento a Gerencia), consulte el documento [CREDENCIALES_OPERATIVAS.md](file:///d:/Escritorio/Proyecto%2022/CREDENCIALES_OPERATIVAS.md) y el [MANUAL_DE_USO.md](file:///d:/Escritorio/Proyecto%2022/MANUAL_DE_USO.md).

---

## 📂 Estructura del Proyecto

```text
proyecto-22/
├── .env.example                   # Plantilla de variables de entorno
├── .gitignore                      # Reglas de exclusión para control de versiones
├── package.json                    # Dependencias y scripts npm
├── server.js                       # Punto de entrada HTTP/HTTPS y configuración de Express
├── database.js                     # Inicialización y capa de acceso a datos SQLite (WAL)
├── security.middleware.js          # Middlewares de seguridad (RBAC, Rate Limit, Fail2Ban)
├── security.logger.js              # Logger forense y eventos de ciberseguridad
├── auth.controller.js              # Controlador de autenticación y sesiones
├── auth.routes.js                  # Rutas para /api/v1/auth
├── credit.controller.js            # Controlador del ciclo de vida del crédito
├── credit.routes.js                # Rutas para /api/v1/credits
├── task.controller.js              # Controlador de tareas paralelas (Fork-Join)
├── task.routes.js                  # Rutas para /api/v1/tasks
├── rule.controller.js              # Controlador de reglas de negocio en caliente
├── rule.routes.js                  # Rutas para /api/v1/rules
├── audit.controller.js             # Controlador de bitácora inmutable WORM
├── audit.routes.js                 # Rutas para /api/v1/audit
├── src/
│   └── services/
│       ├── crypto.service.js       # Cifrado simétrico AES-256-GCM y hashing SHA-256
│       ├── ruleEngine.js           # Motor de evaluación de reglas desacopladas
│       ├── workflowEngine.js       # Orquestador del flujo de estados BPM
│       └── auditService.js         # Servicio de bitácora WORM
├── public/
│   └── index.html                  # Frontend SPA institucional de AURUM BPM
├── tests/
│   └── e2e_completo.spec.js        # Batería de pruebas E2E
├── test-credit-api.js              # Suite de pruebas para la API REST
├── test-security.js                # Suite de pruebas de ciberseguridad y RBAC
├── test-db.js                      # Verificación de conexión a la base de datos
├── verify-db-wal.js                # Verificación de modo WAL
├── iniciar_proyecto.bat            # Script de inicio rápido en 1-clic para Windows
├── CREDENCIALES_OPERATIVAS.md      # Guía detallada de casos de demostración y roles
├── MANUAL_DE_USO.md                # Manual de usuario y operación técnica
└── README.md                       # Documentación técnica principal del repositorio
```

---

## 🔒 Seguridad y Buenas Prácticas

- **Exclusión de Secretos:** Los archivos `.env`, certificados locales (`certs/`) y bases de datos (`*.db`) se encuentran estrictamente excluidos en `.gitignore`.
- **Integridad de Datos:** Toda transición de estado y resolución de tareas queda registrada de forma inmutable con su hash SHA-256 correspondiente.
- **Protección contra Inyecciones:** Consultas preparadas parametrizadas en SQLite y sanitización de entradas mediante `express-validator`.

---

## 📄 Licencia

Este proyecto se distribuye bajo los términos acordados con fines académicos y profesionales.
