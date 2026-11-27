/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Modulo: Configuración y Esquema de Base de Datos SQLite (Modo WAL)
 * Cumplimiento: WORM Inmutable, RBAC Aurum, Reglas Desacopladas y Cifrado
 * ============================================================================
 */

require('dotenv').config();
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();
const { registrarEventoSeguridad } = require('./security.logger');

const DB_PATH = path.isAbsolute(process.env.DB_PATH || '')
  ? process.env.DB_PATH
  : path.resolve(__dirname, process.env.DB_PATH || 'creditos.db');

// Garantizar que el directorio contenedor exista
const dbDir = path.dirname(DB_PATH);
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

// Instancia de conexión a SQLite
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) {
    console.error('[-] Error crítico al abrir la base de datos SQLite:', err.message);
  } else {
    console.log(`[+] Conexión establecida con SQLite en: ${DB_PATH}`);
  }
});

/**
 * Promisificación de métodos SQLite para arquitectura basada en async/await
 */
const dbRun = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) {
        if (err.message && err.message.includes('VIOLACION CRITICA DE AUDITORIA')) {
          registrarEventoSeguridad('WORM_AUDIT_TAMPER_TRIGGER_BLOCKED', null, {
            sql_ejecutado: sql,
            parametros: params,
            error_sqlite: err.message
          }, 'CRITICAL');
        }
        return reject(err);
      }
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
};

const dbGet = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });
};

const dbAll = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve(rows);
    });
  });
};

/**
 * Inicialización de Pragmas de Alto Rendimiento, Esquemas y Triggers WORM
 */
const initDatabase = () => {
  return new Promise((resolve, reject) => {
    db.serialize(async () => {
      try {
        console.log('[*] Aplicando pragmas de alto rendimiento y concurrencia (WAL)...');

        // 1. Pragmas de Concurrencia e Integridad
        await dbRun('PRAGMA foreign_keys = ON;');
        const journalMode = await dbGet('PRAGMA journal_mode = WAL;');
        console.log(`[+] Modo de diario SQLite configurado: ${journalMode.journal_mode.toUpperCase()}`);

        await dbRun('PRAGMA synchronous = NORMAL;');
        await dbRun('PRAGMA busy_timeout = 5000;');
        await dbRun('PRAGMA trusted_schema = OFF;');

        console.log('[*] Verificando y creando esquemas relacionales BPM...');

        // 1.5. Tabla: usuarios (Directorio Institucional Bancario RBAC Aurum)
        // Verificamos si la tabla existente tiene el check antiguo
        const tableInfo = await dbGet("SELECT sql FROM sqlite_master WHERE type='table' AND name='usuarios';");
        if (tableInfo && !tableInfo.sql.includes('ANALISTA_JUNIOR')) {
          console.log('[*] Migrando tabla usuarios para soportar los 5 roles oficiales de AURUM...');
          await dbRun('DROP TABLE IF EXISTS usuarios_antiguo;');
          await dbRun('ALTER TABLE usuarios RENAME TO usuarios_antiguo;');
          await dbRun(`
            CREATE TABLE usuarios (
              id TEXT PRIMARY KEY,
              email TEXT NOT NULL UNIQUE,
              username TEXT NOT NULL UNIQUE,
              password TEXT NOT NULL,
              nombre TEXT NOT NULL,
              role TEXT NOT NULL CHECK (role IN ('ADMIN', 'ASESOR', 'ANALISTA_JUNIOR', 'VERIFICADOR', 'GERENTE_RIESGOS', 'OFICIAL_CAMPO', 'COMITE_RIESGOS', 'AUDITOR_SOX')),
              cargo TEXT,
              departamento TEXT,
              created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
          `);
          await dbRun('DROP TABLE IF EXISTS usuarios_antiguo;');
        } else {
          await dbRun(`
            CREATE TABLE IF NOT EXISTS usuarios (
              id TEXT PRIMARY KEY,
              email TEXT NOT NULL UNIQUE,
              username TEXT NOT NULL UNIQUE,
              password TEXT NOT NULL,
              nombre TEXT NOT NULL,
              role TEXT NOT NULL CHECK (role IN ('ADMIN', 'ASESOR', 'ANALISTA_JUNIOR', 'VERIFICADOR', 'GERENTE_RIESGOS', 'OFICIAL_CAMPO', 'COMITE_RIESGOS', 'AUDITOR_SOX')),
              cargo TEXT,
              departamento TEXT,
              created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
          `);
        }

        // Poblado/Actualización de los 5 usuarios oficiales de la rúbrica AURUM
        const usuariosOficiales = [
          ['usr_admin_01', 'admin@aurum.com', 'admin', 'Admin2026*', 'Carlos D\'Alessandro', 'ADMIN', 'Arquitecto y Administrador del Sistema', 'Tecnología & Seguridad Bancaria'],
          ['usr_asesor_01', 'asesor@aurum.com', 'asesor', 'Venta2026*', 'Valeria Alarcón', 'ASESOR', 'Asesora Senior de Créditos', 'Banca Personas & Ventas'],
          ['usr_analista_01', 'analista@aurum.com', 'analista', 'Analista2026*', 'Javier Morales', 'ANALISTA_JUNIOR', 'Analista Junior de Referencias', 'Mesa de Validación Telefónica'],
          ['usr_verificador_01', 'verificador@aurum.com', 'verificador', 'Verif2026*', 'Marcos Villalba', 'VERIFICADOR', 'Verificador Domiciliario de Campo', 'Operaciones & Terreno'],
          ['usr_gerente_01', 'gerencia@aurum.com', 'gerencia', 'Gerencia2026*', 'Dr. Santiago Morales', 'GERENTE_RIESGOS', 'Gerente de Riesgos y Dictámenes', 'Comité de Riesgos Colegiados']
        ];

        for (const u of usuariosOficiales) {
          await dbRun(`
            INSERT INTO usuarios (id, email, username, password, nombre, role, cargo, departamento)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(email) DO UPDATE SET
              password = excluded.password,
              role = excluded.role,
              nombre = excluded.nombre,
              cargo = excluded.cargo,
              departamento = excluded.departamento;
          `, u);
        }

        // 2. Tabla: solicitudes_credito (Entidad Raíz del Proceso BPM)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS solicitudes_credito (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cliente_nombre TEXT NOT NULL,
            cliente_cedula TEXT NOT NULL,
            ingresos_mensuales REAL NOT NULL CHECK (ingresos_mensuales >= 0),
            monto_solicitado REAL NOT NULL CHECK (monto_solicitado > 0),
            plazo_meses INTEGER NOT NULL CHECK (plazo_meses > 0),
            estado_actual TEXT NOT NULL DEFAULT 'Recibido' CHECK (
              estado_actual IN ('Recibido', 'Revision_Riesgo', 'En_Evaluacion', 'Tareas_Paralelas', 'Aprobado', 'Rechazado', 'Cancelado')
            ),
            nivel_riesgo TEXT DEFAULT 'Pendiente',
            asesor_id TEXT,
            empresa_empleadora TEXT,
            antiguedad_meses INTEGER DEFAULT 12,
            gastos_fijos REAL DEFAULT 0,
            telefono_celular TEXT,
            referencia_personal TEXT,
            articulo_financiar TEXT,
            score_crediticio INTEGER DEFAULT 700,
            dti_ratio REAL DEFAULT 0,
            cedula_cifrada TEXT,
            ingresos_cifrados TEXT,
            kyc_estado TEXT DEFAULT 'Aprobado',
            kyc_detalle TEXT DEFAULT 'Documento de identidad verificado con éxito',
            documento_cedula_mime TEXT,
            documento_cedula_hash TEXT,
            documentos_adjuntos_json TEXT,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
          );
        `);

        // Índices para búsquedas frecuentes
        await dbRun('CREATE INDEX IF NOT EXISTS idx_solicitudes_cedula ON solicitudes_credito(cliente_cedula);');
        await dbRun('CREATE INDEX IF NOT EXISTS idx_solicitudes_estado ON solicitudes_credito(estado_actual);');

        // Columnas defensivas adicionales
        const columnasSolicitudes = await dbAll('PRAGMA table_info(solicitudes_credito);');
        const nombresCol = columnasSolicitudes.map(c => c.name);
        const columnasNuevas = [
          { name: 'updated_at', def: 'DATETIME DEFAULT CURRENT_TIMESTAMP' },
          { name: 'nivel_riesgo', def: "TEXT DEFAULT 'Pendiente'" },
          { name: 'asesor_id', def: 'TEXT' },
          { name: 'empresa_empleadora', def: 'TEXT' },
          { name: 'antiguedad_meses', def: 'INTEGER DEFAULT 12' },
          { name: 'gastos_fijos', def: 'REAL DEFAULT 0' },
          { name: 'telefono_celular', def: 'TEXT' },
          { name: 'referencia_personal', def: 'TEXT' },
          { name: 'articulo_financiar', def: 'TEXT' },
          { name: 'score_crediticio', def: 'INTEGER DEFAULT 700' },
          { name: 'dti_ratio', def: 'REAL DEFAULT 0' },
          { name: 'cedula_cifrada', def: 'TEXT' },
          { name: 'ingresos_cifrados', def: 'TEXT' },
          { name: 'kyc_estado', def: "TEXT DEFAULT 'Aprobado'" },
          { name: 'kyc_detalle', def: "TEXT DEFAULT 'Documento de identidad verificado con éxito'" },
          { name: 'documento_cedula_mime', def: 'TEXT' },
          { name: 'documento_cedula_hash', def: 'TEXT' },
          { name: 'documentos_adjuntos_json', def: 'TEXT' }
        ];

        for (const col of columnasNuevas) {
          if (!nombresCol.includes(col.name)) {
            await dbRun(`ALTER TABLE solicitudes_credito ADD COLUMN ${col.name} ${col.def};`);
          }
        }

        // 3. Tabla: reglas_negocio (Motor de Reglas Dinámicas Desacopladas)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS reglas_negocio (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_regla TEXT NOT NULL UNIQUE,
            condicion_json TEXT NOT NULL,
            accion_resultado TEXT NOT NULL,
            activo INTEGER NOT NULL DEFAULT 1 CHECK (activo IN (0, 1)),
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
          );
        `);

        // Inicializar o actualizar reglas de negocio desacopladas
        const conteoReglas = await dbGet('SELECT COUNT(*) as total FROM reglas_negocio;');
        const reglasSeed = [
          [
            'RULE_01_AUTO_APROBACION',
            JSON.stringify({
              maxMonto: 5000,
              minIngresos: 900,
              minScore: 700,
              maxDti: 35,
              rolAutorizador: 'SISTEMA_AUTO',
              ruta: 'AUTO_APROBAR',
              descripcion: 'Auto-Aprobación instantánea de bajo riesgo (Score >= 700, Monto <= $5,000, DTI <= 35%)'
            }),
            'APROBACION_DIRECTA'
          ],
          [
            'RULE_02_TAREAS_PARALELAS',
            JSON.stringify({
              maxMonto: 15000,
              minIngresos: 600,
              minScore: 600,
              maxDti: 45,
              rolAutorizador: 'ANALISTA + VERIFICADOR',
              ruta: 'RIESGO_MEDIO_PARALELO',
              descripcion: 'Verificación Paralela (Fork-Join) de Domicilio y Referencias Telefónicas'
            }),
            'DISPARAR_TAREAS_PARALELAS'
          ],
          [
            'RULE_03_ESCALAR_GERENCIA',
            JSON.stringify({
              maxMonto: 500000,
              minIngresos: 400,
              minScore: 300,
              maxDti: 65,
              rolAutorizador: 'GERENTE_RIESGOS',
              ruta: 'ESCALAR_GERENCIA',
              descripcion: 'Escalamiento a Gerencia de Riesgos para montos elevados (> $15,000) o perfiles atípicos'
            }),
            'REVISION_GERENCIA'
          ]
        ];

        for (const r of reglasSeed) {
          await dbRun(
            `INSERT INTO reglas_negocio (nombre_regla, condicion_json, accion_resultado, activo)
             VALUES (?, ?, ?, 1)
             ON CONFLICT(nombre_regla) DO UPDATE SET
               condicion_json = excluded.condicion_json,
               accion_resultado = excluded.accion_resultado;`,
            r
          );
        }

        // 4. Tabla: tareas_paralelas (Sub-flujos Fork-Join)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS tareas_paralelas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            solicitud_id INTEGER NOT NULL,
            tipo_tarea TEXT NOT NULL CHECK (
              tipo_tarea IN ('Verificacion_Domicilio', 'Validacion_Referencias', 'Referencias_Telefonicas', 'Validacion_Laboral', 'Consulta_Buro', 'Inspeccion_Garantias')
            ),
            estado TEXT NOT NULL DEFAULT 'Pendiente' CHECK (
              estado IN ('Pendiente', 'En_Proceso', 'Completada', 'Rechazada', 'Cancelada')
            ),
            asignado_a TEXT,
            observaciones TEXT,
            resultado TEXT,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            completed_at DATETIME,
            FOREIGN KEY (solicitud_id) REFERENCES solicitudes_credito(id) ON DELETE RESTRICT
          );
        `);

        // Índices para búsquedas frecuentes
        await dbRun('CREATE INDEX IF NOT EXISTS idx_tareas_solicitud ON tareas_paralelas(solicitud_id);');
        await dbRun('CREATE INDEX IF NOT EXISTS idx_tareas_estado ON tareas_paralelas(estado);');

        // Migración defensiva: columna resultado en tareas_paralelas
        const colTareas = await dbAll('PRAGMA table_info(tareas_paralelas);');
        const nombresColTareas = colTareas.map(c => c.name);
        if (!nombresColTareas.includes('resultado')) {
          await dbRun('ALTER TABLE tareas_paralelas ADD COLUMN resultado TEXT;');
        }

        // 5. Tabla: audit_logs (Bitácora Inmutable WORM Oficial - Requisito Rúbrica)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            responsable TEXT NOT NULL,
            accion TEXT NOT NULL,
            solicitud_id INTEGER,
            tiempo_ms REAL DEFAULT 0,
            transicion_estado TEXT,
            estado_anterior TEXT,
            estado_nuevo TEXT,
            estado_json TEXT,
            hash_sha256 TEXT,
            ip TEXT,
            FOREIGN KEY (solicitud_id) REFERENCES solicitudes_credito(id) ON DELETE SET NULL
          );
        `);

        await dbRun('CREATE INDEX IF NOT EXISTS idx_audit_logs_solicitud ON audit_logs(solicitud_id);');
        await dbRun('CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);');

        // Triggers WORM para audit_logs
        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_update_audit_logs
          BEFORE UPDATE ON audit_logs
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en audit_logs son estrictamente inmutables. Operacion UPDATE denegada.');
          END;
        `);

        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_audit_logs
          BEFORE DELETE ON audit_logs
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en audit_logs son estrictamente inmutables. Operacion DELETE denegada.');
          END;
        `);

        // 6. Tablas históricas de compatibilidad (bitacora_auditoria & trazabilidad_auditoria)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS bitacora_auditoria (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            solicitud_id INTEGER,
            accion TEXT NOT NULL,
            usuario_responsable TEXT NOT NULL,
            resultado TEXT,
            FOREIGN KEY (solicitud_id) REFERENCES solicitudes_credito(id) ON DELETE SET NULL
          );
        `);

        await dbRun(`
          CREATE TABLE IF NOT EXISTS trazabilidad_auditoria (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            solicitud_id INTEGER,
            accion TEXT NOT NULL,
            usuario_responsable TEXT NOT NULL,
            resultado TEXT,
            FOREIGN KEY (solicitud_id) REFERENCES solicitudes_credito(id) ON DELETE SET NULL
          );
        `);

        // Triggers WORM para bitacora_auditoria
        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_update_bitacora_auditoria
          BEFORE UPDATE ON bitacora_auditoria
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en bitacora_auditoria son estrictamente inmutables. Operacion UPDATE denegada.');
          END;
        `);

        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_bitacora_auditoria
          BEFORE DELETE ON bitacora_auditoria
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en bitacora_auditoria son estrictamente inmutables. Operacion DELETE denegada.');
          END;
        `);

        // Triggers WORM para trazabilidad_auditoria
        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_update_trazabilidad_auditoria
          BEFORE UPDATE ON trazabilidad_auditoria
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en trazabilidad_auditoria son estrictamente inmutables. Operacion UPDATE denegada.');
          END;
        `);

        await dbRun(`
          CREATE TRIGGER IF NOT EXISTS trg_prevent_delete_trazabilidad_auditoria
          BEFORE DELETE ON trazabilidad_auditoria
          BEGIN
            SELECT RAISE(ABORT, 'VIOLACION CRITICA DE AUDITORIA: Los registros en trazabilidad_auditoria son estrictamente inmutables. Operacion DELETE denegada.');
          END;
        `);

        // 7. Tabla: notificaciones (Email & SMS Automáticos)
        await dbRun(`
          CREATE TABLE IF NOT EXISTS notificaciones (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            solicitud_id INTEGER,
            tipo TEXT NOT NULL CHECK (tipo IN ('EMAIL', 'SMS', 'PUSH')),
            destinatario TEXT NOT NULL,
            asunto TEXT,
            mensaje TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'ENVIADO',
            FOREIGN KEY (solicitud_id) REFERENCES solicitudes_credito(id) ON DELETE SET NULL
          );
        `);

        await dbRun('CREATE INDEX IF NOT EXISTS idx_notif_solicitud ON notificaciones(solicitud_id);');

        console.log('[+] Esquemas bancarios, usuarios oficiales AURUM y triggers WORM inicializados exitosamente.');
        resolve(db);
      } catch (error) {
        console.error('[-] Error durante la inicialización de la base de datos:', error);
        reject(error);
      }
    });
  });
};

/**
 * Helper maestro para registrar eventos en la bitácora inmutable audit_logs
 * y sincronizar con bitacora_auditoria para compatibilidad total
 */
const registrarLogAuditoria = async ({
  responsable = 'SISTEMA_BPM',
  accion = 'EVENTO_GENERAL',
  solicitudId = null,
  tiempoMs = 0,
  transicion = null,
  estadoAnterior = null,
  estadoNuevo = null,
  estadoJson = null,
  hashSha256 = null,
  ip = '127.0.0.1'
}) => {
  const { generarHashAuditoria } = require('./src/services/crypto.service');

  const jsonStr = typeof estadoJson === 'object' ? JSON.stringify(estadoJson) : (estadoJson || '{}');
  const transicionStr = transicion || (estadoAnterior && estadoNuevo ? `${estadoAnterior} -> ${estadoNuevo}` : 'N/A');

  // Obtener último hash registrado para encadenamiento
  let lastHash = '0'.repeat(64);
  try {
    const lastRow = await dbGet('SELECT hash_sha256 FROM audit_logs WHERE hash_sha256 IS NOT NULL ORDER BY id DESC LIMIT 1;');
    if (lastRow && lastRow.hash_sha256) {
      lastHash = lastRow.hash_sha256;
    }
  } catch {}

  const finalHash = hashSha256 || generarHashAuditoria(lastHash, {
    responsable,
    accion,
    solicitudId,
    transicion: transicionStr,
    tiempoMs,
    jsonStr,
    timestamp: Date.now()
  });

  const res = await dbRun(`
    INSERT INTO audit_logs (
      responsable, accion, solicitud_id, tiempo_ms, transicion_estado,
      estado_anterior, estado_nuevo, estado_json, hash_sha256, ip
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
  `, [
    responsable, accion, solicitudId ? Number(solicitudId) : null,
    Number(tiempoMs) || 0, transicionStr, estadoAnterior, estadoNuevo,
    jsonStr, finalHash, ip
  ]);

  // Sincronizar en bitacora_auditoria para compatibilidad
  try {
    await dbRun(`
      INSERT INTO bitacora_auditoria (solicitud_id, accion, usuario_responsable, resultado)
      VALUES (?, ?, ?, ?);
    `, [
      solicitudId ? Number(solicitudId) : null,
      accion,
      responsable || 'SISTEMA_BPM',
      jsonStr
    ]);
  } catch {}

  return { id: res.lastID, hash: finalHash };
};

module.exports = {
  db,
  dbRun,
  dbGet,
  dbAll,
  initDatabase,
  registrarLogAuditoria
};
