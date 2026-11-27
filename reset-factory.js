/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: reset-factory.js
 * Descripción: Script de Restauración a Estado de Fábrica (100% Limpio para Demo)
 *              - Limpia solicitudes, tareas paralelas, logs de prueba y notificaciones.
 *              - Restaura contadores de autoincremento a 1.
 *              - Siembras oficiales: 5 usuarios institucionales RBAC.
 *              - 2 expedientes crediticios impecables con documentos SVG y cifrado AES-256-GCM.
 *              - Trazabilidad inicial WORM encadenada bajo SHA-256.
 * ============================================================================
 */

require('dotenv').config();
const { dbRun, dbGet, dbAll, initDatabase } = require('./database');
const { cifrarAES256GCM } = require('./src/services/crypto.service');
const {
  generarCedulaSinteticaSVG,
  generarComprobanteIngresosSVG,
  generarPlanillaServicioSVG
} = require('./credit.controller');

async function ejecutarResetFabrica() {
  console.log('\n============================================================');
  console.log('🔄 RESTAURANDO SISTEMA AURUM BPM CORE A ESTADO DE FÁBRICA');
  console.log('============================================================\n');

  // Asegurar que la estructura base y pragmas WAL estén cargados
  await initDatabase();

  console.log('[1/7] Deshabilitando temporalmente triggers de inmutabilidad WORM...');
  const triggersADesactivar = [
    'trg_prevent_update_audit_logs',
    'trg_prevent_delete_audit_logs',
    'trg_prevent_update_bitacora_auditoria',
    'trg_prevent_delete_bitacora_auditoria',
    'trg_prevent_update_trazabilidad_auditoria',
    'trg_prevent_delete_trazabilidad_auditoria'
  ];

  for (const trg of triggersADesactivar) {
    await dbRun(`DROP TRIGGER IF EXISTS ${trg};`);
  }

  console.log('[2/7] Purgando registros transaccionales y de prueba residuales...');
  await dbRun('DROP TABLE IF EXISTS tareas_paralelas;');
  await dbRun(`
    CREATE TABLE tareas_paralelas (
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
  await dbRun('CREATE INDEX IF NOT EXISTS idx_tareas_solicitud ON tareas_paralelas(solicitud_id);');
  await dbRun('CREATE INDEX IF NOT EXISTS idx_tareas_estado ON tareas_paralelas(estado);');

  await dbRun('DELETE FROM solicitudes_credito;');
  await dbRun('DELETE FROM audit_logs;');
  await dbRun('DELETE FROM bitacora_auditoria;');
  await dbRun('DELETE FROM trazabilidad_auditoria;');
  await dbRun('DELETE FROM notificaciones;');

  // Reiniciar secuencias de SQLite para que los IDs comiencen desde 1
  try {
    await dbRun(`
      DELETE FROM sqlite_sequence
      WHERE name IN (
        'solicitudes_credito',
        'tareas_paralelas',
        'audit_logs',
        'bitacora_auditoria',
        'trazabilidad_auditoria',
        'notificaciones'
      );
    `);
  } catch (seqErr) {
    // sqlite_sequence puede no existir si la tabla nunca tuvo autoincrement
  }

  console.log('[3/7] Re-activando triggers de inmutabilidad WORM estricta...');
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

  console.log('[4/7] Verificando directorio de los 5 usuarios institucionales RBAC...');
  const usuariosOficiales = [
    [
      'usr_admin_01',
      'admin@aurum.com',
      'admin',
      'Admin2026*',
      "Carlos D'Alessandro",
      'ADMIN',
      'Arquitecto y Administrador del Sistema',
      'Tecnología & Seguridad Bancaria'
    ],
    [
      'usr_asesor_01',
      'asesor@aurum.com',
      'asesor',
      'Venta2026*',
      'Valeria Alarcón',
      'ASESOR',
      'Asesora Senior de Créditos',
      'Banca Personas & Ventas'
    ],
    [
      'usr_analista_01',
      'analista@aurum.com',
      'analista',
      'Analista2026*',
      'Javier Morales',
      'ANALISTA_JUNIOR',
      'Analista Junior de Referencias',
      'Mesa de Validación Telefónica'
    ],
    [
      'usr_verificador_01',
      'verificador@aurum.com',
      'verificador',
      'Verif2026*',
      'Marcos Villalba',
      'VERIFICADOR',
      'Verificador Domiciliario de Campo',
      'Operaciones & Terreno'
    ],
    [
      'usr_gerente_01',
      'gerencia@aurum.com',
      'gerencia',
      'Gerencia2026*',
      'Dr. Santiago Morales',
      'GERENTE_RIESGOS',
      'Gerente de Riesgos y Dictámenes',
      'Comité de Riesgos Colegiados'
    ]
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

  console.log('[5/7] Insertando solicitudes de crédito institucionales modelo...');
  // Expediente 1: Sofía Salgado (Auto-Aprobado por RULE_01)
  const cedula1 = '0928374651';
  const nombre1 = 'Sofía Salgado';
  const empresa1 = 'Banco Internacional S.A.';
  const ingresos1 = 1600.0;
  const docs1 = {
    cedula_data_url: generarCedulaSinteticaSVG(cedula1, nombre1),
    rol_pagos_data_url: generarComprobanteIngresosSVG(cedula1, nombre1, empresa1, ingresos1),
    planilla_servicio_data_url: generarPlanillaServicioSVG(cedula1, nombre1, 'Av. 9 de Octubre y Pedro Carbo, Guayaquil'),
    fecha_emision: new Date().toISOString()
  };

  await dbRun(`
    INSERT INTO solicitudes_credito (
      id, cliente_nombre, cliente_cedula, ingresos_mensuales, monto_solicitado, plazo_meses,
      estado_actual, nivel_riesgo, asesor_id, empresa_empleadora, antiguedad_meses,
      gastos_fijos, telefono_celular, referencia_personal, articulo_financiar,
      score_crediticio, dti_ratio, cedula_cifrada, ingresos_cifrados,
      kyc_estado, kyc_detalle, documento_cedula_mime, documentos_adjuntos_json
    ) VALUES (
      1, ?, ?, ?, ?, ?,
      'Aprobado', 'Bajo', 'usr_asesor_01', ?, 42,
      200.0, '0995123498', 'Elena Torres - 0984123987', 'Crédito Electrodomésticos y Tecnología',
      840, 15.3, ?, ?,
      'Aprobado', 'Documento de identidad verificado con éxito (Cédula de Ciudadanía - OCR Módulo 10)',
      'image/svg+xml', ?
    );
  `, [
    nombre1,
    cedula1,
    ingresos1,
    490.0,
    12,
    empresa1,
    cifrarAES256GCM(cedula1),
    cifrarAES256GCM(ingresos1.toString()),
    JSON.stringify(docs1)
  ]);

  // Expediente 2: Diego Montalvo (Tareas Paralelas Fork-Join por RULE_02)
  const cedula2 = '1719283747';
  const nombre2 = 'Diego Montalvo';
  const empresa2 = 'Logística Express Ltda.';
  const ingresos2 = 1100.0;
  const docs2 = {
    cedula_data_url: generarCedulaSinteticaSVG(cedula2, nombre2),
    rol_pagos_data_url: generarComprobanteIngresosSVG(cedula2, nombre2, empresa2, ingresos2),
    planilla_servicio_data_url: generarPlanillaServicioSVG(cedula2, nombre2, 'Av. de los Shyris y Naciones Unidas, Quito'),
    fecha_emision: new Date().toISOString()
  };

  await dbRun(`
    INSERT INTO solicitudes_credito (
      id, cliente_nombre, cliente_cedula, ingresos_mensuales, monto_solicitado, plazo_meses,
      estado_actual, nivel_riesgo, asesor_id, empresa_empleadora, antiguedad_meses,
      gastos_fijos, telefono_celular, referencia_personal, articulo_financiar,
      score_crediticio, dti_ratio, cedula_cifrada, ingresos_cifrados,
      kyc_estado, kyc_detalle, documento_cedula_mime, documentos_adjuntos_json
    ) VALUES (
      2, ?, ?, ?, ?, ?,
      'Tareas_Paralelas', 'Medio', 'usr_asesor_01', ?, 14,
      250.0, '0983214567', 'Marco Vera - 0997654321', 'Línea Blanca Completa Hogar',
      695, 30.1, ?, ?,
      'Aprobado', 'Documento de identidad verificado con éxito (Cédula de Ciudadanía - OCR Módulo 10)',
      'image/svg+xml', ?
    );
  `, [
    nombre2,
    cedula2,
    ingresos2,
    1450.0,
    18,
    empresa2,
    cifrarAES256GCM(cedula2),
    cifrarAES256GCM(ingresos2.toString()),
    JSON.stringify(docs2)
  ]);

  console.log('[6/7] Creando tareas paralelas modelo para Expediente SOL-1002...');
  // Tarea 1: Validación Telefónica (Completada por Analista Junior)
  await dbRun(`
    INSERT INTO tareas_paralelas (
      id, solicitud_id, tipo_tarea, estado, asignado_a, observaciones, resultado, completed_at
    ) VALUES (
      1, 2, 'Validacion_Referencias', 'Completada', 'usr_analista_01',
      'Referencias telefónicas personales y laborales confirmadas exitosamente. Empleador certifica estabilidad laboral.',
      'APROBADO', CURRENT_TIMESTAMP
    );
  `);

  // Tarea 2: Verificación Domiciliaria (Pendiente para Verificador de Campo)
  await dbRun(`
    INSERT INTO tareas_paralelas (
      id, solicitud_id, tipo_tarea, estado, asignado_a, observaciones, resultado
    ) VALUES (
      2, 2, 'Verificacion_Domicilio', 'Pendiente', 'usr_verificador_01',
      'Visita técnica de campo programada para validación presencial de arraigo y habitabilidad.',
      NULL
    );
  `);

  console.log('[7/7] Registrando bitácora forense WORM inicial y notificaciones...');
  const { registrarLogAuditoria } = require('./database');

  await registrarLogAuditoria({
    responsable: 'ADMIN (admin@aurum.com)',
    accion: 'SISTEMA_RESTAURADO_FABRICA',
    solicitudId: null,
    tiempoMs: 12.5,
    transicion: 'OFFLINE -> READY',
    estadoAnterior: 'RESET',
    estadoNuevo: 'OPERATIVO',
    estadoJson: { motivo: 'Puesta a punto de fábrica para demostración ejecutiva' }
  });

  await registrarLogAuditoria({
    responsable: 'ASESOR (asesor@aurum.com)',
    accion: 'SOLICITUD_ORIGINADA_AES256',
    solicitudId: 1,
    tiempoMs: 138.2,
    transicion: 'NUEVA -> Aprobado',
    estadoAnterior: 'NUEVA',
    estadoNuevo: 'Aprobado',
    estadoJson: { regla: 'RULE_01_AUTO_APROBACION', score: 840, dti: 15.3 }
  });

  await registrarLogAuditoria({
    responsable: 'MOTOR_BPM',
    accion: 'DISPARO_TAREAS_PARALELAS_FORK',
    solicitudId: 2,
    tiempoMs: 152.0,
    transicion: 'NUEVA -> Tareas_Paralelas',
    estadoAnterior: 'NUEVA',
    estadoNuevo: 'Tareas_Paralelas',
    estadoJson: { regla: 'RULE_02_TAREAS_PARALELAS', tareas: ['Validacion_Referencias', 'Verificacion_Domicilio'] }
  });

  // Notificación institucional inicial
  await dbRun(`
    INSERT INTO notificaciones (solicitud_id, tipo, destinatario, asunto, mensaje, estado)
    VALUES (
      1, 'EMAIL', 'ssalgado@correo.com',
      'Crédito SOL-1001 Auto-Aprobado',
      'Estimada Sofía Salgado, su solicitud de crédito por $490.00 USD ha sido aprobada de forma inmediata.',
      'ENVIADO'
    );
  `);

  // Checkpoint de SQLite WAL para persistir físicamente los cambios
  await dbRun('PRAGMA wal_checkpoint(TRUNCATE);');

  console.log('\n[✔] RESTAURACIÓN A ESTADO DE FÁBRICA COMPLETADA CON ÉXITO:');
  console.log('    • 5 Usuarios institucionales preconfigurados (Admin, Asesor, Analista, Verificador, Gerente).');
  console.log('    • 2 Solicitudes formales de ejemplo (SOL-1001 Aprobada, SOL-1002 en Fork-Join con 2 tareas).');
  console.log('    • Bitácora WORM inmutable reiniciada con sellos criptográficos SHA-256.');
  console.log('    • Archivo WAL consolidado y libre de registros residuales.\n');

  return {
    exito: true,
    usuarios: 5,
    solicitudes: 2,
    tareas: 2,
    timestamp: new Date().toISOString()
  };
}

// Ejecución directa si se invoca con: node reset-factory.js
if (require.main === module) {
  ejecutarResetFabrica()
    .then(() => {
      process.exit(0);
    })
    .catch((err) => {
      console.error('[-] Error crítico durante el reseteo a fábrica:', err);
      process.exit(1);
    });
}

module.exports = { ejecutarResetFabrica };
