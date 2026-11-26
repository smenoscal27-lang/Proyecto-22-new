/**
 * Test de Integración: API de Créditos, Motor de Reglas y Auditoría Inmutable
 */

const { initDatabase, db, dbRun, dbAll, dbGet } = require('./database');
const { crearSolicitud, listarSolicitudes, obtenerSolicitudPorId } = require('./credit.controller');

// Mock helpers para Express req y res
const crearMockRes = () => {
  const res = {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(data) {
      this.body = data;
      return this;
    }
  };
  return res;
};

async function ejecutarPruebas() {
  try {
    console.log('\n============================================================');
    console.log('🧪 INICIANDO PRUEBAS DE CONTROLADOR Y MOTOR BPM DE CRÉDITOS');
    console.log('============================================================\n');

    await initDatabase();

    // ------------------------------------------------------------------------
    // CASO 1: Aprobación Directa (Monto <= 5000 e Ingresos > 1000)
    // ------------------------------------------------------------------------
    console.log('[TEST 1] Probando caso: Aprobación Directa (Monto $3,000, Ingresos $2,200)...');
    const req1 = {
      body: {
        cliente_nombre: 'Carlos Mendoza',
        cliente_cedula: '0912345675',
        ingresos_mensuales: 2200,
        monto_solicitado: 3000,
        plazo_meses: 24
      },
      headers: { 'x-user-id': 'CANAL_MOVIL' }
    };
    const res1 = crearMockRes();
    await crearSolicitud(req1, res1);

    console.log(` -> HTTP Code: ${res1.statusCode}`);
    console.log(` -> Estado Asignado: ${res1.body.data.solicitud.estado_actual}`);
    console.log(` -> Nivel Riesgo: ${res1.body.data.solicitud.nivel_riesgo}`);
    if (res1.body.data.solicitud.estado_actual !== 'Aprobado') {
      throw new Error(`Fallo en Test 1: Se esperaba 'Aprobado' pero se obtuvo '${res1.body.data.solicitud.estado_actual}'`);
    }

    const idCaso1 = res1.body.data.solicitud.id;

    // ------------------------------------------------------------------------
    // CASO 2: Tareas Paralelas Fork (Monto $7,500, Ingresos $1,800)
    // ------------------------------------------------------------------------
    console.log('\n[TEST 2] Probando caso: Tareas Paralelas (Monto $7,500, Ingresos $1,800)...');
    const req2 = {
      body: {
        cliente_nombre: 'Ana Valenzuela',
        cliente_cedula: '1723456784',
        ingresos_mensuales: 1800,
        monto_solicitado: 7500,
        plazo_meses: 36
      },
      headers: { 'x-user-id': 'PORTAL_WEB' }
    };
    const res2 = crearMockRes();
    await crearSolicitud(req2, res2);

    console.log(` -> HTTP Code: ${res2.statusCode}`);
    console.log(` -> Estado Asignado: ${res2.body.data.solicitud.estado_actual}`);
    console.log(` -> Tareas instanciadas:`, res2.body.data.decision_bpm.tareas_paralelas.map(t => t.tipo_tarea));
    if (res2.body.data.solicitud.estado_actual !== 'Tareas_Paralelas') {
      throw new Error(`Fallo en Test 2: Se esperaba 'Tareas_Paralelas' pero se obtuvo '${res2.body.data.solicitud.estado_actual}'`);
    }

    const idCaso2 = res2.body.data.solicitud.id;

    // ------------------------------------------------------------------------
    // CASO 3: Revisión de Riesgo / Comité (Monto $22,000)
    // ------------------------------------------------------------------------
    console.log('\n[TEST 3] Probando caso: Revisión de Riesgo (Monto $22,000, Ingresos $3,500)...');
    const req3 = {
      body: {
        cliente_nombre: 'Roberto Gomez',
        cliente_cedula: '1102938477',
        ingresos_mensuales: 3500,
        monto_solicitado: 22000,
        plazo_meses: 48
      },
      headers: { 'x-user-id': 'AGENCIA_CENTRAL' }
    };
    const res3 = crearMockRes();
    await crearSolicitud(req3, res3);

    console.log(` -> HTTP Code: ${res3.statusCode}`);
    console.log(` -> Estado Asignado: ${res3.body.data.solicitud.estado_actual}`);
    console.log(` -> Nivel Riesgo: ${res3.body.data.solicitud.nivel_riesgo}`);
    if (res3.body.data.solicitud.estado_actual !== 'Revision_Riesgo') {
      throw new Error(`Fallo en Test 3: Se esperaba 'Revision_Riesgo' pero se obtuvo '${res3.body.data.solicitud.estado_actual}'`);
    }

    // ------------------------------------------------------------------------
    // CASO 4: Listar Solicitudes
    // ------------------------------------------------------------------------
    console.log('\n[TEST 4] Listando solicitudes registradas...');
    const reqList = { query: {} };
    const resList = crearMockRes();
    await listarSolicitudes(reqList, resList);
    console.log(` -> Total de solicitudes encontradas: ${resList.body.total}`);

    // ------------------------------------------------------------------------
    // CASO 5: Detalle e Inspección de Auditoría Inmutable para Caso 2
    // ------------------------------------------------------------------------
    console.log(`\n[TEST 5] Inspeccionando detalle y bitácora de auditoría para la Solicitud ID: ${idCaso2}...`);
    const reqDetalle = { params: { id: idCaso2 } };
    const resDetalle = crearMockRes();
    await obtenerSolicitudPorId(reqDetalle, resDetalle);

    console.log(` -> Tareas Paralelas registradas: ${resDetalle.body.data.tareas_paralelas.length}`);
    console.log(` -> Eventos de auditoría registrados: ${resDetalle.body.data.bitacora_auditoria.length}`);
    resDetalle.body.data.bitacora_auditoria.forEach((evento, i) => {
      console.log(`    [Evento ${i + 1}] ${evento.accion} | Responsable: ${evento.usuario_responsable} | Fecha: ${evento.timestamp}`);
    });

    // ------------------------------------------------------------------------
    // CASO 6: Validación Real de Documento en Nodo 1 (KYC & Identidad)
    // ------------------------------------------------------------------------
    console.log('\n[TEST 6] Probando rechazo Fail-Fast en Nodo 1 KYC con archivo falso/meme...');
    // 6a. Archivo con Magic Bytes inválidos o texto aleatorio que no es cédula
    const fakeDocB64 = Buffer.from('RIFF....WEBPVP8X....RANDOM_IMAGE_LANDSCAPE_MEME_WITHOUT_ID_DATA').toString('base64');
    const req6 = {
      body: {
        cliente_nombre: 'Mariana Peralta',
        cliente_cedula: '0928374651',
        ingresos_mensuales: 2500,
        monto_solicitado: 3500,
        plazo_meses: 12,
        documento_cedula_b64: fakeDocB64,
        documento_cedula_texto: 'FOTO DE UN PAISAJE DE MONTAÑAS'
      },
      headers: { 'x-user-id': 'CANAL_DIGITAL' }
    };
    const res6 = crearMockRes();
    await crearSolicitud(req6, res6);

    console.log(` -> HTTP Code: ${res6.statusCode}`);
    console.log(` -> Código Seguridad: ${res6.body?.codigo_seguridad}`);
    console.log(` -> Nodo KYC Aprobado: ${res6.body?.nodo_kyc?.aprobado}`);
    console.log(` -> Motivo Rechazo: ${res6.body?.nodo_kyc?.motivo}`);

    if (res6.statusCode !== 400 || res6.body?.nodo_kyc?.aprobado !== false) {
      throw new Error(`Fallo en Test 6: Se esperaba rechazo HTTP 400 en Nodo 1 KYC pero se obtuvo ${res6.statusCode}`);
    }

    const solRechazadaId = res6.body?.data?.solicitud_id;
    const solRechazadaBD = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [solRechazadaId]);
    if (!solRechazadaBD || solRechazadaBD.estado_actual !== 'Rechazado' || solRechazadaBD.kyc_estado !== 'Rechazado') {
      throw new Error('Fallo en Test 6: La solicitud rechazada no fue persistida correctamente en SQLite.');
    }
    console.log(' -> [ÉXITO] Solicitud rechazada correctamente persistida en SQLite con Fail-Fast en KYC.');

    // 6b. Documento sintético oficial válido con datos correctos
    console.log('\n[TEST 6b] Probando documento sintético oficial válido (Registro Civil Ecuador)...');
    const { generarCedulaSinteticaPDF } = require('./security.middleware');
    const validPdfBuffer = generarCedulaSinteticaPDF('0928374651', 'Mariana Peralta');
    const req6b = {
      body: {
        cliente_nombre: 'Mariana Peralta',
        cliente_cedula: '0928374651',
        ingresos_mensuales: 2500,
        monto_solicitado: 3500,
        plazo_meses: 12,
        documento_cedula_b64: validPdfBuffer.toString('base64')
      },
      headers: { 'x-user-id': 'CANAL_DIGITAL' }
    };
    const res6b = crearMockRes();
    await crearSolicitud(req6b, res6b);

    console.log(` -> HTTP Code: ${res6b.statusCode}`);
    console.log(` -> Nodo KYC Aprobado: ${res6b.body?.data?.decision_bpm?.nodo_kyc?.aprobado}`);
    if (res6b.statusCode !== 201 || res6b.body?.data?.decision_bpm?.nodo_kyc?.aprobado !== true) {
      throw new Error('Fallo en Test 6b: Se esperaba aprobación en Nodo 1 KYC con documento oficial válido.');
    }
    console.log(' -> [ÉXITO] Documento oficial verificado con éxito y flujo BPM continuado normalmente.');

    console.log('\n============================================================');
    console.log('✅ TODAS LAS PRUEBAS DE CONTROLADOR Y BPM PASARON CON ÉXITO');
    console.log('============================================================\n');

  } catch (error) {
    console.error('[-] Error durante las pruebas:', error);
  } finally {
    db.close();
  }
}

ejecutarPruebas();

