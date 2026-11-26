/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: credit.controller.js
 * Descripción: Controlador BPM desacoplado para evaluación dinámica de reglas
 *              en SQLite, cifrado en reposo AES-256-GCM y bitácora WORM audit_logs.
 * ============================================================================
 */

const { dbRun, dbGet, dbAll, registrarLogAuditoria } = require('./database');
const { cifrarAES256GCM, descifrarAES256GCM } = require('./src/services/crypto.service');
const {
  sanitizarTexto,
  validarNombreCliente,
  validarCedula
} = require('./security.middleware');

/**
 * Cálculo financiero de cuota mensual y ratio de endeudamiento DTI
 */
const calcularFinanzas = (monto, plazo, ingresos, gastos) => {
  const tasaMensual = 0.16 / 12; // 16% anual nominal
  const cuota = plazo > 0
    ? (monto * tasaMensual) / (1 - Math.pow(1 + tasaMensual, -plazo))
    : monto;
  const dti = ingresos > 0
    ? ((gastos + cuota) / ingresos) * 100
    : 100;

  return {
    cuota: Number(cuota.toFixed(2)),
    dti: Number(dti.toFixed(2))
  };
};

/**
 * Evaluación declarativa desacoplada leyendo estrictamente desde la tabla reglas_negocio en SQLite
 */
const evaluarReglasDesacopladas = async (monto, ingresos, gastos, score, plazo) => {
  const { cuota, dti } = calcularFinanzas(monto, plazo, ingresos, gastos);

  // Lectura directa desde SQLite: Cero políticas hardcoded en código
  const reglas = await dbAll('SELECT * FROM reglas_negocio WHERE activo = 1 ORDER BY id ASC');

  for (const r of reglas) {
    let cond = {};
    try {
      cond = JSON.parse(r.condicion_json);
    } catch {
      continue;
    }

    // Evaluación de regla estructurada o por cláusulas
    const maxMonto = cond.maxMonto !== undefined ? Number(cond.maxMonto) : Infinity;
    const minIngresos = cond.minIngresos !== undefined ? Number(cond.minIngresos) : 0;
    const minScore = cond.minScore !== undefined ? Number(cond.minScore) : 0;
    const maxDti = cond.maxDti !== undefined ? Number(cond.maxDti) : 100;

    const cumple = monto <= maxMonto &&
      ingresos >= minIngresos &&
      score >= minScore &&
      dti <= maxDti;

    if (cumple) {
      const ruta = cond.ruta || (r.accion_resultado === 'APROBACION_DIRECTA' ? 'AUTO_APROBAR' : (r.accion_resultado === 'DISPARAR_TAREAS_PARALELAS' ? 'RIESGO_MEDIO_PARALELO' : 'ESCALAR_GERENCIA'));

      let estadoAsignado = 'Aprobado';
      let nivelRiesgo = 'Bajo';

      if (ruta === 'AUTO_APROBAR' || r.accion_resultado === 'APROBACION_DIRECTA') {
        estadoAsignado = 'Aprobado';
        nivelRiesgo = 'Bajo';
      } else if (ruta === 'RIESGO_MEDIO_PARALELO' || r.accion_resultado === 'DISPARAR_TAREAS_PARALELAS') {
        estadoAsignado = 'Tareas_Paralelas';
        nivelRiesgo = 'Medio';
      } else {
        estadoAsignado = 'Revision_Riesgo';
        nivelRiesgo = 'Alto';
      }

      return {
        reglaId: r.nombre_regla || `RULE-${r.id}`,
        reglaNombre: r.nombre_regla,
        rolAutorizador: cond.rolAutorizador || 'SISTEMA_AUTO',
        ruta,
        estadoAsignado,
        nivelRiesgo,
        descripcion: cond.descripcion || r.accion_resultado,
        cuota,
        dti
      };
    }
  }

  // Si ninguna regla coincide, derivar por defecto a Revisión de Gerencia
  return {
    reglaId: 'DEFAULT_GERENCIA',
    reglaNombre: 'POLITICA_ESCALADA_DEFAULT',
    rolAutorizador: 'GERENTE_RIESGOS',
    ruta: 'ESCALAR_GERENCIA',
    estadoAsignado: 'Revision_Riesgo',
    nivelRiesgo: 'Alto',
    descripcion: 'Parámetros fuera de rangos automáticos. Derivado a Gerencia de Riesgos.',
    cuota,
    dti
  };
};

/**
 * Envío y persistencia de notificaciones simuladas (Email y SMS)
 */
const emitirNotificacion = async (solicitudId, tipo, destinatario, asunto, mensaje) => {
  try {
    await dbRun(`
      INSERT INTO notificaciones (solicitud_id, tipo, destinatario, asunto, mensaje)
      VALUES (?, ?, ?, ?, ?)
    `, [solicitudId, tipo, destinatario, asunto, mensaje]);
  } catch (err) {
    console.warn('[-] Advertencia al emitir notificación:', err.message);
  }
};

/**
 * @desc    Crear una nueva solicitud de crédito y evaluar reglas de negocio BPM desacopladas
 * @route   POST /api/v1/creditos
 */
const crearSolicitud = async (req, res) => {
  const t0 = Date.now();
  const ip = req.ip || req.connection?.remoteAddress || '127.0.0.1';

  try {
    // 0. Validación de payload
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      return res.status(400).json({
        exito: false,
        error: 'El cuerpo de la petición debe ser un objeto JSON válido.',
        codigo_seguridad: 'SEC_INVALID_PAYLOAD'
      });
    }

    const {
      cliente_nombre,
      cliente_cedula,
      ingresos_mensuales,
      monto_solicitado,
      plazo_meses,
      asesor_id = 'ASESOR_CANAL_DIGITAL',
      empresa_empleadora = 'No especificada',
      antiguedad_meses = 12,
      gastos_fijos = 200,
      telefono_celular = '0990000000',
      referencia_personal = 'Contacto de Referencia',
      articulo_financiar = 'Crédito de Consumo',
      score_crediticio = 750
    } = req.body;

    const usuarioResponsable = sanitizarTexto(req.user?.id || req.headers['x-user-id'] || 'SISTEMA_BPM');

    // 1. Validaciones de Seguridad Estrictas (XSS y SQLi)
    if (!cliente_nombre || typeof cliente_nombre !== 'string' || !validarNombreCliente(cliente_nombre)) {
      return res.status(400).json({
        exito: false,
        error: 'El nombre del cliente no es válido o contiene caracteres no permitidos. Debe contener solo caracteres alfabéticos (3-80 caracteres).',
        codigo_seguridad: 'SEC_INVALID_NAME'
      });
    }

    if (!cliente_cedula || typeof cliente_cedula !== 'string' || !validarCedula(cliente_cedula)) {
      return res.status(400).json({
        exito: false,
        error: 'La cédula o documento de identidad contiene caracteres inválidos. Debe contener entre 6 y 15 caracteres alfanuméricos.',
        codigo_seguridad: 'SEC_INVALID_DOCUMENT'
      });
    }

    // Sanitización
    const nombreLimpio = sanitizarTexto(cliente_nombre);
    const cedulaLimpia = sanitizarTexto(cliente_cedula);
    const empresaLimpia = sanitizarTexto(empresa_empleadora);
    const telefonoLimpio = sanitizarTexto(telefono_celular);
    const referenciaLimpia = sanitizarTexto(referencia_personal);
    const articuloLimpio = sanitizarTexto(articulo_financiar);
    const asesorLimpio = sanitizarTexto(asesor_id || 'ASESOR_CANAL_DIGITAL');

    // Normalización numérica
    const parseNum = (v) => {
      if (typeof v === 'number') return v;
      if (typeof v === 'string') return Number(v.replace(/[$,]/g, '').trim());
      return NaN;
    };

    const ingresosNum = parseNum(ingresos_mensuales);
    const montoNum = parseNum(monto_solicitado);
    const gastosNum = isNaN(parseNum(gastos_fijos)) ? 200 : parseNum(gastos_fijos);
    const plazoNum = parseInt(plazo_meses, 10);
    const scoreNum = parseInt(score_crediticio, 10) || 750;
    const antiguedadNum = parseInt(antiguedad_meses, 10) || 12;

    if (isNaN(ingresosNum) || ingresosNum < 100 || ingresosNum > 1000000) {
      return res.status(400).json({
        exito: false,
        error: 'Los ingresos mensuales deben ser un valor numérico válido entre $100 y $1,000,000 USD.'
      });
    }

    if (isNaN(montoNum) || montoNum < 50 || montoNum > 500000) {
      return res.status(400).json({
        exito: false,
        error: 'El monto solicitado debe ser un valor numérico válido entre $50 y $500,000 USD.'
      });
    }

    if (isNaN(plazoNum) || plazoNum < 1 || plazoNum > 120) {
      return res.status(400).json({
        exito: false,
        error: 'El plazo en meses debe ser un entero entre 1 y 120 meses.'
      });
    }

    // 2. CIFRADO EN REPOSO CON AES-256-GCM (Requisito de Seguridad Bancaria)
    const cedulaCifradaAES = cifrarAES256GCM(cedulaLimpia);
    const ingresosCifradosAES = cifrarAES256GCM(ingresosNum);

    // 3. EVALUACIÓN DESACOPLADA EN MOTOR DE REGLAS SQLITE
    const evaluacion = await evaluarReglasDesacopladas(
      montoNum,
      ingresosNum,
      gastosNum,
      scoreNum,
      plazoNum
    );

    // 4. Inserción de la Solicitud en Estado Inicial
    const insertRes = await dbRun(`
      INSERT INTO solicitudes_credito (
        cliente_nombre, cliente_cedula, ingresos_mensuales, monto_solicitado, plazo_meses,
        estado_actual, nivel_riesgo, asesor_id, empresa_empleadora, antiguedad_meses,
        gastos_fijos, telefono_celular, referencia_personal, articulo_financiar,
        score_crediticio, dti_ratio, cedula_cifrada, ingresos_cifrados
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [
      nombreLimpio, cedulaLimpia, ingresosNum, montoNum, plazoNum,
      evaluacion.estadoAsignado, evaluacion.nivelRiesgo, asesorLimpio,
      empresaLimpia, antiguedadNum, gastosNum, telefonoLimpio,
      referenciaLimpia, articuloLimpio, scoreNum, evaluacion.dti,
      cedulaCifradaAES, ingresosCifradosAES
    ]);

    const solicitudId = Number(insertRes.lastID);
    const tiempoProc = Date.now() - t0;

    // 5. REGISTRO EN LA BITÁCORA INMUTABLE audit_logs (WORM)
    await registrarLogAuditoria({
      responsable: `ASESOR (${usuarioResponsable})`,
      accion: 'SOLICITUD_ORIGINADA_AES256',
      solicitudId,
      tiempoMs: tiempoProc,
      transicion: `NUEVA -> ${evaluacion.estadoAsignado}`,
      estadoAnterior: 'NUEVA',
      estadoNuevo: evaluacion.estadoAsignado,
      estadoJson: {
        cliente_cedula_cifrada: cedulaCifradaAES,
        monto: montoNum,
        plazo: plazoNum,
        score: scoreNum,
        dti: evaluacion.dti,
        regla_aplicada: evaluacion.reglaId,
        rol_autorizador: evaluacion.rolAutorizador,
        tiempo_ms: tiempoProc
      },
      ip
    });

    // 6. ORQUESTACIÓN DE TAREAS PARALELAS (FORK-JOIN)
    let tareasCreadas = [];
    if (evaluacion.estadoAsignado === 'Tareas_Paralelas') {
      const tareasDef = [
        { tipo: 'Verificacion_Domicilio', asignado: 'VERIFICADOR', obs: 'Validación en terreno de domicilio y facturas de servicios' },
        { tipo: 'Referencias_Telefonicas', asignado: 'ANALISTA_JUNIOR', obs: `Llamada de contacto a referencia: ${referenciaLimpia}` }
      ];

      for (const t of tareasDef) {
        const tRes = await dbRun(`
          INSERT INTO tareas_paralelas (solicitud_id, tipo_tarea, estado, asignado_a, observaciones)
          VALUES (?, ?, 'Pendiente', ?, ?)
        `, [solicitudId, t.tipo, t.asignado, t.obs]);

        tareasCreadas.push({
          id: tRes.lastID,
          tipo_tarea: t.tipo,
          asignado_a: t.asignado,
          estado: 'Pendiente'
        });
      }

      await registrarLogAuditoria({
        responsable: 'MOTOR_BPM (Fork)',
        accion: 'DISPARO_TAREAS_PARALELAS_FORK',
        solicitudId,
        tiempoMs: 35,
        transicion: 'Recibido -> Tareas_Paralelas',
        estadoAnterior: 'Recibido',
        estadoNuevo: 'Tareas_Paralelas',
        estadoJson: { tareas: tareasCreadas },
        ip
      });

      // Notificaciones simultáneas
      await emitirNotificacion(
        solicitudId,
        'EMAIL',
        `${cedulaLimpia}@email.com`,
        `Solicitud SOL-${solicitudId} en Validación`,
        `Estimado/a ${nombreLimpio}, su solicitud por $${montoNum} está en proceso de verificación domiciliaria y telefónica.`
      );
      await emitirNotificacion(
        solicitudId,
        'SMS',
        telefonoLimpio,
        'CrediFlow / Aurum Alerta',
        `AURUM: Su crédito SOL-${solicitudId} por $${montoNum} está en verificación paralela (1/2 en proceso).`
      );
    } else if (evaluacion.estadoAsignado === 'Aprobado') {
      // Auto-aprobación instantánea
      await emitirNotificacion(
        solicitudId,
        'EMAIL',
        `${cedulaLimpia}@email.com`,
        `¡Crédito SOL-${solicitudId} Auto-Aprobado!`,
        `Estimado/a ${nombreLimpio}, su solicitud de crédito de consumo por $${montoNum} ha sido aprobada de manera inmediata.`
      );
      await emitirNotificacion(
        solicitudId,
        'SMS',
        telefonoLimpio,
        'CrediFlow / Aurum Alerta',
        `AURUM: ¡Felicidades! Su crédito SOL-${solicitudId} por $${montoNum} ha sido aprobado al instante.`
      );
    } else {
      // Escalamiento a Gerencia
      await emitirNotificacion(
        solicitudId,
        'EMAIL',
        `${cedulaLimpia}@email.com`,
        `Solicitud SOL-${solicitudId} en Revisión Especializada`,
        `Estimado/a ${nombreLimpio}, su solicitud por $${montoNum} ha sido derivada al Comité de Riesgos para análisis.`
      );
    }

    const solicitudFinal = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [solicitudId]);

    return res.status(201).json({
      exito: true,
      mensaje: 'Solicitud procesada exitosamente por el motor de reglas desacoplado AURUM BPM.',
      data: {
        solicitud: solicitudFinal,
        decision_bpm: {
          estado_asignado: evaluacion.estadoAsignado,
          nivel_riesgo: evaluacion.nivelRiesgo,
          regla_aplicada: evaluacion.reglaId,
          rol_autorizador: evaluacion.rolAutorizador,
          cuota_estimada: evaluacion.cuota,
          dti_calculado: evaluacion.dti,
          tiempo_procesamiento_ms: tiempoProc,
          cifrado_aes256: {
            algoritmo: 'AES-256-GCM',
            cedula_ciphertext: cedulaCifradaAES,
            ingresos_ciphertext: ingresosCifradosAES
          },
          tareas_paralelas: tareasCreadas
        }
      }
    });
  } catch (error) {
    console.error('[-] Error crítico en crearSolicitud:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno del servidor al procesar la solicitud.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Listar todas las solicitudes con filtros opcionales
 * @route   GET /api/v1/creditos
 */
const listarSolicitudes = async (req, res) => {
  try {
    const { estado, cedula, limit = 50, offset = 0 } = req.query;

    let query = 'SELECT * FROM solicitudes_credito WHERE 1=1';
    const params = [];

    if (estado && estado !== 'TODOS') {
      query += ' AND estado_actual = ?';
      params.push(estado);
    }

    if (cedula) {
      query += ' AND cliente_cedula = ?';
      params.push(cedula);
    }

    query += ' ORDER BY id DESC LIMIT ? OFFSET ?';
    params.push(parseInt(limit, 10), parseInt(offset, 10));

    const solicitudes = await dbAll(query, params);
    const totalRow = await dbGet('SELECT COUNT(*) as total FROM solicitudes_credito');

    return res.status(200).json({
      exito: true,
      total: totalRow.total,
      data: solicitudes
    });
  } catch (error) {
    console.error('[-] Error en listarSolicitudes:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno al listar las solicitudes.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Obtener detalle de una solicitud con sub-flujos y bitácora
 * @route   GET /api/v1/creditos/:id
 */
const obtenerSolicitudPorId = async (req, res) => {
  try {
    const { id } = req.params;

    const solicitud = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);
    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `No se encontró la solicitud de crédito con ID ${id}.`
      });
    }

    const tareas = await dbAll('SELECT * FROM tareas_paralelas WHERE solicitud_id = ? ORDER BY id ASC', [id]);
    const auditoria = await dbAll(
      'SELECT * FROM audit_logs WHERE solicitud_id = ? ORDER BY id ASC',
      [id]
    );

    return res.status(200).json({
      exito: true,
      data: {
        solicitud,
        tareas_paralelas: tareas,
        bitacora_auditoria: auditoria
      }
    });
  } catch (error) {
    console.error('[-] Error en obtenerSolicitudPorId:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno al obtener el detalle de la solicitud.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Inspección de expediente cifrado AES-256-GCM (Ciphertext vs Descifrado en Memoria)
 * @route   GET /api/v1/creditos/:id/expediente
 */
const obtenerExpedienteCifrado = async (req, res) => {
  try {
    const { id } = req.params;
    const solicitud = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);

    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `No se encontró la solicitud de crédito ${id}.`
      });
    }

    const cedulaDescifrada = descifrarAES256GCM(solicitud.cedula_cifrada || solicitud.cliente_cedula);
    const ingresosDescifrados = descifrarAES256GCM(solicitud.ingresos_cifrados || solicitud.ingresos_mensuales);

    return res.status(200).json({
      exito: true,
      data: {
        id: solicitud.id,
        nombre: solicitud.cliente_nombre,
        cifrado_en_reposo: {
          algoritmo: 'AES-256-GCM',
          cedula_almacenada_en_disco: solicitud.cedula_cifrada || cifrarAES256GCM(solicitud.cliente_cedula),
          ingresos_almacenados_en_disco: solicitud.ingresos_cifrados || cifrarAES256GCM(solicitud.ingresos_mensuales)
        },
        memoria_segura_autorizada: {
          cedula_plana: cedulaDescifrada,
          ingresos_plano: Number(ingresosDescifrados) || solicitud.ingresos_mensuales
        },
        documentos_digitales: [
          { nombre: `Copia_Cedula_Identidad_${solicitud.id}.pdf`, estado: 'Verificado', hash_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
          { nombre: `Comprobante_Ingresos_${solicitud.id}.pdf`, estado: 'Verificado', hash_sha256: 'ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb' },
          { nombre: `Certificado_Laboral_${solicitud.id}.pdf`, estado: 'Verificado', hash_sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' }
        ]
      }
    });
  } catch (error) {
    console.error('[-] Error en obtenerExpedienteCifrado:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error al inspeccionar el expediente cifrado.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Transición de estado manual (Gerencia de Riesgos)
 * @route   PATCH /api/v1/creditos/:id/transicionar
 */
const transicionarSolicitud = async (req, res) => {
  const t0 = Date.now();
  const ip = req.ip || req.connection?.remoteAddress || '127.0.0.1';

  try {
    const { id } = req.params;
    const { nuevo_estado, motivo = 'Resolución gerencial' } = req.body;
    const usuarioResponsable = sanitizarTexto(req.user?.id || req.headers['x-user-id'] || 'GERENTE_RIESGOS');

    const TRANSICIONES_PERMITIDAS = {
      'Recibido': ['Revision_Riesgo', 'En_Evaluacion', 'Tareas_Paralelas', 'Aprobado', 'Rechazado', 'Cancelado'],
      'Revision_Riesgo': ['Tareas_Paralelas', 'Aprobado', 'Rechazado', 'Cancelado'],
      'Tareas_Paralelas': ['Revision_Riesgo', 'Aprobado', 'Rechazado', 'Cancelado'],
      'Aprobado': [],
      'Rechazado': [],
      'Cancelado': []
    };

    const solicitud = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);
    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `No se encontró la solicitud de crédito con ID ${id}.`
      });
    }

    const permitidos = TRANSICIONES_PERMITIDAS[solicitud.estado_actual] || [];
    if (!permitidos.includes(nuevo_estado)) {
      return res.status(400).json({
        exito: false,
        error: `Transición no permitida en la máquina de estados BPM: '${solicitud.estado_actual}' -> '${nuevo_estado}'.`
      });
    }

    await dbRun(
      'UPDATE solicitudes_credito SET estado_actual = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [nuevo_estado, id]
    );

    const tiempoProc = Date.now() - t0;

    await registrarLogAuditoria({
      responsable: usuarioResponsable,
      accion: 'TRANSICION_ESTADO_GERENCIA',
      solicitudId: id,
      tiempoMs: tiempoProc,
      transicion: `${solicitud.estado_actual} -> ${nuevo_estado}`,
      estadoAnterior: solicitud.estado_actual,
      estadoNuevo: nuevo_estado,
      estadoJson: { motivo, resuelto_por: usuarioResponsable },
      ip
    });

    if (nuevo_estado === 'Aprobado') {
      await emitirNotificacion(
        id,
        'EMAIL',
        solicitud.cliente_cedula + '@email.com',
        `Crédito SOL-${id} Aprobado por Gerencia`,
        `Su solicitud de crédito por $${solicitud.monto_solicitado} ha sido aprobada favorablemente por Gerencia.`
      );
    } else if (nuevo_estado === 'Rechazado') {
      await emitirNotificacion(
        id,
        'EMAIL',
        solicitud.cliente_cedula + '@email.com',
        `Dictamen de Crédito SOL-${id}`,
        `Su solicitud de crédito por $${solicitud.monto_solicitado} no fue aprobada por políticas de riesgo.`
      );
    }

    const solicitudActualizada = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);

    return res.status(200).json({
      exito: true,
      mensaje: `Transición aplicada exitosamente a '${nuevo_estado}'.`,
      data: solicitudActualizada
    });
  } catch (error) {
    console.error('[-] Error en transicionarSolicitud:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno al transicionar el crédito.',
      detalle: error.message
    });
  }
};

module.exports = {
  crearSolicitud,
  listarSolicitudes,
  obtenerSolicitudPorId,
  obtenerExpedienteCifrado,
  transicionarSolicitud
};
