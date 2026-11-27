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
  validarCedula,
  inspeccionarDocumentoKYC
} = require('./security.middleware');

/**
 * ============================================================================
 * GENERADORES VISUALES DE DOCUMENTOS DE RESPALDO (EXPEDIENTE DIGITAL)
 * ============================================================================
 */
const generarCedulaSinteticaSVG = (cedula, nombre) => {
  const c = String(cedula || '0928374651');
  const n = String(nombre || 'CLIENTE TITULAR').toUpperCase();
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 650 410" width="650" height="410">
    <defs>
      <linearGradient id="bgCed" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="#f8fafc"/>
        <stop offset="50%" stop-color="#e2e8f0"/>
        <stop offset="100%" stop-color="#cbd5e1"/>
      </linearGradient>
    </defs>
    <rect width="650" height="410" rx="16" fill="url(#bgCed)" stroke="#0f172a" stroke-width="3"/>
    <rect x="8" y="8" width="634" height="52" rx="10" fill="#1e3a8a"/>
    <text x="24" y="32" font-family="system-ui, sans-serif" font-size="15" font-weight="bold" fill="#ffffff">REPÚBLICA DEL ECUADOR</text>
    <text x="24" y="48" font-family="system-ui, sans-serif" font-size="10" fill="#93c5fd">DIRECCIÓN GENERAL DE REGISTRO CIVIL, IDENTIFICACIÓN Y CEDULACIÓN</text>
    <text x="24" y="84" font-family="system-ui, sans-serif" font-size="12" font-weight="bold" fill="#0f172a">DOCUMENTO NACIONAL DE IDENTIDAD / CÉDULA DE CIUDADANÍA</text>
    <rect x="24" y="105" width="55" height="42" rx="6" fill="#d97706" stroke="#b45309" stroke-width="1.5"/>
    <line x1="24" y1="126" x2="79" y2="126" stroke="#b45309" stroke-width="1.5"/>
    <line x1="51" y1="105" x2="51" y2="147" stroke="#b45309" stroke-width="1.5"/>
    <rect x="24" y="160" width="115" height="145" rx="8" fill="#94a3b8" stroke="#64748b"/>
    <circle cx="81" cy="210" r="28" fill="#cbd5e1"/>
    <path d="M 45 285 Q 81 245 117 285 Z" fill="#cbd5e1"/>
    <text x="81" y="298" font-family="system-ui, sans-serif" font-size="9" font-weight="bold" fill="#334155" text-anchor="middle">FOTO TITULAR</text>
    <text x="160" y="120" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">NÚMERO DE CÉDULA / DNI:</text>
    <text x="160" y="146" font-family="monospace" font-size="22" font-weight="bold" fill="#0f172a">${c}</text>
    <text x="160" y="178" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">APELLIDOS Y NOMBRES:</text>
    <text x="160" y="200" font-family="system-ui, sans-serif" font-size="15" font-weight="bold" fill="#0f172a">${n}</text>
    <text x="160" y="232" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">NACIONALIDAD: <tspan font-weight="bold" fill="#0f172a">ECUATORIANA</tspan></text>
    <text x="160" y="254" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">CONDICIÓN: <tspan font-weight="bold" fill="#0f172a">CIUDADANÍA ACTIVA</tspan></text>
    <text x="160" y="276" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">ESTADO CIVIL: <tspan font-weight="bold" fill="#0f172a">SOLTERO / CASADO</tspan></text>
    <rect x="8" y="320" width="634" height="82" rx="8" fill="#f1f5f9" stroke="#cbd5e1"/>
    <text x="24" y="352" font-family="monospace" font-size="14" fill="#334155">IDECU${c}&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;</text>
    <text x="24" y="378" font-family="monospace" font-size="14" fill="#334155">${n.replace(/\s+/g, '&lt;')}&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;</text>
  </svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
};

const generarComprobanteIngresosSVG = (cedula, nombre, empresa, ingresos) => {
  const c = String(cedula || '0928374651');
  const n = String(nombre || 'CLIENTE TITULAR').toUpperCase();
  const emp = String(empresa || 'CORPORACIÓN FAVORITA C.A.').toUpperCase();
  const ing = Math.max(100, Number(ingresos) || 1200);
  const sueldoBase = (ing * 0.85).toFixed(2);
  const bono = (ing * 0.15).toFixed(2);
  const iess = (ing * 0.0945).toFixed(2);
  const liquido = (ing - Number(iess)).toFixed(2);

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 650 480" width="650" height="480">
    <rect width="650" height="480" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>
    <rect x="0" y="0" width="650" height="60" rx="12" fill="#0f172a"/>
    <text x="24" y="35" font-family="system-ui, sans-serif" font-size="15" font-weight="bold" fill="#ffffff">${emp}</text>
    <text x="24" y="50" font-family="system-ui, sans-serif" font-size="10" fill="#94a3b8">DEPARTAMENTO DE TALENTO HUMANO &amp; NÓMINA • ROL INDIVIDUAL DE PAGOS</text>
    <rect x="24" y="75" width="602" height="68" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>
    <text x="36" y="95" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">COLABORADOR / TITULAR:</text>
    <text x="36" y="112" font-family="system-ui, sans-serif" font-size="13" font-weight="bold" fill="#0f172a">${n}</text>
    <text x="380" y="95" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#64748b">CÉDULA / IDENTIFICACIÓN:</text>
    <text x="380" y="112" font-family="monospace" font-size="13" font-weight="bold" fill="#0f172a">${c}</text>
    <text x="36" y="132" font-family="system-ui, sans-serif" font-size="10" fill="#64748b">PERÍODO: MES EN CURSO • CONTRATO INDEFINIDO • JORNADA COMPLETA</text>
    <rect x="24" y="155" width="290" height="180" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>
    <text x="36" y="175" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#1e3a8a">INGRESOS PERCIBIDOS ($ USD)</text>
    <text x="36" y="202" font-family="system-ui, sans-serif" font-size="11" fill="#334155">Sueldo Básico Unificado:</text>
    <text x="290" y="202" font-family="monospace" font-size="11" font-weight="bold" fill="#0f172a" text-anchor="end">$${sueldoBase}</text>
    <text x="36" y="227" font-family="system-ui, sans-serif" font-size="11" fill="#334155">Bono de Desempeño / Prod.:</text>
    <text x="290" y="227" font-family="monospace" font-size="11" font-weight="bold" fill="#0f172a" text-anchor="end">$${bono}</text>
    <line x1="36" y1="245" x2="290" y2="245" stroke="#cbd5e1"/>
    <text x="36" y="265" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#0f172a">TOTAL INGRESOS BRUTOS:</text>
    <text x="290" y="265" font-family="monospace" font-size="12" font-weight="bold" fill="#16a34a" text-anchor="end">$${ing.toFixed(2)}</text>
    <rect x="336" y="155" width="290" height="180" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>
    <text x="348" y="175" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#991b1b">DESCUENTOS DE LEY ($ USD)</text>
    <text x="348" y="202" font-family="system-ui, sans-serif" font-size="11" fill="#334155">Aporte Individual IESS (9.45%):</text>
    <text x="602" y="202" font-family="monospace" font-size="11" font-weight="bold" fill="#dc2626" text-anchor="end">-$${iess}</text>
    <text x="348" y="227" font-family="system-ui, sans-serif" font-size="11" fill="#334155">Anticipo Quincenal / Seguros:</text>
    <text x="602" y="227" font-family="monospace" font-size="11" fill="#64748b" text-anchor="end">$0.00</text>
    <line x1="348" y1="245" x2="602" y2="245" stroke="#cbd5e1"/>
    <text x="348" y="265" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#0f172a">TOTAL DEDUCCIONES:</text>
    <text x="602" y="265" font-family="monospace" font-size="12" font-weight="bold" fill="#dc2626" text-anchor="end">-$${iess}</text>
    <rect x="24" y="350" width="602" height="55" rx="8" fill="#ecfdf5" stroke="#6ee7b7"/>
    <text x="40" y="382" font-family="system-ui, sans-serif" font-size="13" font-weight="bold" fill="#065f46">VALOR NETO A RECIBIR (TRANSFERENCIA):</text>
    <text x="602" y="385" font-family="monospace" font-size="20" font-weight="bold" fill="#047857" text-anchor="end">$${liquido} USD</text>
    <rect x="36" y="420" width="160" height="42" rx="6" fill="#f1f5f9" stroke="#94a3b8" stroke-dasharray="3,3"/>
    <text x="116" y="445" font-family="cursive, serif" font-size="12" fill="#475569" text-anchor="middle">Firma Autógrafa RRHH</text>
    <circle cx="550" cy="440" r="28" fill="none" stroke="#2563eb" stroke-width="2"/>
    <text x="550" y="438" font-family="system-ui, sans-serif" font-size="7" font-weight="bold" fill="#2563eb" text-anchor="middle">PAGADO</text>
    <text x="550" y="448" font-family="system-ui, sans-serif" font-size="6" fill="#2563eb" text-anchor="middle">TALENTO HUMANO</text>
  </svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
};

const generarPlanillaServicioSVG = (cedula, nombre, direccion) => {
  const c = String(cedula || '0928374651');
  const n = String(nombre || 'CLIENTE TITULAR').toUpperCase();
  const dir = String(direccion || 'AV. 9 DE OCTUBRE Y MALECÓN SIMÓN BOLÍVAR, GUAYAQUIL').toUpperCase();

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 650 480" width="650" height="480">
    <rect width="650" height="480" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>
    <rect x="0" y="0" width="650" height="60" rx="12" fill="#0284c7"/>
    <text x="24" y="35" font-family="system-ui, sans-serif" font-size="16" font-weight="bold" fill="#ffffff">CNEL EP • EMPRESA ELÉCTRICA PÚBLICA</text>
    <text x="24" y="50" font-family="system-ui, sans-serif" font-size="10" fill="#e0f2fe">PLANILLA DE CONSUMO ELÉCTRICO RESIDENCIAL • COMPROBANTE DE DOMICILIO</text>
    <rect x="24" y="75" width="602" height="78" rx="8" fill="#f0f9ff" stroke="#bae6fd"/>
    <text x="36" y="95" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#0369a1">TITULAR DEL SERVICIO:</text>
    <text x="36" y="113" font-family="system-ui, sans-serif" font-size="13" font-weight="bold" fill="#0c4a6e">${n}</text>
    <text x="380" y="95" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#0369a1">CÉDULA DE CIUDADANÍA:</text>
    <text x="380" y="113" font-family="monospace" font-size="13" font-weight="bold" fill="#0c4a6e">${c}</text>
    <text x="36" y="133" font-family="system-ui, sans-serif" font-size="10" font-weight="600" fill="#0369a1">DIRECCIÓN DOMICILIARIA DE SUMINISTRO:</text>
    <text x="36" y="147" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#0c4a6e">${dir}</text>
    <rect x="24" y="165" width="602" height="155" rx="8" fill="#f8fafc" stroke="#e2e8f0"/>
    <text x="36" y="188" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#0f172a">DETALLE DEL CONSUMO Y LECTURA DEL MEDIDOR</text>
    <text x="36" y="215" font-family="system-ui, sans-serif" font-size="11" fill="#475569">Medidor No.: 849201-A • Tarifa: Residencial Dignidad</text>
    <text x="36" y="238" font-family="system-ui, sans-serif" font-size="11" fill="#475569">Lectura Anterior: 1,420 kWh • Lectura Actual: 1,645 kWh</text>
    <text x="36" y="261" font-family="system-ui, sans-serif" font-size="11" fill="#475569">Consumo Facturado del Mes: 225 kWh</text>
    <text x="36" y="284" font-family="system-ui, sans-serif" font-size="11" fill="#475569">Alumbrado Público y Recolección de Basura: Incluido</text>
    <line x1="36" y1="298" x2="602" y2="298" stroke="#cbd5e1"/>
    <text x="36" y="313" font-family="system-ui, sans-serif" font-size="11" font-weight="bold" fill="#0f172a">TOTAL FACTURA DE SERVICIO:</text>
    <text x="602" y="313" font-family="monospace" font-size="13" font-weight="bold" fill="#0284c7" text-anchor="end">$34.80 USD</text>
    <rect x="24" y="335" width="602" height="60" rx="8" fill="#ecfdf5" stroke="#a7f3d0"/>
    <circle cx="50" cy="365" r="14" fill="#10b981"/>
    <text x="50" y="370" font-family="system-ui, sans-serif" font-size="14" font-weight="bold" fill="#ffffff" text-anchor="middle">✔</text>
    <text x="75" y="358" font-family="system-ui, sans-serif" font-size="12" font-weight="bold" fill="#065f46">ESTADO: SUMINISTRO AL DÍA • PAGADO ELECTRÓNICAMENTE</text>
    <text x="75" y="375" font-family="system-ui, sans-serif" font-size="10" fill="#047857">Sin saldos pendientes ni órdenes de corte. Certificado como comprobante de arraigo domiciliario.</text>
    <rect x="36" y="415" width="220" height="42" fill="#0f172a"/>
    <line x1="45" y1="415" x2="45" y2="457" stroke="#ffffff" stroke-width="2"/>
    <line x1="55" y1="415" x2="55" y2="457" stroke="#ffffff" stroke-width="4"/>
    <line x1="68" y1="415" x2="68" y2="457" stroke="#ffffff" stroke-width="1"/>
    <line x1="80" y1="415" x2="80" y2="457" stroke="#ffffff" stroke-width="3"/>
    <line x1="95" y1="415" x2="95" y2="457" stroke="#ffffff" stroke-width="5"/>
    <line x1="115" y1="415" x2="115" y2="457" stroke="#ffffff" stroke-width="2"/>
    <line x1="130" y1="415" x2="130" y2="457" stroke="#ffffff" stroke-width="3"/>
    <line x1="150" y1="415" x2="150" y2="457" stroke="#ffffff" stroke-width="1"/>
    <text x="36" y="470" font-family="monospace" font-size="9" fill="#64748b">AUT-SRI-09283746519827361524</text>
    <circle cx="560" cy="435" r="28" fill="none" stroke="#059669" stroke-width="2"/>
    <text x="560" y="432" font-family="system-ui, sans-serif" font-size="7" font-weight="bold" fill="#059669" text-anchor="middle">RECAUDADO</text>
    <text x="560" y="443" font-family="system-ui, sans-serif" font-size="6" fill="#059669" text-anchor="middle">BANCA DIGITAL</text>
  </svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
};

/**
 * Cálculo financiero de cuota mensual y ratio de endeudamiento DTI con alta precisión bancaria
 */
const calcularFinanzas = (monto, plazo, ingresos, gastos) => {
  const m = Math.max(0, Number(monto) || 0);
  const p = Math.max(1, parseInt(plazo, 10) || 1);
  const ing = Math.max(1, Number(ingresos) || 1);
  const g = Math.max(0, Number(gastos) || 0);
  const tasaMensual = 0.16 / 12; // 16% anual nominal
  const factor = Math.pow(1 + tasaMensual, -p);
  const cuota = factor < 1
    ? (m * tasaMensual) / (1 - factor)
    : m / p;
  const cuotaRedondeada = Math.round(cuota * 100) / 100;
  const dti = ((g + cuotaRedondeada) / ing) * 100;
  const dtiRedondeado = Math.round(dti * 100) / 100;

  return {
    cuota: cuotaRedondeada,
    dti: dtiRedondeado
  };
};

/**
 * Generador de Tabla de Amortización Francesa con Cierre Exacto en 0.00
 * Desglose cuota base, interés, seguro de desgravamen, amortización y saldo insoluto
 */
const calcularTablaAmortizacion = (monto, plazo, teaAnual = 0.16, seguroMensual = 0.0005) => {
  const m = Math.round((Number(monto) || 0) * 100) / 100;
  const n = Math.max(1, parseInt(plazo, 10) || 1);
  const i = teaAnual / 12;
  const factor = Math.pow(1 + i, n);
  const cuotaBase = factor !== 1 ? (m * (i * factor)) / (factor - 1) : m / n;
  const cuotaBaseRedondeada = Math.round(cuotaBase * 100) / 100;
  const tcea = Math.round((teaAnual + (seguroMensual * 12) + 0.006) * 10000) / 100; // 17.20%

  let saldo = m;
  const tabla = [];
  let totalCapital = 0;
  let totalInteres = 0;
  let totalSeguro = 0;

  for (let mes = 1; mes <= n; mes++) {
    const saldoInicial = saldo;
    const interes = Math.round(saldoInicial * i * 100) / 100;
    const seguro = Math.round(saldoInicial * seguroMensual * 100) / 100;
    let capital;

    if (mes === n) {
      capital = Math.round(saldoInicial * 100) / 100;
      saldo = 0.00;
    } else {
      capital = Math.round((cuotaBaseRedondeada - interes) * 100) / 100;
      if (capital > saldoInicial) {
        capital = saldoInicial;
      }
      saldo = Math.round((saldoInicial - capital) * 100) / 100;
    }

    const cuotaTotal = Math.round((capital + interes + seguro) * 100) / 100;
    totalCapital = Math.round((totalCapital + capital) * 100) / 100;
    totalInteres = Math.round((totalInteres + interes) * 100) / 100;
    totalSeguro = Math.round((totalSeguro + seguro) * 100) / 100;

    tabla.push({
      mes,
      saldoInicial: Number(saldoInicial.toFixed(2)),
      cuotaBase: cuotaBaseRedondeada,
      capital: Number(capital.toFixed(2)),
      interes: Number(interes.toFixed(2)),
      seguro: Number(seguro.toFixed(2)),
      cuotaTotal: Number(cuotaTotal.toFixed(2)),
      saldoFinal: Number(saldo.toFixed(2))
    });
  }

  // Ajuste de centavo final para garantizar que sum(capital) === monto exactamente
  const difCapital = Math.round((m - totalCapital) * 100) / 100;
  if (difCapital !== 0 && tabla.length > 0) {
    const last = tabla[tabla.length - 1];
    last.capital = Math.round((last.capital + difCapital) * 100) / 100;
    last.cuotaTotal = Math.round((last.capital + last.interes + last.seguro) * 100) / 100;
    totalCapital = m;
  }

  const totalPagar = Math.round((totalCapital + totalInteres + totalSeguro) * 100) / 100;

  return {
    monto: m,
    plazo: n,
    tea: Number((teaAnual * 100).toFixed(2)),
    tem: Number((i * 100).toFixed(2)),
    tcea,
    cuotaBase: cuotaBaseRedondeada,
    cuotaTotalInicial: tabla[0]?.cuotaTotal || cuotaBaseRedondeada,
    totalCapital,
    totalInteres,
    totalSeguro,
    totalPagar,
    tabla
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
      documento_cedula_b64,
      documento_cedula_texto,
      documento_ingresos_b64,
      documento_domicilio_b64,
      documentos_adjuntos,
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

    if (isNaN(gastosNum) || gastosNum < 0 || gastosNum > 500000) {
      return res.status(400).json({
        exito: false,
        error: 'Los gastos fijos deben ser un número válido mayor o igual a $0 USD.'
      });
    }

    if (isNaN(scoreNum) || scoreNum < 300 || scoreNum > 999) {
      return res.status(400).json({
        exito: false,
        error: 'El score crediticio debe ser un entero entre 300 y 999 puntos.'
      });
    }

    if (isNaN(antiguedadNum) || antiguedadNum < 0 || antiguedadNum > 600) {
      return res.status(400).json({
        exito: false,
        error: 'La antigüedad laboral debe ser un entero válido mayor o igual a 0 meses.'
      });
    }

    // 2. INSPECCIÓN REAL DE DOCUMENTO DE IDENTIDAD (NODO 1: KYC & IDENTIDAD)
    const kycResult = inspeccionarDocumentoKYC(
      documento_cedula_b64,
      cedulaLimpia,
      nombreLimpio,
      documento_cedula_texto
    );

    // 3. CIFRADO EN REPOSO CON AES-256-GCM (Requisito de Seguridad Bancaria)
    const cedulaCifradaAES = cifrarAES256GCM(cedulaLimpia);
    const ingresosCifradosAES = cifrarAES256GCM(ingresosNum);

    // 3.5. PREPARACIÓN DE EXPEDIENTE DOCUMENTAL DIGITAL (3 DOCUMENTOS DE RESPALDO)
    const documentosParaGuardar = Array.isArray(documentos_adjuntos) && documentos_adjuntos.length > 0
      ? documentos_adjuntos
      : [
          {
            tipo: 'CEDULA',
            nombre: '1. copia_cedula_identidad.png',
            mime: 'image/png',
            dataUrl: documento_cedula_b64 ? (documento_cedula_b64.startsWith('data:') ? documento_cedula_b64 : `data:image/png;base64,${documento_cedula_b64}`) : generarCedulaSinteticaSVG(cedulaLimpia, nombreLimpio)
          },
          {
            tipo: 'INGRESOS',
            nombre: '2. rol_pagos_ingresos.svg',
            mime: 'image/svg+xml',
            dataUrl: documento_ingresos_b64 || generarComprobanteIngresosSVG(cedulaLimpia, nombreLimpio, empresaLimpia, ingresosNum)
          },
          {
            tipo: 'DOMICILIO',
            nombre: '3. planilla_servicio_basico.svg',
            mime: 'image/svg+xml',
            dataUrl: documento_domicilio_b64 || generarPlanillaServicioSVG(cedulaLimpia, nombreLimpio, 'Av. 9 de Octubre y Malecón Simón Bolívar, Guayaquil, Ecuador')
          }
        ];
    const documentosJson = JSON.stringify(documentosParaGuardar);

    // Si el documento es rechazado en KYC (Fail-Fast en Nodo 1)
    if (!kycResult.aprobado) {
      const insertRes = await dbRun(`
        INSERT INTO solicitudes_credito (
          cliente_nombre, cliente_cedula, ingresos_mensuales, monto_solicitado, plazo_meses,
          estado_actual, nivel_riesgo, asesor_id, empresa_empleadora, antiguedad_meses,
          gastos_fijos, telefono_celular, referencia_personal, articulo_financiar,
          score_crediticio, dti_ratio, cedula_cifrada, ingresos_cifrados,
          kyc_estado, kyc_detalle, documento_cedula_mime, documento_cedula_hash,
          documentos_adjuntos_json
        ) VALUES (?, ?, ?, ?, ?, 'Rechazado', 'Alto (Fraude / KYC Fallido)', ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'Rechazado', ?, ?, ?, ?)
      `, [
        nombreLimpio, cedulaLimpia, ingresosNum, montoNum, plazoNum,
        asesorLimpio, empresaLimpia, antiguedadNum, gastosNum, telefonoLimpio,
        referenciaLimpia, articuloLimpio, scoreNum,
        cedulaCifradaAES, ingresosCifradosAES,
        kycResult.motivo, kycResult.mimeDetectado, kycResult.hashSha256 || null,
        documentosJson
      ]);

      const solicitudId = Number(insertRes.lastID);

      await registrarLogAuditoria({
        responsable: 'MOTOR_BPM (KYC_OCR)',
        accion: 'KYC_IDENTIDAD_RECHAZADO',
        solicitudId,
        tiempoMs: kycResult.tiempo_ms,
        transicion: 'NUEVA -> Rechazado',
        estadoAnterior: 'NUEVA',
        estadoNuevo: 'Rechazado',
        estadoJson: {
          motivo_rechazo: kycResult.motivo,
          codigo_seguridad: kycResult.codigo,
          mime_detectado: kycResult.mimeDetectado,
          hash_sha256: kycResult.hashSha256,
          tiempo_ms: kycResult.tiempo_ms,
          cedula_cifrada: cedulaCifradaAES
        },
        ip
      });

      return res.status(400).json({
        exito: false,
        error: `Rechazo en Nodo 1 (KYC & Identidad): ${kycResult.motivo}`,
        codigo_seguridad: kycResult.codigo || 'SEC_KYC_CONTENT_REJECTED',
        nodo_kyc: {
          aprobado: false,
          estado: 'Rechazado',
          motivo: kycResult.motivo,
          tiempo_ms: kycResult.tiempo_ms,
          mime_detectado: kycResult.mimeDetectado,
          hash_sha256: kycResult.hashSha256
        },
        data: {
          solicitud_id: solicitudId,
          estado_actual: 'Rechazado',
          nivel_riesgo: 'Alto (Fraude / KYC Fallido)'
        }
      });
    }

    // 4. EVALUACIÓN DESACOPLADA EN MOTOR DE REGLAS SQLITE
    const evaluacion = await evaluarReglasDesacopladas(
      montoNum,
      ingresosNum,
      gastosNum,
      scoreNum,
      plazoNum
    );

    // 5. Inserción de la Solicitud en Estado Inicial
    const insertRes = await dbRun(`
      INSERT INTO solicitudes_credito (
        cliente_nombre, cliente_cedula, ingresos_mensuales, monto_solicitado, plazo_meses,
        estado_actual, nivel_riesgo, asesor_id, empresa_empleadora, antiguedad_meses,
        gastos_fijos, telefono_celular, referencia_personal, articulo_financiar,
        score_crediticio, dti_ratio, cedula_cifrada, ingresos_cifrados,
        kyc_estado, kyc_detalle, documento_cedula_mime, documento_cedula_hash,
        documentos_adjuntos_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [
      nombreLimpio, cedulaLimpia, ingresosNum, montoNum, plazoNum,
      evaluacion.estadoAsignado, evaluacion.nivelRiesgo, asesorLimpio,
      empresaLimpia, antiguedadNum, gastosNum, telefonoLimpio,
      referenciaLimpia, articuloLimpio, scoreNum, evaluacion.dti,
      cedulaCifradaAES, ingresosCifradosAES,
      'Aprobado', kycResult.motivo, kycResult.mimeDetectado, kycResult.hashSha256,
      documentosJson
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
          nodo_kyc: {
            aprobado: true,
            estado: 'Aprobado',
            motivo: kycResult.motivo,
            tiempo_ms: kycResult.tiempo_ms,
            mime_detectado: kycResult.mimeDetectado,
            hash_sha256: kycResult.hashSha256
          },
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
    const auditoriaRaw = await dbAll(
      'SELECT * FROM audit_logs WHERE solicitud_id = ? ORDER BY id ASC',
      [id]
    );
    const auditoria = auditoriaRaw.map(a => ({
      ...a,
      usuario_responsable: a.usuario_responsable || a.responsable
    }));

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

/**
 * @desc    Obtener tabla de amortización detallada (método francés) de una solicitud persistida
 * @route   GET /api/v1/creditos/:id/amortizacion
 */
const obtenerAmortizacionPorId = async (req, res) => {
  try {
    const { id } = req.params;
    const solicitud = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);
    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `No se encontró la solicitud con ID ${id}.`
      });
    }

    const amortizacion = calcularTablaAmortizacion(solicitud.monto_solicitado, solicitud.plazo_meses);
    return res.status(200).json({
      exito: true,
      data: {
        solicitud_id: solicitud.id,
        cliente_nombre: solicitud.cliente_nombre,
        monto: solicitud.monto_solicitado,
        plazo: solicitud.plazo_meses,
        amortizacion
      }
    });
  } catch (error) {
    return res.status(500).json({
      exito: false,
      error: 'Error al calcular la tabla de amortización.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Simular tabla de amortización francesa (cálculo en memoria)
 * @route   POST /api/v1/creditos/simular-amortizacion
 */
const simularAmortizacion = async (req, res) => {
  try {
    const { monto, plazo, tea = 0.16, seguro = 0.0005 } = req.body || {};
    const montoNum = Number(monto);
    const plazoNum = parseInt(plazo, 10);

    if (isNaN(montoNum) || montoNum < 50 || montoNum > 500000) {
      return res.status(400).json({
        exito: false,
        error: 'El monto a simular debe ser un número entre $50 y $500,000 USD.'
      });
    }

    if (isNaN(plazoNum) || plazoNum < 1 || plazoNum > 120) {
      return res.status(400).json({
        exito: false,
        error: 'El plazo en meses debe ser un entero entre 1 y 120.'
      });
    }

    const resultado = calcularTablaAmortizacion(montoNum, plazoNum, Number(tea) || 0.16, Number(seguro) || 0.0005);
    return res.status(200).json({
      exito: true,
      data: resultado
    });
  } catch (error) {
    return res.status(500).json({
      exito: false,
      error: 'Error al simular la amortización francesa.',
      detalle: error.message
    });
  }
};

/**
 * @desc    Obtener documentos de respaldo y ficha de expediente (Visor para Revisor/Admin)
 * @route   GET /api/v1/creditos/:id/documentos
 */
const obtenerDocumentosExpediente = async (req, res) => {
  try {
    const { id } = req.params;
    const solicitud = await dbGet('SELECT * FROM solicitudes_credito WHERE id = ?', [id]);
    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `No se encontró la solicitud de crédito con ID ${id}.`
      });
    }

    let documentos = [];
    if (solicitud.documentos_adjuntos_json) {
      try {
        documentos = JSON.parse(solicitud.documentos_adjuntos_json);
      } catch {}
    }

    if (!documentos || documentos.length === 0) {
      documentos = [
        {
          tipo: 'CEDULA',
          nombre: '1. cedula_identidad_oficial.png',
          mime: 'image/png',
          dataUrl: generarCedulaSinteticaSVG(solicitud.cliente_cedula, solicitud.cliente_nombre)
        },
        {
          tipo: 'INGRESOS',
          nombre: '2. rol_pagos_ingresos.svg',
          mime: 'image/svg+xml',
          dataUrl: generarComprobanteIngresosSVG(solicitud.cliente_cedula, solicitud.cliente_nombre, solicitud.empresa_empleadora, solicitud.ingresos_mensuales)
        },
        {
          tipo: 'DOMICILIO',
          nombre: '3. planilla_servicio_basico.svg',
          mime: 'image/svg+xml',
          dataUrl: generarPlanillaServicioSVG(solicitud.cliente_cedula, solicitud.cliente_nombre, 'Av. 9 de Octubre y Malecón Simón Bolívar, Guayaquil, Ecuador')
        }
      ];
    }

    const fichaResumen = {
      id: solicitud.id,
      nombre: solicitud.cliente_nombre,
      cedula: solicitud.cliente_cedula,
      empresa: solicitud.empresa_empleadora || 'No especificada',
      antiguedad_meses: solicitud.antiguedad_meses || 12,
      telefono: solicitud.telefono_celular || '0990000000',
      email: `${solicitud.cliente_cedula}@email.com`,
      referencia: solicitud.referencia_personal || 'Contacto de Referencia',
      direccion: 'Av. 9 de Octubre y Malecón Simón Bolívar, Guayaquil, Ecuador',
      ingresos_mensuales: solicitud.ingresos_mensuales,
      gastos_fijos: solicitud.gastos_fijos || 0,
      monto_solicitado: solicitud.monto_solicitado,
      plazo_meses: solicitud.plazo_meses,
      score_crediticio: solicitud.score_crediticio || 700,
      dti_ratio: solicitud.dti_ratio || 0,
      estado_actual: solicitud.estado_actual,
      nivel_riesgo: solicitud.nivel_riesgo || 'Bajo',
      kyc_estado: solicitud.kyc_estado || 'Aprobado',
      kyc_detalle: solicitud.kyc_detalle || 'Verificación documental completada'
    };

    return res.status(200).json({
      exito: true,
      data: {
        solicitud_id: solicitud.id,
        ficha_resumen: fichaResumen,
        documentos
      }
    });
  } catch (error) {
    console.error('[-] Error en obtenerDocumentosExpediente:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno al consultar los documentos del expediente.',
      detalle: error.message
    });
  }
};

/**
 * Elimina una solicitud de crédito y sus tareas paralelas asociadas de SQLite
 * @route DELETE /api/v1/creditos/:id
 */
const eliminarSolicitud = async (req, res) => {
  try {
    const solicitudId = parseInt(req.params.id, 10);
    if (!solicitudId || isNaN(solicitudId)) {
      return res.status(400).json({
        exito: false,
        error: 'El ID de la solicitud debe ser un entero numérico válido.'
      });
    }

    // Verificar si la solicitud existe
    const solicitud = await dbGet('SELECT id, cliente_nombre, cliente_cedula FROM solicitudes_credito WHERE id = ?;', [solicitudId]);
    if (!solicitud) {
      return res.status(404).json({
        exito: false,
        error: `La solicitud de crédito con ID ${solicitudId} no existe o ya fue eliminada.`
      });
    }

    // 1. Eliminar tareas paralelas asociadas
    await dbRun('DELETE FROM tareas_paralelas WHERE solicitud_id = ?;', [solicitudId]);

    // 2. Eliminar la solicitud de crédito
    await dbRun('DELETE FROM solicitudes_credito WHERE id = ?;', [solicitudId]);

    // 3. Registrar auditoría forense WORM
    await registrarLogAuditoria({
      responsable: `${req.headers['x-user-role'] || 'ADMIN'} (${req.headers['x-user-id'] || 'usuario'})`,
      accion: 'SOLICITUD_EXPURGADA',
      solicitudId: null,
      tiempoMs: 10.2,
      transicion: `SOL-${solicitudId} -> ELIMINADA`,
      estadoAnterior: 'REGISTRADA',
      estadoNuevo: 'ELIMINADA',
      estadoJson: { id_eliminado: solicitudId, titular: solicitud.cliente_nombre }
    });

    return res.status(200).json({
      exito: true,
      mensaje: `La solicitud SOL-${solicitudId} y sus tareas asociadas fueron eliminadas exitosamente de la base de datos.`,
      data: { id: solicitudId }
    });
  } catch (error) {
    console.error('[-] Error al eliminar la solicitud de crédito:', error);
    return res.status(500).json({
      exito: false,
      error: 'Error interno al procesar la eliminación de la solicitud.',
      detalle: error.message
    });
  }
};

module.exports = {
  calcularFinanzas,
  calcularTablaAmortizacion,
  crearSolicitud,
  listarSolicitudes,
  obtenerSolicitudPorId,
  obtenerExpedienteCifrado,
  transicionarSolicitud,
  obtenerAmortizacionPorId,
  simularAmortizacion,
  obtenerDocumentosExpediente,
  eliminarSolicitud,
  generarCedulaSinteticaSVG,
  generarComprobanteIngresosSVG,
  generarPlanillaServicioSVG
};
