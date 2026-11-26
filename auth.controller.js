/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: auth.controller.js
 * Descripción: Controlador de Autenticación, Emisión de Firmas Criptográficas
 *              y Registro Obligatorio en la Bitácora Inmutable audit_logs (WORM).
 * ============================================================================
 */

const { ROLES, generarFirmaRol, sanitizarTexto } = require('./security.middleware');
const { registrarEventoSeguridad, registrarFalloSeguridadIP } = require('./security.logger');
const { dbGet, registrarLogAuditoria } = require('./database');

/**
 * Directorio Oficial AURUM BPM Core - 5 Roles de Rúbrica
 */
const USUARIOS_SISTEMA = [
  {
    id: 'usr_admin_01',
    email: 'admin@aurum.com',
    username: 'admin',
    password: 'Admin2026*',
    nombre: "Carlos D'Alessandro",
    role: ROLES.ADMIN,
    cargo: 'Arquitecto y Administrador del Sistema',
    departamento: 'Tecnología & Seguridad Bancaria',
    color: 'slate',
    badgeClass: 'bg-slate-900 text-white',
    descripcion: 'Superusuario con acceso global a reglas de negocio, observabilidad y WORM.'
  },
  {
    id: 'usr_asesor_01',
    email: 'asesor@aurum.com',
    username: 'asesor',
    password: 'Venta2026*',
    nombre: 'Valeria Alarcón',
    role: ROLES.ASESOR,
    cargo: 'Asesora Senior de Créditos',
    departamento: 'Banca Personas & Consumo',
    color: 'emerald',
    badgeClass: 'bg-emerald-600 text-white',
    descripcion: 'Originación de solicitudes de crédito, cotización DTI y captura documental.'
  },
  {
    id: 'usr_analista_01',
    email: 'analista@aurum.com',
    username: 'analista',
    password: 'Analista2026*',
    nombre: 'Javier Mendoza',
    role: ROLES.ANALISTA_JUNIOR,
    cargo: 'Analista Junior de Mesa de Control',
    departamento: 'Validación Telefónica & Referencias',
    color: 'amber',
    badgeClass: 'bg-amber-600 text-white',
    descripcion: 'Verificación telefónica de referencias y validación crediticia básica.'
  },
  {
    id: 'usr_verificador_01',
    email: 'verificador@aurum.com',
    username: 'verificador',
    password: 'Verif2026*',
    nombre: 'Marcos Villalba',
    role: ROLES.VERIFICADOR,
    cargo: 'Oficial de Campo y Verificación',
    departamento: 'Operaciones & Terreno',
    color: 'blue',
    badgeClass: 'bg-blue-600 text-white',
    descripcion: 'Verificación domiciliaria y documental presencial en campo (Fork-Join).'
  },
  {
    id: 'usr_gerente_01',
    email: 'gerencia@aurum.com',
    username: 'gerencia',
    password: 'Gerencia2026*',
    nombre: 'Dr. Santiago Morales',
    role: ROLES.GERENTE_RIESGOS,
    cargo: 'Gerente Principal de Riesgo Crediticio',
    departamento: 'Comité de Riesgos & Dictámenes',
    color: 'purple',
    badgeClass: 'bg-purple-600 text-white',
    descripcion: 'Evaluación de solicitudes escaladas, dictamen colegiado y montos altos.'
  },
  // Retrocompatibilidad con scripts de prueba heredados
  {
    id: 'usr_oficial_01',
    email: 'oficial@aurum.com',
    username: 'oficial',
    password: 'Password123!',
    nombre: 'Marcos Villalba',
    role: ROLES.VERIFICADOR,
    cargo: 'Oficial de Mesa de Control & Verificación',
    departamento: 'Operaciones & Terreno',
    color: 'blue',
    badgeClass: 'bg-blue-600 text-white',
    descripcion: 'Resolución de tareas paralelas (Fork/Join) y verificaciones de campo.'
  },
  {
    id: 'usr_comite_01',
    email: 'comite@aurum.com',
    username: 'comite',
    password: 'Password123!',
    nombre: 'Dr. Santiago Morales',
    role: ROLES.GERENTE_RIESGOS,
    cargo: 'Vocal Principal de Riesgo Crediticio',
    departamento: 'Comité de Riesgos & Dictámenes',
    color: 'purple',
    badgeClass: 'bg-purple-600 text-white',
    descripcion: 'Evaluación colegiada, dictamen de riesgo y transiciones de estado.'
  },
  {
    id: 'usr_auditor_01',
    email: 'auditor@aurum.com',
    username: 'auditor',
    password: 'Password123!',
    nombre: 'Elena Rivas',
    role: ROLES.ADMIN,
    cargo: 'Auditora Forense de Cumplimiento SOX',
    departamento: 'Compliance & Control Interno',
    color: 'cyan',
    badgeClass: 'bg-cyan-600 text-white',
    descripcion: 'Inspección forense de bitácora y certificación criptográfica SHA-256.'
  }
];

/**
 * @desc    Inicio de sesión seguro en el Core Bancario AURUM
 * @route   POST /api/v1/auth/login
 */
const login = async (req, res) => {
  const t0 = Date.now();
  const ip = req.ip || req.connection?.remoteAddress || '127.0.0.1';

  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      const tiempoProc = Date.now() - t0;
      await registrarLogAuditoria({
        responsable: 'INVITADO (ANONIMO)',
        accion: 'LOGIN_FALLIDO',
        tiempoMs: tiempoProc,
        estadoAnterior: 'DESCONECTADO',
        estadoNuevo: 'RECHAZADO',
        estadoJson: { error: 'Faltan campos obligatorios' },
        ip
      });

      return res.status(400).json({
        exito: false,
        codigo_seguridad: 'SEC_AUTH_MISSING_FIELDS',
        error: 'Debe ingresar el correo o usuario institucional y la contraseña.'
      });
    }

    const emailLimpio = sanitizarTexto(email).toLowerCase();

    // 1. Búsqueda en memoria de catálogo predefinido
    let usuarioEncontrado = USUARIOS_SISTEMA.find(
      u => u.email.toLowerCase() === emailLimpio || u.username.toLowerCase() === emailLimpio
    );

    // 2. Si no está en memoria, consultar la base de datos SQLite
    if (!usuarioEncontrado) {
      try {
        const row = await dbGet(
          'SELECT * FROM usuarios WHERE LOWER(email) = ? OR LOWER(username) = ?;',
          [emailLimpio, emailLimpio]
        );
        if (row) {
          usuarioEncontrado = {
            id: row.id,
            email: row.email,
            username: row.username,
            password: row.password,
            nombre: row.nombre,
            role: row.role,
            cargo: row.cargo || 'Funcionario Bancario',
            departamento: row.departamento || 'Operaciones'
          };
        }
      } catch (dbErr) {
        console.warn('[-] Advertencia al consultar tabla usuarios en login:', dbErr.message);
      }
    }

    // Validación de credenciales
    if (!usuarioEncontrado || usuarioEncontrado.password !== password) {
      const tiempoProc = Date.now() - t0;

      // Registro de seguridad perimetral
      registrarFalloSeguridadIP(ip, `LOGIN_FAILED_${emailLimpio}`);
      registrarEventoSeguridad('AUTH_LOGIN_FAILED', req, {
        intento_usuario: emailLimpio,
        ip
      }, 'WARN');

      // REGISTRO OBLIGATORIO EN AUDIT_LOGS (WORM)
      await registrarLogAuditoria({
        responsable: `INVITADO (${emailLimpio})`,
        accion: 'LOGIN_FALLIDO',
        tiempoMs: tiempoProc,
        estadoAnterior: 'DESCONECTADO',
        estadoNuevo: 'RECHAZADO',
        estadoJson: { intento_email: emailLimpio, motivo: 'Credenciales incorrectas' },
        ip
      });

      return res.status(401).json({
        exito: false,
        codigo_seguridad: 'SEC_INVALID_CREDENTIALS',
        error: 'Credenciales inválidas. Verifique su correo o usuario institucional y contraseña.'
      });
    }

    // Generar firma criptográfica HMAC para el usuario autenticado
    const signature = generarFirmaRol(usuarioEncontrado.id, usuarioEncontrado.role);
    const tiempoProc = Date.now() - t0;

    registrarEventoSeguridad('AUTH_LOGIN_SUCCESS', req, {
      usuario: usuarioEncontrado.id,
      rol: usuarioEncontrado.role,
      ip
    }, 'INFO');

    // REGISTRO OBLIGATORIO EN AUDIT_LOGS (WORM)
    await registrarLogAuditoria({
      responsable: `${usuarioEncontrado.role} (${usuarioEncontrado.email})`,
      accion: 'LOGIN_EXITOSO',
      tiempoMs: tiempoProc,
      estadoAnterior: 'DESCONECTADO',
      estadoNuevo: 'AUTENTICADO',
      estadoJson: {
        usuario_id: usuarioEncontrado.id,
        nombre: usuarioEncontrado.nombre,
        email: usuarioEncontrado.email,
        role: usuarioEncontrado.role,
        departamento: usuarioEncontrado.departamento
      },
      ip
    });

    return res.status(200).json({
      exito: true,
      mensaje: 'Autenticación exitosa en el Core Bancario AURUM.',
      data: {
        id: usuarioEncontrado.id,
        nombre: usuarioEncontrado.nombre,
        email: usuarioEncontrado.email,
        username: usuarioEncontrado.username,
        role: usuarioEncontrado.role,
        cargo: usuarioEncontrado.cargo,
        departamento: usuarioEncontrado.departamento,
        signature,
        token: signature,
        ultimo_acceso: new Date().toISOString()
      }
    });
  } catch (error) {
    console.error('[-] Error en login:', error);
    const tiempoProc = Date.now() - t0;
    try {
      await registrarLogAuditoria({
        responsable: 'SISTEMA_SEGURIDAD',
        accion: 'LOGIN_ERROR_INTERNO',
        tiempoMs: tiempoProc,
        estadoAnterior: 'DESCONECTADO',
        estadoNuevo: 'ERROR_SERVIDOR',
        estadoJson: { error: error.message },
        ip
      });
    } catch {}

    return res.status(500).json({
      exito: false,
      codigo_error: 'AUTH_SERVER_ERROR',
      error: 'Error interno del servidor durante el proceso de autenticación.'
    });
  }
};

/**
 * @desc    Obtener lista de usuarios y roles oficiales AURUM para la interfaz
 * @route   GET /api/v1/auth/usuarios-prueba
 */
const listarUsuariosPrueba = (req, res) => {
  return res.status(200).json({
    exito: true,
    data: USUARIOS_SISTEMA.slice(0, 5).map(u => ({
      id: u.id,
      email: u.email,
      username: u.username,
      password: u.password,
      nombre: u.nombre,
      role: u.role,
      cargo: u.cargo,
      departamento: u.departamento,
      color: u.color,
      badgeClass: u.badgeClass,
      descripcion: u.descripcion
    }))
  });
};

/**
 * @desc    Obtener sesión actual verificada
 * @route   GET /api/v1/auth/me
 */
const obtenerSesionActual = (req, res) => {
  const user = req.user;
  const usuarioInfo = USUARIOS_SISTEMA.find(u => u.id === user.id) || {
    id: user.id,
    role: user.role,
    nombre: user.id
  };

  return res.status(200).json({
    exito: true,
    data: {
      ...usuarioInfo,
      firmadoCriptograficamente: user.firmadoCriptograficamente
    }
  });
};

module.exports = {
  login,
  listarUsuariosPrueba,
  obtenerSesionActual,
  USUARIOS_SISTEMA
};
