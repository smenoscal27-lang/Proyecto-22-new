/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: credit.routes.js
 * Descripción: Rutas de Créditos protegidas con RBAC Criptográfico,
 *              Rate Limiting estricto por endpoint y validación con express-validator.
 * ============================================================================
 */

const express = require('express');
const router = express.Router();
const {
  crearSolicitud,
  listarSolicitudes,
  obtenerSolicitudPorId,
  obtenerExpedienteCifrado,
  obtenerDocumentosExpediente,
  transicionarSolicitud,
  obtenerAmortizacionPorId,
  simularAmortizacion,
  eliminarSolicitud
} = require('./credit.controller');

const {
  autenticarUsuario,
  autorizarRoles,
  creditCreationLimiter,
  riskTransitionLimiter,
  generalDirectoryLimiter,
  reglasCrearSolicitud,
  reglasTransicionarSolicitud,
  verificarValidaciones
} = require('./security.middleware');

/**
 * @route   POST /api/v1/creditos
 * @desc    Crear nueva solicitud de crédito y ejecutar motor de reglas BPM
 * @access  Privado: Roles [ASESOR, ADMIN] | Rate Limit: 5 req / 15 min / IP
 */
router.post(
  '/',
  creditCreationLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'ADMIN'),
  reglasCrearSolicitud,
  verificarValidaciones,
  crearSolicitud
);

/**
 * @route   GET /api/v1/creditos
 * @desc    Listar todas las instancias de crédito con soporte de filtros
 * @access  Privado: Roles [ASESOR, COMITE_RIESGOS, AUDITOR_SOX, ADMIN] | Rate Limit: 100 req / 15 min
 */
router.get(
  '/',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'COMITE_RIESGOS', 'AUDITOR_SOX', 'ADMIN'),
  listarSolicitudes
);

/**
 * @route   GET /api/v1/creditos/:id
 * @desc    Obtener detalle de la solicitud, tareas paralelas y bitácora de auditoría
 * @access  Privado: Roles [ASESOR, OFICIAL_CAMPO, COMITE_RIESGOS, AUDITOR_SOX, ADMIN]
 */
router.get(
  '/:id',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'OFICIAL_CAMPO', 'VERIFICADOR', 'ANALISTA_JUNIOR', 'COMITE_RIESGOS', 'GERENTE_RIESGOS', 'AUDITOR_SOX', 'ADMIN'),
  obtenerSolicitudPorId
);

/**
 * @route   GET /api/v1/creditos/:id/expediente
 * @desc    Inspección de expediente cifrado en reposo (AES-256-GCM) vs memoria
 * @access  Privado: Roles [ASESOR, VERIFICADOR, ANALISTA_JUNIOR, GERENTE_RIESGOS, ADMIN]
 */
router.get(
  '/:id/expediente',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'VERIFICADOR', 'ANALISTA_JUNIOR', 'GERENTE_RIESGOS', 'ADMIN'),
  obtenerExpedienteCifrado
);

/**
 * @route   GET /api/v1/creditos/:id/documentos
 * @desc    Obtener documentos de respaldo y ficha para revisores (Visor de Expediente)
 * @access  Privado: Roles [ADMIN, ANALISTA_JUNIOR, VERIFICADOR, GERENTE_RIESGOS]
 */
router.get(
  '/:id/documentos',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ADMIN', 'ANALISTA_JUNIOR', 'VERIFICADOR', 'GERENTE_RIESGOS'),
  obtenerDocumentosExpediente
);

/**
 * @route   GET /api/v1/creditos/:id/amortizacion
 * @desc    Obtener tabla de amortización detallada de una solicitud
 * @access  Privado: Roles [ASESOR, OFICIAL_CAMPO, VERIFICADOR, ANALISTA_JUNIOR, COMITE_RIESGOS, GERENTE_RIESGOS, ADMIN]
 */
router.get(
  '/:id/amortizacion',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'OFICIAL_CAMPO', 'VERIFICADOR', 'ANALISTA_JUNIOR', 'COMITE_RIESGOS', 'GERENTE_RIESGOS', 'ADMIN'),
  obtenerAmortizacionPorId
);

/**
 * @route   POST /api/v1/creditos/simular-amortizacion
 * @desc    Simular amortización francesa con desglose de cuota, interés, seguro y TCEA
 * @access  Privado: Roles [ASESOR, ADMIN]
 */
router.post(
  '/simular-amortizacion',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ASESOR', 'ADMIN'),
  simularAmortizacion
);

/**
 * @route   PATCH /api/v1/creditos/:id/transicionar
 * @desc    Transición de estado manual validada por la máquina de estados BPM
 * @access  Privado: Roles [COMITE_RIESGOS, ADMIN] | Rate Limit: 5 req / 15 min / IP
 */
router.patch(
  '/:id/transicionar',
  riskTransitionLimiter,
  autenticarUsuario,
  autorizarRoles('COMITE_RIESGOS', 'ADMIN'),
  reglasTransicionarSolicitud,
  verificarValidaciones,
  transicionarSolicitud
);

/**
 * @route   DELETE /api/v1/creditos/:id
 * @desc    Eliminar solicitud de crédito y tareas asociadas de SQLite
 * @access  Privado: Roles [ADMIN, ASESOR, GERENTE_RIESGOS]
 */
router.delete(
  '/:id',
  generalDirectoryLimiter,
  autenticarUsuario,
  autorizarRoles('ADMIN', 'ASESOR', 'GERENTE_RIESGOS'),
  eliminarSolicitud
);

module.exports = router;
