/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: identity.routes.js
 * Descripción: Rutas de Consulta de Identidad Digital tipo API SRI / Registro Civil
 * ============================================================================
 */

const express = require('express');
const router = express.Router();
const { consultarIdentidadPorCedula } = require('./identity.controller');

/**
 * @route   GET /api/v1/identidad/:cedula
 * @desc    Consulta y valida identidad ecuatoriana en el padrón oficial (SRI & Registro Civil)
 * @access  Público / Autenticado para pre-llenado de formularios de originación
 */
router.get('/:cedula', consultarIdentidadPorCedula);

module.exports = router;
