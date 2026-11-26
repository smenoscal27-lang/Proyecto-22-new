/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: src/services/crypto.service.js
 * Descripción: Módulo Criptográfico de Grado Financiero:
 *              - Cifrado simétrico en reposo con AES-256-GCM
 *              - Vector de Inicialización (IV) criptográfico aleatorio por registro
 *              - Tag de Autenticación de 128 bits para integridad
 *              - Encadenamiento SHA-256 para bitácoras WORM
 * ============================================================================
 */

const crypto = require('crypto');

// Clave de 256 bits derivada de variable de entorno o salt bancario
const RAW_KEY = process.env.ENCRYPTION_KEY || 'aurum-fintech-core-secret-aes-256-gcm-master-key-2026';
const AES_KEY = crypto.createHash('sha256').update(RAW_KEY).digest();
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits recomendado para GCM

/**
 * Cifra una cadena o dato sensible en reposo utilizando AES-256-GCM
 * @param {string|number} plainText - Texto o dato plano
 * @returns {string} Formato estándar: aes256gcm:<iv_hex>:<tag_hex>:<cipher_hex>
 */
const cifrarAES256GCM = (plainText) => {
  if (plainText === null || plainText === undefined || plainText === '') {
    return plainText;
  }
  const textStr = String(plainText);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, AES_KEY, iv);

  let encrypted = cipher.update(textStr, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag();

  return `aes256gcm:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted}`;
};

/**
 * Descifra un payload cifrado con AES-256-GCM verificando su tag de autenticación
 * @param {string} cipherText - Payload en formato aes256gcm:<iv>:<tag>:<cipher>
 * @returns {string} Texto plano original o el mismo valor si no está cifrado
 */
const descifrarAES256GCM = (cipherText) => {
  if (!cipherText || typeof cipherText !== 'string' || !cipherText.startsWith('aes256gcm:')) {
    return cipherText;
  }

  try {
    const parts = cipherText.split(':');
    if (parts.length !== 4) return cipherText;

    const [, ivHex, tagHex, encryptedHex] = parts;
    const iv = Buffer.from(ivHex, 'hex');
    const tag = Buffer.from(tagHex, 'hex');
    const decipher = crypto.createDecipheriv(ALGORITHM, AES_KEY, iv);

    decipher.setAuthTag(tag);
    let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    return decrypted;
  } catch (error) {
    console.error('[-] Error al descifrar payload AES-256-GCM:', error.message);
    return '[ERROR_INTEGRIDAD_CIFRADO]';
  }
};

/**
 * Genera un hash SHA-256 encadenado para garantizar la inmutabilidad de la auditoría
 * @param {string} prevHash - Hash del registro inmediatamente anterior
 * @param {string|object} payload - Contenido del evento actual
 * @returns {string} Hash SHA-256 en formato hexadecimal
 */
const generarHashAuditoria = (prevHash = '0'.repeat(64), payload = {}) => {
  const content = typeof payload === 'object' ? JSON.stringify(payload) : String(payload);
  return crypto.createHash('sha256').update(`${prevHash}|${content}`).digest('hex');
};

module.exports = {
  cifrarAES256GCM,
  descifrarAES256GCM,
  generarHashAuditoria,
  ALGORITHM
};
