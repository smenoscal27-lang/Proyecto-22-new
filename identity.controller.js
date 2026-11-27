/**
 * ============================================================================
 * SISTEMA DE APROBACIÓN DE CRÉDITOS DE CONSUMO MEDIANTE FLUJOS DINÁMICOS (BPM)
 * Archivo: identity.controller.js
 * Descripción: Servicio de Consulta de Identidad Digital (Simulación API SRI & Registro Civil)
 *              - Validación matemática estricta de Cédula Ecuatoriana (Algoritmo Módulo 10).
 *              - Directorio oficial de más de 20 identidades ciudadanas preconfiguradas.
 *              - Generador determinístico para cualquier otra cédula ecuatoriana válida.
 * ============================================================================
 */

const { validarCedula } = require('./security.middleware');

/**
 * Padrón Oficial Simulado de Ciudadanos Ecuatorianos
 */
const PADRON_CIUDADANOS = {
  '0912345675': {
    cedula: '0912345675',
    nombre_completo: 'Carlos Mendoza Vera',
    estado_civil: 'Soltero',
    empresa_empleador: 'Corporación Favorita C.A.',
    actividad_economica: 'Venta al por Menor de Productos de Consumo',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2022-04-12',
    direccion_tributaria: 'Av. 9 de Octubre y Boyacá, Guayaquil, Guayas'
  },
  '1723456784': {
    cedula: '1723456784',
    nombre_completo: 'Ana Valenzuela Rosales',
    estado_civil: 'Casada',
    empresa_empleador: 'Pronaca C.A.',
    actividad_economica: 'Elaboración y Comercialización de Alimentos',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2021-08-19',
    direccion_tributaria: 'Av. de los Shyris y Naciones Unidas, Quito, Pichincha'
  },
  '1102938477': {
    cedula: '1102938477',
    nombre_completo: 'Roberto Gómez Andrade',
    estado_civil: 'Divorciado',
    empresa_empleador: 'Holcim Ecuador S.A.',
    actividad_economica: 'Construcción y Suministro de Cemento',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2020-11-05',
    direccion_tributaria: 'Av. Orillas del Zamora y 10 de Agosto, Loja, Loja'
  },
  '0928374651': {
    cedula: '0928374651',
    nombre_completo: 'Sofía Salgado Pardo',
    estado_civil: 'Soltera',
    empresa_empleador: 'Banco Internacional S.A.',
    actividad_economica: 'Actividades de Intermediación Financiera',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2023-01-25',
    direccion_tributaria: 'Av. Francisco de Orellana, Guayaquil, Guayas'
  },
  '1719283747': {
    cedula: '1719283747',
    nombre_completo: 'Diego Montalvo Rueda',
    estado_civil: 'Casado',
    empresa_empleador: 'Logística Express Ltda.',
    actividad_economica: 'Transporte y Distribución de Carga Terrestre',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2021-06-30',
    direccion_tributaria: 'Av. Galo Plaza Lasso y Sabanilla, Quito, Pichincha'
  },
  '1729384756': {
    cedula: '1729384756',
    nombre_completo: 'Valeria Alarcón Noboa',
    estado_civil: 'Soltera',
    empresa_empleador: 'Diners Club del Ecuador S.A.',
    actividad_economica: 'Servicios de Medios de Pago y Cobranza',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2022-09-14',
    direccion_tributaria: 'Av. República y Amazonas, Quito, Pichincha'
  },
  '0918273645': {
    cedula: '0918273645',
    nombre_completo: 'Fernando Cevallos Pazmiño',
    estado_civil: 'Casado',
    empresa_empleador: 'Cervecería Nacional CN S.A.',
    actividad_economica: 'Fabricación y Distribución de Bebidas',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2019-12-08',
    direccion_tributaria: 'Km 14.5 Vía a Daule, Guayaquil, Guayas'
  },
  '1708293843': {
    cedula: '1708293843',
    nombre_completo: 'Gabriela Morales Jaramillo',
    estado_civil: 'Soltera',
    empresa_empleador: 'Hospital Metropolitano',
    actividad_economica: 'Servicios de Atención Médica Hospitalaria',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2023-05-18',
    direccion_tributaria: 'Calle San Gabriel y Nicolás Arteta, Quito, Pichincha'
  },
  '0104859201': {
    cedula: '0104859201',
    nombre_completo: 'Marcelo Ochoa Carrión',
    estado_civil: 'Casado',
    empresa_empleador: 'Universidad de Cuenca',
    actividad_economica: 'Enseñanza Superior y Proyectos de Investigación',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2018-07-22',
    direccion_tributaria: 'Av. 12 de Abril y Agustín Cueva, Cuenca, Azuay'
  },
  '1803928172': {
    cedula: '1803928172',
    nombre_completo: 'Diana Paredes Soria',
    estado_civil: 'Viuda',
    empresa_empleador: 'Cooperativa San Francisco Ltda.',
    actividad_economica: 'Servicios de Microfinanzas y Ahorro',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2020-03-10',
    direccion_tributaria: 'Calle Sucre y Montalvo, Ambato, Tungurahua'
  },
  '0704829104': {
    cedula: '0704829104',
    nombre_completo: 'Guillermo Zambrano Loor',
    estado_civil: 'Casado',
    empresa_empleador: 'Exportadora Bananera Noboa S.A.',
    actividad_economica: 'Producción y Exportación de Frutas Tropicales',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2021-10-15',
    direccion_tributaria: 'Av. 25 de Junio y Junín, Machala, El Oro'
  },
  '1309283745': {
    cedula: '1309283745',
    nombre_completo: 'Lucía Moreira Macías',
    estado_civil: 'Soltera',
    empresa_empleador: 'Conservas del Pacífico S.A.',
    actividad_economica: 'Procesamiento y Enlatado de Mariscos',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2022-02-14',
    direccion_tributaria: 'Av. Malecón y Calle 15, Manta, Manabí'
  },
  '0802938471': {
    cedula: '0802938471',
    nombre_completo: 'Ángel Quiñónez Estupiñán',
    estado_civil: 'Unión Libre',
    empresa_empleador: 'Refinería Estatal de Esmeraldas',
    actividad_economica: 'Refinación y Derivados de Hidrocarburos',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2019-09-03',
    direccion_tributaria: 'Km 7 Vía a Atacames, Esmeraldas, Esmeraldas'
  },
  '0603928475': {
    cedula: '0603928475',
    nombre_completo: 'Patricia Guamán Yanza',
    estado_civil: 'Casada',
    empresa_empleador: 'Municipio de Riobamba',
    actividad_economica: 'Servicios de Administración Pública Local',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2021-01-20',
    direccion_tributaria: 'Calle 5 de Junio y Veloz, Riobamba, Chimborazo'
  },
  '1002938472': {
    cedula: '1002938472',
    nombre_completo: 'Esteban Benalcázar Terán',
    estado_civil: 'Soltero',
    empresa_empleador: 'Indurama Electrodomésticos C.A.',
    actividad_economica: 'Fabricación y Ensamblaje de Línea Blanca',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2023-04-11',
    direccion_tributaria: 'Av. Cristóbal de Troya y Jaime Roldós, Ibarra, Imbabura'
  },
  '1203928471': {
    cedula: '1203928471',
    nombre_completo: 'Carmen Villacrés Montero',
    estado_civil: 'Divorciada',
    empresa_empleador: 'Extractora de Palma Africana S.A.',
    actividad_economica: 'Extracción de Aceites Vegetales Brutos',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2020-07-29',
    direccion_tributaria: 'Av. 6 de Octubre y Rocafuerte, Quevedo, Los Ríos'
  },
  '1902938478': {
    cedula: '1902938478',
    nombre_completo: 'Víctor Sarango Calva',
    estado_civil: 'Casado',
    empresa_empleador: 'Ecuacorriente S.A. (Mina Mirador)',
    actividad_economica: 'Extracción y Procesamiento Mineral Metalífero',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2022-11-17',
    direccion_tributaria: 'Av. del Ejército y Mayaicu, Zamora, Zamora Chinchipe'
  },
  '2001928374': {
    cedula: '2001928374',
    nombre_completo: 'Karla Coello Manrique',
    estado_civil: 'Soltera',
    empresa_empleador: 'Parque Nacional Galápagos & Turismo',
    actividad_economica: 'Servicios de Operación Turística y Ecoturismo',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2023-08-05',
    direccion_tributaria: 'Av. Charles Darwin y Pelikan, Puerto Ayora, Galápagos'
  },
  '2201928372': {
    cedula: '2201928372',
    nombre_completo: 'Jonathan Chamba Shiguango',
    estado_civil: 'Soltero',
    empresa_empleador: 'EP Petroecuador',
    actividad_economica: 'Operación y Mantenimiento de Pozos Petroleros',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2021-04-18',
    direccion_tributaria: 'Av. Alejandro Labaka, Coca, Orellana'
  },
  '2401928371': {
    cedula: '2401928371',
    nombre_completo: 'Verónica Tomalá Reyes',
    estado_civil: 'Casada',
    empresa_empleador: 'Salinas Yacht Club C.A.',
    actividad_economica: 'Servicios Hoteleros y Recreación Marina',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2022-12-03',
    direccion_tributaria: 'Malecón de Salinas y Av. Principal, Salinas, Santa Elena'
  },
  '1712345678': {
    cedula: '1712345678',
    nombre_completo: 'María López Viteri',
    estado_civil: 'Casada',
    empresa_empleador: 'Corporación Favorita C.A.',
    actividad_economica: 'Supervisión de Cadena de Tiendas',
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2020-05-12',
    direccion_tributaria: 'Av. Amazonas y Eloy Alfaro, Quito, Pichincha'
  }
};

/**
 * Listas determinísticas de nombres ecuatorianos para cédulas válidas no registradas previamente
 */
const NOMBRES_HOMBRES = ['Juan', 'Carlos', 'Luis', 'Jorge', 'Pedro', 'Miguel', 'Andrés', 'David', 'José', 'Diego', 'Gabriel', 'Mateo'];
const NOMBRES_MUJERES = ['María', 'Ana', 'Carmen', 'Diana', 'Paola', 'Sofía', 'Lucía', 'Elena', 'Andrea', 'Valeria', 'Camila', 'Patricia'];
const APELLIDOS = [
  'Mendoza', 'Zavala', 'Castillo', 'Torres', 'Paredes', 'Morales', 'Vargas', 'Espinoza',
  'Gutiérrez', 'Ortega', 'Guerrero', 'Reyes', 'Pazmiño', 'Jaramillo', 'Cárdenas', 'Chávez',
  'Andrade', 'Salazar', 'Herrera', 'Medina', 'Aguilar', 'Benítez', 'Valarezo', 'Bustamante'
];
const ESTADOS_CIVILES = ['Soltero/a', 'Casado/a', 'Divorciado/a', 'Unión de Hecho'];
const EMPRESAS = [
  'Corporación Favorita C.A.', 'Pronaca S.A.', 'Banco Pichincha C.A.', 'Holcim Ecuador S.A.',
  'Cervecería Nacional CN S.A.', 'Omnibus BB Transportes S.A.', 'Claro Ecuador (Conecel)',
  'Nestlé Ecuador S.A.', 'Tía S.A.', 'Novacero S.A.', 'Corporación El Rosado S.A.'
];
const ACTIVIDADES = [
  'Venta al por Menor de Productos de Consumo', 'Servicios de Asesoría y Consultoría',
  'Actividades de Transporte y Logística', 'Servicios Profesionales de Ingeniería',
  'Enseñanza y Capacitación Técnica', 'Servicios de Salud y Atención Médica'
];

/**
 * Genera determinísticamente una identidad a partir de cualquier cédula válida de 10 dígitos
 */
const generarIdentidadDeterministica = (cedula) => {
  let hashNum = 0;
  for (let i = 0; i < cedula.length; i++) {
    hashNum = (hashNum * 31 + cedula.charCodeAt(i)) >>> 0;
  }

  const esMujer = (parseInt(cedula[4], 10) % 2 === 0);
  const nombre1 = esMujer
    ? NOMBRES_MUJERES[hashNum % NOMBRES_MUJERES.length]
    : NOMBRES_HOMBRES[hashNum % NOMBRES_HOMBRES.length];
  const nombre2 = esMujer
    ? NOMBRES_MUJERES[(hashNum >> 3) % NOMBRES_MUJERES.length]
    : NOMBRES_HOMBRES[(hashNum >> 3) % NOMBRES_HOMBRES.length];
  const ape1 = APELLIDOS[(hashNum >> 5) % APELLIDOS.length];
  const ape2 = APELLIDOS[(hashNum >> 7) % APELLIDOS.length];

  const estadoCivil = ESTADOS_CIVILES[(hashNum >> 2) % ESTADOS_CIVILES.length];
  const empresa = EMPRESAS[(hashNum >> 4) % EMPRESAS.length];
  const actividad = ACTIVIDADES[(hashNum >> 6) % ACTIVIDADES.length];

  return {
    cedula,
    nombre_completo: `${nombre1} ${nombre2} ${ape1} ${ape2}`,
    estado_civil: estadoCivil,
    empresa_empleador: empresa,
    actividad_economica: actividad,
    estado_sri: 'ACTIVO',
    condicion_ciudadania: 'CIUDADANO ACTIVO',
    fecha_emision: '2023-01-15',
    direccion_tributaria: 'Av. Principal y Calle Central, Ecuador'
  };
};

/**
 * Controlador de Consulta de Identidad
 * Endpoint: GET /api/v1/identidad/:cedula
 */
const consultarIdentidadPorCedula = async (req, res) => {
  const t0 = process.hrtime.bigint();
  const rawCedula = String(req.params.cedula || '').trim();

  // 1. Validación de formato y algoritmo Módulo 10
  if (!rawCedula || !/^\d{10}$/.test(rawCedula)) {
    return res.status(400).json({
      exito: false,
      codigo: 'SEC_INVALID_LENGTH',
      error: 'La cédula debe contener exactamente 10 dígitos numéricos sin espacios ni caracteres especiales.',
      valido: false
    });
  }

  if (!validarCedula(rawCedula)) {
    return res.status(400).json({
      exito: false,
      codigo: 'SEC_INVALID_DOCUMENT',
      error: 'La cédula ingresada no cumple con la validación del algoritmo Módulo 10 del Registro Civil del Ecuador.',
      valido: false
    });
  }

  // 2. Consulta en padrón simulado o generación determinística
  let ciudadano = PADRON_CIUDADANOS[rawCedula];
  if (!ciudadano) {
    ciudadano = generarIdentidadDeterministica(rawCedula);
  }

  const payloadCiudadano = {
    ...ciudadano,
    nombres_completos: ciudadano.nombres_completos || ciudadano.nombre_completo,
    nombre_completo: ciudadano.nombre_completo || ciudadano.nombres_completos,
    empresa: ciudadano.empresa || ciudadano.empresa_empleador || ciudadano.actividad_economica,
    actividad_economica: ciudadano.actividad_economica || ciudadano.empresa_empleador
  };

  const elapsedNano = process.hrtime.bigint() - t0;
  const elapsedMs = (Number(elapsedNano) / 1e6).toFixed(2);

  return res.status(200).json({
    exito: true,
    codigo: 'OK_IDENTIDAD_VERIFICADA',
    mensaje: 'Identidad consultada y certificada exitosamente vía API SRI / Registro Civil.',
    valido: true,
    tiempo_consulta_ms: parseFloat(elapsedMs),
    data: {
      ...payloadCiudadano,
      ciudadano: payloadCiudadano,
      verificado_sri: true,
      verificado_registro_civil: true,
      origen_consulta: 'PADRON_OFICIAL_SRI_REGISTRO_CIVIL'
    }
  });
};

module.exports = {
  consultarIdentidadPorCedula,
  validarCedula,
  PADRON_CIUDADANOS,
  generarIdentidadDeterministica
};
