# Changelog

## 2.2.0 - 2026-12-19

- Conserva «En casa (estimado)» desde el 60 % de señal y permite calibrar el umbral.
- Distingue un barrido vacío, una lectura antigua y un sensor que aún no ha reportado.
- Asigna un ID a cada barrido y conserva su antigüedad durante los reintentos. El servidor reconoce duplicados y conserva la lectura más reciente.
- Muestra la duración y los paquetes descartados. El firmware admite el modo opcional de solo conteo.

## 2.1.0 - 2026-12-19

Servidor:
- Dos MAC vistas en el mismo barrido nunca se fusionan en una entidad
  (antes, dos telefonos del mismo modelo podian contarse como uno).
- Los valores de huella que comparten muchas entidades pesan menos y no
  cuentan como evidencia fuerte (p. ej. rates `02040B16`). Se activa con 5+
  entidades en memoria.

Firmware (requiere reflashear):
- Mutex entre el callback del sniffer y `loop()`; tope de 128 dispositivos
  por ciclo; reporta paquetes descartados.
- Corrige la deduplicacion de IEs: `23` ya no se pierde si existe `FF23`.

## 2.0.1 - 2026-06-15

- Ignora el estado de ejecución local (memoria_agente.json, server.pid).
- Añade `.env.example` y actualiza `.gitignore`.

## 2.0.0 - 2026-06-15

- Agrega channel hopping en canales 1-13.
- Registra los canales donde se observa cada dispositivo.
- Mantiene historial y consenso de huellas.
- Endurece el matcher y evita asociaciones ambiguas.
- Confirma una MAC aleatoria nueva en dos barridos.
- Migra automaticamente la memoria del esquema 2 al 3.
- Agrega pruebas de regresion del fingerprint.
