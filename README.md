# PaxRadar v2.2.0

El ESP32 escucha solicitudes de búsqueda de redes Wi-Fi durante barridos de
10 segundos en 2,4 GHz. El panel muestra cuántas direcciones distintas observó
el sensor en el último barrido. Un teléfono puede pasar un barrido sin emitir
una solicitud o usar direcciones diferentes al buscar redes.
[Documentación de Android sobre direcciones aleatorias](https://source.android.com/docs/core/connect/wifi-mac-randomization).

**En casa (estimado)** aparece cuando la señal más intensa del equipo en ese
barrido alcanza el 60 %. La escala va de −100 a −30 dBm. El umbral inicial
equivale a −58 dBm y se ajusta con `HOME_PROX_THRESHOLD` en el servidor.
Para calibrarlo, compara las lecturas del mismo teléfono dentro de tu casa y
en la vereda, manteniendo el sensor en su ubicación habitual.

El panel muestra la hora de captura y la de recepción. Si pasan 60 segundos
desde la captura, indica que la lectura está desactualizada. Un barrido
reciente sin direcciones muestra cero. Puedes ajustar ese plazo con
`REPORT_STALE_SECONDS`. Los paquetes descartados se indican como lectura parcial.

## Actualización

1. Instala las dependencias de `requirements.txt`, configura el servidor usando
   `.env.example` como referencia y reinicia `server.py`.
2. Compila y carga `pax/pax.ino` con tus ajustes en `pax/secrets.h`. Para una
   instalación nueva, copia `pax/secrets.h.example` y completa los datos de red.

El modo habitual incluye la estimación por equipo y la correlación experimental
del historial. Para usar un sensor solo como contador, define `PAX_COUNT_ONLY 1`
en su `secrets.h` y recompila. En ese modo las direcciones se deduplican en RAM
y el reporte contiene el total y los datos del barrido.

El servidor recuerda los últimos 256 reportes con identificador para reconocer
reintentos, incluso al reiniciar. Acepta el firmware anterior y, con esos
reportes, usa la hora de recepción para calcular la antigüedad. La migración
de la memoria local anterior sigue siendo automática.

## Pruebas

```bash
python3 -m unittest -v test_server.py
```
